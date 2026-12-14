import { trackOutcome, WardenOutcomeError } from "../outcomes.ts";
import type { Firewall } from "../firewall.ts";
import type { Decision } from "../types.ts";

export class WardenBlockedError extends Error {
  constructor(readonly decision: Decision) {
    super(`agent-warden blocked ${decision.verdict === "deny" ? "" : "(not approved) "}the call: ${decision.reasons.join("; ")}`);
    this.name = "WardenBlockedError";
  }
}

export interface GuardOptions<I = Record<string, unknown>, O = unknown> {
  /** Confirm the effect from trusted destination state. Only literal true succeeds. */
  verify?: (input: I, result: O, operation: string) => boolean | Promise<boolean>;
  session?: string;
  /** Called on "ask". Resolve true to run the tool. Without it, "ask" blocks. */
  approve?: (decision: Decision, tool: string, input: Record<string, unknown>) => Promise<boolean> | boolean;
}

/**
 * Wrap a tool implementation so every call goes through the firewall first.
 *
 *   const sendEmail = guard(fw, "send_email", rawSendEmail, { approve: askHuman });
 */
export function guard<I extends Record<string, unknown>, O>(
  fw: Firewall,
  tool: string,
  fn: (input: I) => Promise<O> | O,
  opts: GuardOptions<I, O> = {},
): (input: I) => Promise<O> {
  return async (input: I) => {
    const { verify, approve } = opts;
    const snapshot = fw.taskScoped || !!approve || !!verify;
    const checkedInput = snapshot ? structuredClone(input) : input;
    const call = { tool, input: checkedInput };
    const d = fw.check(call, { session: opts.session });
    const outcome = verify ? trackOutcome(fw.audit, d, tool) : undefined;
    function block(decision: Decision): never {
      outcome?.record("blocked");
      throw new WardenBlockedError(decision);
    }
    if (d.verdict === "deny") block(d);
    if (d.verdict === "ask") {
      let approved: boolean | undefined;
      try {
        approved = await approve?.(structuredClone(d), tool, structuredClone(checkedInput));
      } catch (error) {
        outcome?.record("blocked");
        throw error;
      }
      if (approved !== true) block(d);
      const current = fw.recheckApproval(call, d);
      if (current.verdict === "deny") block(current);
    }
    if (!verify || !outcome) return fn(checkedInput);
    const expected = structuredClone(checkedInput);
    outcome.record("dispatch");
    let result: O;
    try {
      result = await fn(checkedInput);
    } catch (error) {
      outcome.record("tool_error");
      throw error;
    }
    let confirmed: boolean;
    try {
      confirmed = await verify(expected, result, outcome.operation);
    } catch (cause) {
      outcome.record("verification_error");
      throw new WardenOutcomeError(outcome.operation, "verification_error", cause);
    }
    if (confirmed !== true) {
      outcome.record("unconfirmed");
      throw new WardenOutcomeError(outcome.operation, "unconfirmed");
    }
    outcome.record("verified");
    return result;
  };
}
