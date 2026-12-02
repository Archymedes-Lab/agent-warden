import type { Firewall } from "../firewall.ts";
import type { Decision } from "../types.ts";

export class WardenBlockedError extends Error {
  constructor(readonly decision: Decision) {
    super(`agent-warden blocked ${decision.verdict === "deny" ? "" : "(not approved) "}the call: ${decision.reasons.join("; ")}`);
    this.name = "WardenBlockedError";
  }
}

export interface GuardOptions {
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
  opts: GuardOptions = {},
): (input: I) => Promise<O> {
  return async (input: I) => {
    const scoped = fw.taskScoped;
    const checkedInput = scoped ? structuredClone(input) : input;
    const d = fw.check({ tool, input: checkedInput }, { session: opts.session });
    if (d.verdict === "deny") throw new WardenBlockedError(d);
    if (d.verdict === "ask" && !(opts.approve && (await opts.approve(d, tool, scoped ? structuredClone(checkedInput) : checkedInput)))) {
      throw new WardenBlockedError(d);
    }
    return fn(checkedInput);
  };
}
