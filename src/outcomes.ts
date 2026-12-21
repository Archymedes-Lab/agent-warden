import { randomUUID } from "node:crypto";
import { type AuditLog, readVerifiedAudit } from "./audit.ts";
import type { Decision } from "./types.ts";

type Status = "blocked" | "dispatch" | "verified" | "unconfirmed" | "tool_error" | "verification_error";
export class WardenOutcomeError extends Error {
  constructor(readonly operation: string, readonly status: "unconfirmed" | "verification_error" | "audit_error", cause?: unknown) {
    super(`agent-warden: ${status} for ${operation}. Check the destination before retrying.`, { cause });
    this.name = "WardenOutcomeError";
  }
}

/** Keep raw tool results and verifier errors out of the audit log. */
export function trackOutcome(audit: AuditLog | undefined, d: Decision, tool: string) {
  const operation = d.auditHash ?? randomUUID();
  function record(verdict: Status) {
    try {
      audit?.append({
        session: d.session, tool, kind: "execution", verdict, tags: [], rules: d.rules,
        reasons: [], tainted: d.tainted, input: { operation, lineage: d.lineage ?? [] },
      });
    } catch (cause) {
      if (verdict === "dispatch" || verdict === "blocked") throw cause;
      throw new WardenOutcomeError(operation, "audit_error", cause);
    }
  }
  return { operation, record };
}

export function auditOutcomes(path: string, key?: string) {
  const records = new Map<string, { operation: string; session: string; tool: string; status: Status }>();
  const entries = readVerifiedAudit(path, key);
  const decisions = new Map(entries.map(entry => [entry.hash, entry]));
  for (const entry of entries) {
    if (entry.kind !== "execution") continue;
    const { operation } = entry.input as { operation: string };
    const { session, tool, verdict } = entry;
    const previous = records.get(operation);
    const decision = decisions.get(operation);
    if (!decision || decision.seq >= entry.seq || decision.session !== session || decision.tool !== tool ||
        decision.kind === "execution" || (verdict === "dispatch" && !["allow", "ask"].includes(decision.verdict)) ||
        (previous ? previous.status !== "dispatch" || previous.session !== session || previous.tool !== tool ||
          !["verified", "unconfirmed", "tool_error", "verification_error"].includes(verdict)
          : verdict !== "dispatch" && verdict !== "blocked")) {
      throw new Error(`invalid execution record at sequence ${entry.seq}`);
    }
    records.set(operation, { operation, session, tool, status: verdict as Status });
  }
  const operations = [...records.values()];
  const verified = operations.filter(o => o.status === "verified").length;
  const blocked = operations.filter(o => o.status === "blocked").length;
  return { verified, blocked, unresolved: operations.length - verified - blocked, operations };
}
