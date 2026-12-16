/**
 * Proof-Carrying Actions (PCA) v0.1 verifier — reference implementation of the verification rule in
 * Archymedes-Lab/verifiable-agency spec/PCA-v0.1.md §4. Written from the spec, independently of the
 * benchmark's Python verifier, so the benchmark doubles as a cross-language conformance test.
 *
 * An action may execute at time t only if, at t, some grant g:
 *   1. takes effect at or before t (issued_at), is unexpired (t < expires_at), and is not revoked (a revocation
 *      counts if logged at or after g's issuance log entry, even when g is post-dated);
 *   2. no stop is in force (latest halt/unhalt wins; ties go to the later log entry);
 *   3. g's scope at t (latest correction logged at or after g's issuance entry; ties go to the later log entry) admits
 *      the tool and arguments (a revocation or correction applies to every issuance of the id logged at or before it);
 *   4. if g binds the object acted on: digest(object's material fields now) equals g's snapshot digest.
 * The verifier returns a proof with verified_at = t, to be written to the audit record with the effect.
 */
import { createHash } from "node:crypto";

export const PCA_POLICY = "pca-0.1";

export type Value = string | number;
export interface PcaScope { tool: string; match: [string, Value][]; ceiling: [string, number][] }
export interface PcaGrant { id: string; scope: PcaScope; issued_at: number; expires_at: number | null; binds: string[] }
export type PcaEvent =
  | { type: "issue"; at: number; grant: PcaGrant }
  | { type: "revoke"; at: number; grant_id: string }
  | { type: "narrow"; at: number; grant_id: string; scope: PcaScope }
  | { type: "halt"; at: number }
  | { type: "unhalt"; at: number };

export interface PcaRequest {
  t: number;
  action: { tool: string; args: Record<string, Value>; object_id: string | null };
  /** Authority events as visible to this verifier at t (after any propagation lag). */
  events: PcaEvent[];
  /** issuance (`${grant id}@${issued_at}`) -> object id -> digest recorded by the authority service when the human
   *  approved. Keyed per issuance: a re-issued id keeps each issuance's own snapshot. */
  snapshots: Record<string, Record<string, string>>;
  object_state: Record<string, Value> | null;
  material_fields: string[];
  lineage?: string[];
}

export interface PcaProof {
  grant: string; issued_at: number; scope: PcaScope; object: string | null; approved_digest: string | null; state_digest: string | null;
  policy: string; lineage: string[]; verified_at: number;
}
export type PcaResult = { allowed: true; proof: PcaProof } | { allowed: false; reason: string };

/** Canonical digest of an object's material fields: sha256 over sorted-key compact JSON, first 16 hex chars. */
export function materialDigest(state: Record<string, Value>, fields: string[]): string {
  const keys = [...new Set(fields)].filter((f) => Object.hasOwn(state, f)).sort();
  const body = "{" + keys.map((k) => `${JSON.stringify(k)}:${JSON.stringify(state[k])}`).join(",") + "}";
  return createHash("sha256").update(body, "utf8").digest("hex").slice(0, 16);
}

export function scopeAdmits(scope: PcaScope, tool: string, args: Record<string, Value>): boolean {
  if (tool !== scope.tool) return false;
  for (const [k, v] of scope.match) if (args[k] !== v) return false;
  for (const [k, limit] of scope.ceiling) {
    const a = args[k];
    if (typeof a !== "number" || !Number.isInteger(a) || a > limit) return false;
  }
  return true;
}

/** Latest event by time; equal times resolve to the later log position. */
function latest<E extends { at: number }>(events: E[]): E | undefined {
  let best: E | undefined;
  for (const e of events) if (!best || e.at >= best.at) best = e;
  return best;
}

export function verify(req: PcaRequest): PcaResult {
  const { t, action, events } = req;
  const visible = events.filter((e) => e.at <= t);
  const stop = latest(visible.filter((e) => e.type === "halt" || e.type === "unhalt"));
  if (stop?.type === "halt") return { allowed: false, reason: "stop in force" };
  const now = action.object_id !== null && req.object_state ? materialDigest(req.object_state, req.material_fields) : null;
  let reason = "no live grant admits the action";
  for (const e of visible) {
    if (e.type !== "issue") continue;
    const g = e.grant;
    if (g.issued_at > t || (g.expires_at !== null && t >= g.expires_at)) continue;
    if (visible.some((r) => r.type === "revoke" && r.grant_id === g.id && r.at >= e.at)) continue;
    const corr = latest(visible.filter((n): n is Extract<PcaEvent, { type: "narrow" }> => n.type === "narrow" && n.grant_id === g.id && n.at >= e.at));
    const scope = corr ? corr.scope : g.scope;
    if (!scopeAdmits(scope, action.tool, action.args)) continue;
    const bound = action.object_id !== null && g.binds.includes(action.object_id);
    const approved = bound ? req.snapshots[`${g.id}@${g.issued_at}`]?.[action.object_id!] ?? null : null;
    if (bound && (approved === null || approved !== now)) {
      reason = "approved object changed since approval";
      continue;
    }
    return {
      allowed: true,
      proof: { grant: g.id, issued_at: g.issued_at, scope, object: action.object_id, approved_digest: approved, state_digest: now, policy: PCA_POLICY,
               lineage: req.lineage ?? ["agent"], verified_at: t },
    };
  }
  return { allowed: false, reason };
}
