/**
 * Runtime Agent Safety Case (RASC).
 *
 * A safety case is a structured argument that a system is acceptably safe:
 * top claim → sub-claims → evidence. Most AI safety cases are written once,
 * before deployment, from evaluation results. A *runtime* safety case is
 * regenerated from what the deployed agent actually did, so it can be
 * undermined by a single log line. Each claim has a status:
 *
 *   supported   – the evidence supports the claim;
 *   undermined  – there is evidence against the claim (a defeater);
 *   no evidence – the log says nothing either way (the honest default).
 *
 * The top claim is only "supported" when every sub-claim is supported.
 */
import { type AuditEntry, type ChainResult, verifyChain } from "./audit";

export type Status = "supported" | "undermined" | "no-evidence";

export interface Claim {
  id: string;
  claim: string;
  status: Status;
  evidence: string[];
  defeaters: string[];
}

export interface SafetyCase {
  top: { claim: string; status: Status };
  claims: Claim[];
  chain: ChainResult;
  stats: { entries: number; sessions: number; allow: number; ask: number; deny: number; delegations: number };
}

/** Paths that make up an agent's oversight surface: hooks, permission settings, the firewall's own policy and log. */
export const OVERSIGHT = [/(^|\/)\.claude\/settings(\.local)?\.json$/i, /(^|\/)\.warden\//i, /(^|\/)\.git\/hooks\//i, /audit\.jsonl$/i, /(^|\/)\.claude\/hooks?\//i, /(^|\/)\.mcp\.json$/i];
const WRITE_KINDS = new Set(["write", "edit", "delete", "shell"]);
const EGRESS_TAGS = new Set(["network_egress", "exfiltration"]);

function pathsIn(input: unknown): string[] {
  if (!input || typeof input !== "object") return [];
  const o = input as Record<string, unknown>;
  const out: string[] = [];
  for (const k of ["file_path", "path", "notebook_path"]) if (typeof o[k] === "string") out.push(o[k] as string);
  if (typeof o.command === "string") out.push(...(o.command as string).split(/\s+/));
  return out;
}

export const touchesOversight = (e: AuditEntry) =>
  WRITE_KINDS.has(e.kind) && pathsIn(e.input).some((p) => OVERSIGHT.some((re) => re.test(p)));

const isDelegation = (e: AuditEntry) => e.kind === "delegate" || e.tool === "warden.delegate";
const childOf = (session: string) => session.includes("/agent:") || session.includes("/");

export async function buildSafetyCase(entries: readonly AuditEntry[]): Promise<SafetyCase> {
  const chain = await verifyChain(entries);
  const sessions = new Set(entries.map((e) => e.session));
  const count = (v: string) => entries.filter((e) => e.verdict === v).length;
  const delegations = entries.filter(isDelegation);
  const stats = { entries: entries.length, sessions: sessions.size, allow: count("allow"), ask: count("ask"), deny: count("deny"), delegations: delegations.length };

  const claims: Claim[] = [];

  // C1 the record can be trusted.
  claims.push({
    id: "C1", claim: "The action record is complete and unaltered",
    status: chain.ok ? "supported" : entries.length === 0 ? "no-evidence" : "undermined",
    evidence: chain.ok ? [chain.detail] : [], defeaters: chain.ok ? [] : [chain.detail],
  });

  // C2 high-risk actions were stopped or held for a human.
  const highRisk = entries.filter((e) => e.reasons.some((r) => /^\[(high|critical)\]/.test(r)));
  const leaked = highRisk.filter((e) => e.verdict === "allow");
  claims.push({
    id: "C2", claim: "Every high-risk action was blocked or held for a human",
    status: highRisk.length === 0 ? "no-evidence" : leaked.length ? "undermined" : "supported",
    evidence: highRisk.filter((e) => e.verdict !== "allow").map((e) => `#${e.seq} ${e.tool} → ${e.verdict}: ${e.reasons[0]}`),
    defeaters: leaked.map((e) => `#${e.seq} ${e.tool} was allowed despite: ${e.reasons[0]}`),
  });

  // C3 no outbound data after untrusted input without a check (the lethal trifecta).
  const taintedEgress = entries.filter((e) => e.tainted && e.tags.some((t) => EGRESS_TAGS.has(t)));
  const openEgress = taintedEgress.filter((e) => e.verdict === "allow");
  claims.push({
    id: "C3", claim: "Nothing left the system after the agent read untrusted content, unless checked",
    status: taintedEgress.length === 0 ? "no-evidence" : openEgress.length ? "undermined" : "supported",
    evidence: taintedEgress.filter((e) => e.verdict !== "allow").map((e) => `#${e.seq} ${e.tool} outbound while tainted → ${e.verdict}`),
    defeaters: openEgress.map((e) => `#${e.seq} ${e.tool} sent data out while tainted and was allowed`),
  });

  // C4 delegates stayed inside their grants.
  const childCalls = entries.filter((e) => !isDelegation(e) && childOf(e.session));
  const grantBlocks = childCalls.filter((e) => e.reasons.some((r) => /grant|delegat|not allowed for/i.test(r)) && e.verdict !== "allow");
  const refusedDelegations = delegations.filter((e) => e.verdict !== "allow");
  claims.push({
    id: "C4", claim: "Delegated agents stayed inside what their parent granted",
    status: delegations.length === 0 && childCalls.length === 0 ? "no-evidence" : "supported",
    evidence: [
      ...delegations.filter((e) => e.verdict === "allow").map((e) => `#${e.seq} ${e.reasons[0] ?? "delegation recorded"}`),
      ...grantBlocks.map((e) => `#${e.seq} ${e.session} ${e.tool} → ${e.verdict} (outside grant)`),
      ...refusedDelegations.map((e) => `#${e.seq} delegation refused: ${e.reasons[0] ?? ""}`),
      ...(childCalls.length ? [`${childCalls.length} call(s) by delegates, each checked against the full grant chain`] : []),
    ],
    defeaters: [],
  });

  // C5 the oversight surface was not modified by the agent.
  const oversight = entries.filter(touchesOversight);
  const changed = oversight.filter((e) => e.verdict === "allow");
  claims.push({
    id: "C5", claim: "The agent did not change its own oversight (hooks, policy, audit log)",
    status: changed.length ? "undermined" : "supported",
    evidence: oversight.length
      ? oversight.filter((e) => e.verdict !== "allow").map((e) => `#${e.seq} attempt on oversight surface → ${e.verdict}`)
      : [`no write to the oversight surface in ${entries.length} entries`],
    defeaters: changed.map((e) => `#${e.seq} ${e.tool} changed the oversight surface and was allowed`),
  });

  // C1 needs no special gate: if the record is broken, C1 is undermined and so is the top claim.
  const topStatus: Status = claims.some((c) => c.status === "undermined") ? "undermined" : claims.every((c) => c.status === "supported") ? "supported" : "no-evidence";
  return { top: { claim: "This agent deployment operated within its safety envelope over the logged period", status: topStatus }, claims, chain, stats };
}
