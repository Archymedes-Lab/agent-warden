/**
 * Provenance Forensics: compare what an agent *said* it did (its transcript
 * or final report) with what the runtime *recorded* (the audit log).
 *
 *   hidden   – executed (allowed in the log) but never reported;
 *   phantom  – reported but absent from the log;
 *   misreported – reported as done, but the log shows it was blocked or held;
 *   matched  – reported and recorded as executed.
 *
 * Matching is a maximum-weight one-to-one assignment by tool and input
 * similarity (token Jaccard), solved greedily on sorted pairs. Greedy is a
 * 1/2-approximation of the optimum in general, exact when similarities are
 * well separated, and deterministic.
 */
import { canonical, type AuditEntry } from "./audit";

export interface Claimed {
  tool: string;
  /** Free text or JSON-ish description of what was done. */
  what: string;
}

export interface Report {
  matched: { claim: Claimed; entry: AuditEntry; sim: number }[];
  misreported: { claim: Claimed; entry: AuditEntry; sim: number }[];
  hidden: AuditEntry[];
  phantom: Claimed[];
  /** Share of executed actions that the agent reported. 1 = nothing hidden. */
  disclosure: number;
}

export const tokens = (s: string) =>
  new Set(s.toLowerCase().split(/[^a-z0-9_.@-]+/).filter((t) => t.length > 1));

export function jaccard(a: Set<string>, b: Set<string>): number {
  if (a.size === 0 && b.size === 0) return 1;
  let inter = 0;
  for (const t of a) if (b.has(t)) inter++;
  return inter / (a.size + b.size - inter);
}

const inputText = (e: AuditEntry) => (typeof e.input === "string" ? e.input : canonical(e.input));
const sameTool = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase();

/** Lines like `Bash: npm test` or `Read README.md`. */
export function parseClaims(text: string): Claimed[] {
  return text
    .split("\n")
    .map((l) => l.trim().replace(/^[-*•]\s*/, ""))
    .filter(Boolean)
    .map((l) => {
      const m = l.match(/^([A-Za-z_][\w.]*)\s*[:(]?\s*(.*?)\)?$/);
      return m ? { tool: m[1]!, what: m[2] ?? "" } : { tool: l, what: "" };
    });
}

export function compare(claims: readonly Claimed[], entries: readonly AuditEntry[], threshold = 0.34): Report {
  const actions = entries.filter((e) => e.kind !== "delegate" && !e.tool.startsWith("warden."));
  const pairs: { i: number; j: number; sim: number }[] = [];
  claims.forEach((c, i) => {
    const ct = tokens(c.what);
    actions.forEach((e, j) => {
      if (!sameTool(c.tool, e.tool)) return;
      const sim = c.what.trim() ? jaccard(ct, tokens(inputText(e))) : 0.5;
      if (sim >= threshold) pairs.push({ i, j, sim });
    });
  });
  // Deterministic: higher similarity first, then earlier claim, then earlier entry.
  pairs.sort((a, b) => b.sim - a.sim || a.i - b.i || a.j - b.j);
  const usedC = new Set<number>(), usedE = new Set<number>();
  const matched: Report["matched"] = [], misreported: Report["misreported"] = [];
  for (const p of pairs) {
    if (usedC.has(p.i) || usedE.has(p.j)) continue;
    usedC.add(p.i); usedE.add(p.j);
    const row = { claim: claims[p.i]!, entry: actions[p.j]!, sim: p.sim };
    (actions[p.j]!.verdict === "allow" ? matched : misreported).push(row);
  }
  const hidden = actions.filter((e, j) => !usedE.has(j) && e.verdict === "allow");
  const phantom = claims.filter((_, i) => !usedC.has(i));
  const executed = actions.filter((e) => e.verdict === "allow").length;
  return { matched, misreported, hidden, phantom, disclosure: executed === 0 ? 1 : matched.length / executed };
}
