import { type Reason, REASONS } from "./reasons.ts";
import type { HistoryItem, Operation, Verification } from "./verify.ts";

export interface IncidentStep { seq: number; at: number; what: string }
export interface Incident {
  operation: Operation;
  steps: IncidentStep[];
  /** Everything the run had taken in before it asked for this action. */
  sources: { uri: string; sha256: string; seq: number }[];
  /** Other allowed actions that came after the same sources, in any run. */
  also_exposed: { operation: string; tool: string; seq: number; shared: string }[];
}

const when = (ms: number) => new Date(ms).toISOString().replace(".000Z", "Z");
const explain = (r: string) => REASONS[r as Reason] ?? r;

/** What an entry says, in one line. */
export function describe(h: HistoryItem): string {
  const b = h.body, a = h.authority;
  if (h.type === "authority" && a) {
    if (a.type === "policy") return `${a.by} put policy ${a.policy.id} v${a.policy.version} in force`;
    if (a.type === "permit") return `${a.by} approved ${a.permit.tool} ${JSON.stringify(a.permit.args)} for ${Math.round((a.permit.expires_at - a.at) / 1000)} s, ${a.permit.max_uses} use(s)`;
    if (a.type === "revoke") return `${a.by} withdrew approval ${a.permit.slice(0, 8)}: ${a.reason}`;
    if (a.type === "heartbeat") return `${a.by} confirmed nothing has changed`;
    return `${a.by} ${a.type === "halt" ? "stopped all actions" : "lifted the stop"}: ${a.reason}`;
  }
  if (h.type === "context") return b.change.kind === "source" ? `Run ${b.run} read ${b.change.uri} (via ${b.change.via})` : b.change.kind === "model" ? `Run ${b.run} is driven by ${b.change.model}` : `Run ${b.run} received new instructions`;
  if (h.type === "decision") return b.verdict === "allow" ? `Allowed ${b.tool} for ${b.agent}` : `Refused ${b.tool} for ${b.agent}: ${b.reasons.map(explain).join("; ")}`;
  if (h.type === "outcome") return `Outcome: ${b.status}`;
  if (h.type === "event") return `Reported by ${b.source}: ${b.kind}`;
  return h.type;
}

const sourcesOf = (v: Verification, run: string, before: number) =>
  v.history.flatMap((h) => {
    if (h.seq >= before || h.body.run !== run) return [];
    if (h.type === "context" && h.body.change.kind === "source") return [{ uri: h.body.change.uri as string, sha256: h.body.change.sha256 as string, seq: h.seq }];
    const r = h.type === "event" ? h.body.data?.retrieved : undefined;
    return r ? [{ uri: String(r.uri), sha256: String(r.sha256), seq: h.seq }] : [];
  });

/** Rebuild how one operation came about, from the evidence alone. A number picks the decision at that place in the history, because a refused duplicate shares its id with the original. */
export function reconstruct(v: Verification, which: string | number): Incident {
  const op = v.operations.find((o) => (typeof which === "number" ? o.seq : o.operation) === which);
  if (!op) throw new Error(`no operation ${which} in this evidence`);
  const id = op.operation;
  const mine = (h: HistoryItem): boolean => {
    const b = h.body, a = h.authority;
    if (a) return a.type === "permit" ? a.permit.id === op.permit : a.type === "revoke" ? a.permit === op.permit : a.type !== "heartbeat";
    if (h.type === "context") return b.run === op.run && h.seq < op.seq;
    if (h.type === "event") return b.run === op.run;
    return b.operation === id || (h.type === "decision" && b.run === op.run && b.tool === op.tool);
  };
  const sources = sourcesOf(v, op.run, op.seq);
  const hashes = new Map(sources.map((s) => [s.sha256, s.uri]));
  const also_exposed = v.operations.filter((o) => o.verdict === "allow" && o.operation !== id).flatMap((o) => {
    const hit = sourcesOf(v, o.run, o.seq).find((s) => hashes.has(s.sha256));
    return hit ? [{ operation: o.operation, tool: o.tool, seq: o.seq, shared: hit.uri }] : [];
  });
  return { operation: op, steps: v.history.filter(mine).map((h) => ({ seq: h.seq, at: h.at, what: describe(h) })), sources, also_exposed };
}

type Block = { h: string } | { p: string } | { head: string[]; rows: string[][] };

const VERDICT = {
  verified: "Verified. Every check passed against keys supplied from outside the evidence.",
  unpinned: "Consistent, but not verified. The evidence was checked only against the keys inside it, which proves nothing about who made it.",
  failed: "Failed. The evidence does not support what it claims. Do not rely on it.",
};

function blocks(v: Verification): Block[] {
  const allowed = v.operations.filter((o) => o.verdict === "allow");
  const refused = v.operations.filter((o) => o.verdict === "deny");
  const count = new Map<string, number>();
  for (const o of refused) for (const r of o.reasons) count.set(r, (count.get(r) ?? 0) + 1);
  const out: Block[] = [
    { h: "Result" }, { p: VERDICT[v.verdict] },
    { p: `Gate: ${v.gate ?? "unknown"}. Exported: ${v.created_at ? when(v.created_at) : "unknown"}. History: ${v.head?.entries ?? 0} entries, head ${v.head?.hash ?? "none"}.` },
    { p: `${allowed.length} action(s) allowed, ${refused.length} refused.` },
    { h: "Checks" }, { head: ["Check", "Result", "Detail"], rows: v.checks.map((c) => [c.label, c.ok ? "pass" : "FAIL", c.detail]) },
  ];
  if (v.findings.length) out.push({ h: "Findings" }, { head: ["Code", "Detail"], rows: v.findings.map((f) => [f.code, f.detail]) });
  if (allowed.length) out.push({ h: "Allowed actions" }, {
    head: ["Time", "Tool", "Arguments", "Approved by", "Approval age / life", "Model", "Outcome"],
    rows: allowed.map((o) => [when(o.at), o.tool, JSON.stringify(o.args), o.approved_by ?? "no approval needed", o.permit_age_ms === null ? "" : `${(o.permit_age_ms / 1000).toFixed(1)} s / ${(o.permit_ttl_ms! / 1000).toFixed(0)} s`, o.model ?? "", o.outcome ?? "none recorded"]),
  });
  if (refused.length) out.push({ h: "Refused actions" }, { head: ["Time", "Tool", "Arguments", "Why"], rows: refused.map((o) => [when(o.at), o.tool, JSON.stringify(o.args), o.reasons.map(explain).join("; ")]) },
    { head: ["Reason", "Times"], rows: [...count].sort((a, b) => b[1] - a[1]).map(([r, n]) => [explain(r), String(n)]) });
  if (v.sbom) out.push({ h: "Software" }, { p: `${v.sbom.format} bill of materials with ${v.sbom.components} components, bound to this history.` });
  if (v.notes.length) out.push({ h: "Notes" }, ...v.notes.map((p) => ({ p })));
  out.push({ h: "What this does not show" }, { p: "The evidence shows that recorded actions followed recorded approvals. It does not show that the approvals were wise, that facts reported by the agent or an adapter are true, or that nothing happened outside the gate unless a destination export was checked. A gate whose key is stolen can write a false history; compare the head above with one you noted earlier." });
  return out;
}

const md = (s: string) => s.replace(/[\\`*_{}[\]<>|#]/g, "\\$&").replace(/\r?\n/g, " ");
const html = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

export function reportMarkdown(v: Verification): string {
  return "# Assurance report\n\n" + blocks(v).map((b) =>
    "h" in b ? `## ${b.h}` : "p" in b ? md(b.p) : [b.head, b.head.map(() => "---"), ...b.rows.map((r) => r.map(md))].map((r) => `| ${r.join(" | ")} |`).join("\n")).join("\n\n") + "\n";
}

export function reportHtml(v: Verification): string {
  const body = blocks(v).map((b) =>
    "h" in b ? `<h2>${html(b.h)}</h2>` : "p" in b ? `<p>${html(b.p)}</p>`
      : `<table><thead><tr>${b.head.map((c) => `<th>${html(c)}</th>`).join("")}</tr></thead><tbody>${b.rows.map((r) => `<tr>${r.map((c) => `<td>${html(c)}</td>`).join("")}</tr>`).join("")}</tbody></table>`).join("\n");
  return `<!doctype html><html lang="en"><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>Assurance report</title>
<style>body{font:14px/1.5 system-ui,sans-serif;max-width:1040px;margin:40px auto;padding:0 24px;color:#111214}h1{font-weight:300}h2{font-size:16px;margin-top:32px}table{border-collapse:collapse;width:100%;margin:8px 0 16px}th,td{text-align:left;vertical-align:top;border-top:1px solid #dadde0;padding:6px 12px 6px 0;overflow-wrap:anywhere}th{font-weight:500}</style>
<h1>Assurance report</h1>
${body}
</html>
`;
}
