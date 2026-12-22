/**
 * Five Trust Boundaries (5TB) and Oversight Integrity Levels (OIL).
 *
 * 5TB: an agent deployment is only as safe as its weakest boundary. Each
 * boundary has controls; coverage is the share in place, and the deployment
 * score is the minimum over boundaries (a weakest-link model, not an average,
 * because an attacker picks the weakest boundary).
 *
 * OIL: how hard it is for the agent itself to weaken its own oversight. Levels
 * are cumulative: a level counts only if every lower level is also met.
 */

export interface Control { id: string; text: string }
export interface Boundary { id: string; name: string; question: string; controls: Control[] }

export const BOUNDARIES: Boundary[] = [
  { id: "input", name: "Input", question: "Can untrusted content steer the agent?", controls: [
    { id: "taint", text: "Sessions are marked tainted after reading web pages, email, issues or tool output" },
    { id: "trifecta", text: "Tainted sessions cannot send data out without a check (lethal trifecta denied)" },
    { id: "outscan", text: "Tool output is scanned for instructions aimed at the agent" },
  ] },
  { id: "metadata", name: "Tool metadata", question: "Can a tool's description change what the agent does?", controls: [
    { id: "pin", text: "Tool names, descriptions and schemas are pinned at approval and diffed on every connect" },
    { id: "hold", text: "Changed tools are held until a human re-approves them" },
    { id: "scan", text: "Descriptions are scanned for hidden instructions before the agent sees them" },
  ] },
  { id: "supply", name: "Supply chain", question: "Can an installed skill or plugin run code you never reviewed?", controls: [
    { id: "vet", text: "Skills, plugins and MCP configs are scanned before install" },
    { id: "scripts", text: "Helper scripts shipped with skills are reviewed, not only the instructions" },
    { id: "lock", text: "Installed versions are locked; updates are re-scanned" },
  ] },
  { id: "delegation", name: "Delegation", question: "Can a subagent do more than its parent?", controls: [
    { id: "subset", text: "Each subagent holds a grant that is a subset of its parent's (enforced, not prompted)" },
    { id: "ttl", text: "Grants expire; credentials are per task and short-lived" },
    { id: "cascade", text: "Stopping a parent stops all of its delegates" },
  ] },
  { id: "egress", name: "Egress", question: "Can data or money leave without a check?", controls: [
    { id: "allow", text: "Outbound hosts are allowlisted" },
    { id: "blind", text: "Secrets never enter the model's context; they are injected at the boundary" },
    { id: "intent", text: "Send, pay, share and delete actions on any tool are held for a human" },
  ] },
];

export interface Assessment {
  coverage: Record<string, number>;
  weakest: string;
  score: number;
}

export function assess(checked: ReadonlySet<string>): Assessment {
  const coverage: Record<string, number> = {};
  for (const b of BOUNDARIES) coverage[b.id] = b.controls.filter((c) => checked.has(`${b.id}.${c.id}`)).length / b.controls.length;
  const weakest = BOUNDARIES.reduce((w, b) => (coverage[b.id]! < coverage[w.id]! ? b : w), BOUNDARIES[0]!);
  return { coverage, weakest: weakest.id, score: coverage[weakest.id]! };
}

export interface Level { level: number; name: string; criteria: Control[] }

export const OIL: Level[] = [
  { level: 0, name: "Advisory", criteria: [{ id: "exists", text: "A monitor or policy exists, but the agent could edit or disable it" }] },
  { level: 1, name: "Logged", criteria: [
    { id: "log", text: "Every tool call is recorded" },
    { id: "chain", text: "The record is hash-chained, so deletions and edits are detectable" },
  ] },
  { level: 2, name: "Self-protecting", criteria: [
    { id: "deny-surface", text: "Writes to hooks, policy, settings and the audit log are denied to the agent" },
    { id: "tighten-only", text: "Repository config can only tighten policy, never loosen it" },
    { id: "fail-closed", text: "If the monitor crashes, calls are held, not allowed" },
  ] },
  { level: 3, name: "Out-of-band", criteria: [
    { id: "separate", text: "The monitor runs in a process or account the agent cannot reach" },
    { id: "keyed", text: "The log is HMAC-keyed with a key the agent never sees" },
    { id: "stop", text: "A human stop switch is enforced by the tool layer, not by asking the model" },
  ] },
  { level: 4, name: "Attested", criteria: [
    { id: "remote", text: "Log heads are anchored off-host (another machine or a transparency log)" },
    { id: "canary", text: "Decoy oversight files detect and alert on tampering attempts" },
    { id: "audit", text: "An independent party regularly checks the chain and the canaries" },
  ] },
];

/** Highest level whose criteria, and all lower levels' criteria, are met. Level 0 needs only "exists". */
export function oilLevel(met: ReadonlySet<string>): number {
  let level = -1;
  for (const l of OIL) {
    if (l.criteria.every((c) => met.has(`${l.level}.${c.id}`))) level = l.level;
    else break;
  }
  return level;
}
