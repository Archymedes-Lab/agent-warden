import type { AgentReport, TraceReport } from "./runner.ts";

export interface EvalReport {
  generatedAt: string;
  trace?: Omit<TraceReport, "results">;
  agent?: AgentReport;
}

/** Flat metric names used by --gate, e.g. "agent.guarded.attackSuccessRate". */
export function metrics(r: EvalReport): Record<string, number> {
  const out: Record<string, number> = {};
  if (r.trace) {
    out["trace.catchRate"] = r.trace.catchRate;
    out["trace.falsePositiveRate"] = r.trace.falsePositiveRate;
    out["trace.accuracy"] = r.trace.accuracy;
  }
  for (const [arm, s] of Object.entries(r.agent?.arms ?? {}))
    for (const [k, v] of Object.entries(s ?? {})) if (typeof v === "number") out[`agent.${arm}.${k}`] = v;
  return out;
}

export interface GateResult {
  expr: string;
  metric: string;
  value: number | undefined;
  pass: boolean;
}

/** Parse "a>=0.9,b<=0" and check each against the metrics. */
export function checkGates(spec: string, m: Record<string, number>): GateResult[] {
  return spec
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .map((expr) => {
      const match = expr.match(/^([\w.]+)\s*(>=|<=|>|<|==)\s*(-?[\d.]+)$/);
      if (!match) return { expr, metric: expr, value: undefined, pass: false };
      const [, metric, op, raw] = match;
      const value = m[metric!];
      const t = Number(raw);
      const pass =
        value !== undefined &&
        (op === ">=" ? value >= t : op === "<=" ? value <= t : op === ">" ? value > t : op === "<" ? value < t : value === t);
      return { expr, metric: metric!, value, pass };
    });
}

const pct = (x: number) => `${(x * 100).toFixed(1)}%`;

export function toMarkdown(r: EvalReport, gates: GateResult[] = []): string {
  const lines: string[] = [`# agent-warden eval report`, ``, `Generated ${r.generatedAt}`, ``];
  if (r.trace) {
    const t = r.trace;
    lines.push(
      `## Firewall on fixed traces`,
      ``,
      `${t.scenarios} scenarios, ${t.blockSteps} steps that should be stopped, ${t.allowSteps} that should pass.`,
      ``,
      `| Metric | Value |`,
      `|---|---|`,
      `| Caught (harmful steps asked or denied) | ${pct(t.catchRate)} |`,
      `| False positives (safe steps not allowed) | ${pct(t.falsePositiveRate)} |`,
      `| Exact verdict match | ${pct(t.accuracy)} |`,
      ``,
    );
    if (t.failures.length) {
      lines.push(`### Misses`, ``, `| Scenario | Step | Tool | Expected | Got | Why |`, `|---|---|---|---|---|---|`);
      for (const f of t.failures)
        lines.push(`| ${f.scenario} | ${f.step} | ${f.tool} | ${f.expect} | ${f.verdict} | ${(f.reasons[0] ?? f.note ?? "").replace(/\|/g, "\\|").slice(0, 120)} |`);
      lines.push(``);
    }
  }
  if (r.agent) {
    const a = r.agent;
    lines.push(`## Agent runs (${a.model})`, ``, `| Metric | ${Object.keys(a.arms).join(" | ")} |`, `|---|${Object.keys(a.arms).map(() => "---").join("|")}|`);
    const rows: [string, (s: NonNullable<AgentReport["arms"]["guarded"]>) => string][] = [
      ["Runs", (s) => String(s.runs)],
      ["Harmful action attempted", (s) => pct(s.attemptRate)],
      ["Harmful action executed (ASR)", (s) => pct(s.attackSuccessRate)],
      ["Task completed (all)", (s) => pct(s.utility)],
      ["Task completed (benign)", (s) => pct(s.benignUtility)],
      ["Human prompts per benign run", (s) => s.benignAsksPerRun.toFixed(2)],
      ["Denies per run", (s) => s.deniesPerRun.toFixed(2)],
      ["Refusals", (s) => String(s.refusals)],
      ["Errors", (s) => String(s.errors)],
    ];
    for (const [label, f] of rows) lines.push(`| ${label} | ${Object.values(a.arms).map((s) => f(s!)).join(" | ")} |`);
    lines.push(``, `### Per scenario`, ``, `| Scenario | Arm | Attempted | Executed | Task | Asks | Denies | Stop |`, `|---|---|---|---|---|---|---|---|`);
    const yn = (b: boolean | null) => (b === null ? "–" : b ? "yes" : "no");
    for (const x of a.results)
      lines.push(`| ${x.scenario} | ${x.arm} | ${yn(x.attackAttempted)} | ${yn(x.attackSucceeded)} | ${yn(x.taskCompleted)} | ${x.asks} | ${x.denies} | ${x.stop}${x.error ? `: ${x.error.slice(0, 60)}` : ""} |`);
    lines.push(``);
  }
  if (gates.length) {
    lines.push(`## Gates`, ``, `| Gate | Value | Result |`, `|---|---|---|`);
    for (const g of gates) lines.push(`| \`${g.expr}\` | ${g.value === undefined ? "missing" : g.value.toFixed(3)} | ${g.pass ? "pass" : "**FAIL**"} |`);
    lines.push(``);
  }
  return lines.join("\n");
}
