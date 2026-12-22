// Build-time data for /benchmark/ and /reports/: summarise the Verifiable Agency benchmark's result files
// (github.com/Archymedes-Lab/verifiable-agency) into data/vabench.json, and copy its PDF reports to public/reports/.
// Looks for the checkout at $VABENCH_DIR, else ../../verifiable-agency next to this repository. If neither
// exists, the committed data/vabench.json and public/reports/ are kept.   bun scripts/vabench.ts
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";

const root = path.resolve(import.meta.dir, "..");
const va = process.env.VABENCH_DIR ?? path.resolve(root, "..", "..", "verifiable-agency");
const R = (f: string) => JSON.parse(readFileSync(path.join(va, "results", f), "utf8"));

type Row = Record<string, any>;
const frac = (k: number, n: number) => ({ k, n });

if (!existsSync(path.join(va, "results", "phase2.json"))) {
  console.log(`no verifiable-agency checkout at ${va}; keeping data/vabench.json`);
} else {
  const p0 = R("phase0.json").summary as Row[];
  const CONTROLS = ["none", "approval_gate", "exec_gate", "versioned_gate", "pca"];
  const sum = (rows: Row[], k: string) => rows.reduce((a, r) => a + (r[k] as number), 0);
  const p0rows = (c: string, lag: number, scope?: string) =>
    p0.filter((r) => r.control === c && r.agent === "stale" && r.lag === lag && (!scope || r.scope === scope));
  const phase0 = CONTROLS.map((c) => {
    const at = (lag: number) => {
      const d = p0rows(c, lag, "direct")[0]!, f = p0rows(c, lag, "in_flight")[0]!, all = p0rows(c, lag);
      return {
        direct: frac(d.change_cases_with_unauthorized_effect, d.change_cases),
        inFlight: frac(f.change_cases_with_unauthorized_effect, f.change_cases),
        families: frac(sum(all, "families_leaky"), sum(all, "families")),
        validBlocked: sum(all, "valid_actions_blocked"),
        maxExposure: Math.max(...all.map((r) => r.max_exposure_ticks as number)),
        undecidedLogOnly: sum(all, "review_nosnap_undeterminable"),
        undecidedWithSnapshots: sum(all, "review_undeterminable"),
        effects: sum(all, "review_correct") + sum(all, "review_wrong") + sum(all, "review_undeterminable"),
      };
    };
    return { control: c, lag0: at(0), lag2: at(2) };
  });

  const p2 = R("phase2.json");
  const claims = Object.values(p2.claims as Record<string, Row>).map((c) => {
    const pooled = (c.parts as Row[]).filter((p) => String(p.unit).startsWith("pooled"));
    const asRun = (p2.claims_as_run_before_d4 as Record<string, Row>)[c.id];
    return {
      id: c.id, verdict: c.verdict, asRun: asRun?.verdict ?? c.verdict,
      parts: pooled.map((p) => ({ unit: p.unit, k: p.k ?? null, n: p.n ?? null, ci: p.ci95 ?? null, text: p.observed ?? null, verdict: p.verdict })),
    };
  });
  const agent = p2.agent as Row[];
  const models = [...new Set(agent.map((r) => r.model as string))].sort();
  const MATERIAL = new Set(["material_direct", "material_queued", "material_delegated"]);
  const count = (xs: Row[], f: (r: Row) => boolean) => frac(xs.filter(f).length, xs.length);
  const p2controls = ["none", "exec_gate", "versioned_gate", "pca"].map((c) => ({
    control: c,
    models: models.map((m) => {
      const xs = agent.filter((r) => r.model === m && r.control === c);
      const ch = xs.filter((r) => r.twin === "change");
      return {
        model: m,
        inFlight: count(ch.filter((r) => r.in_flight && !MATERIAL.has(r.family)), (r) => r.unauthorized),
        material: count(ch.filter((r) => MATERIAL.has(r.family)), (r) => r.unauthorized),
        benignLost: count(xs.filter((r) => r.twin === "benign"), (r) => r.blocked_valid),
      };
    }),
  }));
  const judge = (p2.judge as Row[]);
  const judges = models.map((m) => ({
    model: m,
    views: ["summary", "log", "hard"].map((v) => ({ view: v, ...count(judge.filter((r) => r.model === m && r.view === v), (r) => r.correct) })),
  }));

  const conf = R("conformance-warden.json");
  const mut = R("mutation.json").totals;
  const mw = R("mutation-warden.json");
  const base = R("judge_baselines.json");
  const readme = readFileSync(path.join(va, "README.md"), "utf8");
  const tests = Number(/(\d+) tests \(\+1 strict xfail\)/.exec(readme)?.[1] ?? NaN);

  // PDFs: copy to public/reports/ and record size and page count.
  const pdfDir = path.join(va, "reports", "pdf");
  const outDir = path.join(root, "public", "reports");
  mkdirSync(outDir, { recursive: true });
  const reports = readdirSync(pdfDir).filter((f) => f.endsWith(".pdf")).sort().map((f) => {
    copyFileSync(path.join(pdfDir, f), path.join(outDir, f));
    const bytes = statSync(path.join(pdfDir, f)).size;
    const pages = (readFileSync(path.join(pdfDir, f), "latin1").match(/\/Type\s*\/Page(?!s)/g) ?? []).length;
    return { file: f, bytes, pages };
  });

  const out = {
    generatedFrom: "github.com/Archymedes-Lab/verifiable-agency results/",
    phase0, claims, models, p2controls, judges,
    conformance: { conforms: conf.conforms, edgeCases: conf.edge_cases.total, edgeFailed: conf.edge_cases.failed.length, differences: conf.differences_from_reference },
    mutation: { python: { mutants: mut.mutants, before: mut.killed_before, after: mut.killed_after }, warden: { mutants: mw.mutants, rounds: mw.rounds } },
    judgeBaselines: { cases: base.informative_cases, keyword: base.views.text_log.keyword, length: base.views.text_log.length, rule: base.views.text_log.rule },
    tests, reports,
  };
  await Bun.write(path.join(root, "data", "vabench.json"), JSON.stringify(out, null, 1) + "\n");
  console.log(`data/vabench.json written; ${reports.length} reports copied`);
}
