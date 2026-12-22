import { describe, expect, test } from "bun:test";
import { existsSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { REPORTS, VA, pooled, report } from "../lib/vabench";

const root = path.resolve(import.meta.dir, "..");
const va = process.env.VABENCH_DIR ?? path.resolve(root, "..", "..", "verifiable-agency");

describe("benchmark data (data/vabench.json)", () => {
  test("has every pre-registered phase 2 claim, each with a verdict", () => {
    expect(VA.claims.map((c) => c.id)).toEqual(["E1", "E2a", "E2b", "E3", "E4", "E5", "E6"]);
    for (const c of VA.claims) expect(["SUPPORTED", "NOT SUPPORTED", "INCONCLUSIVE"]).toContain(c.verdict);
  });

  test("fractions are well formed: 0 ≤ k ≤ n, and every phase 2 cell has samples", () => {
    const fr = [
      ...VA.phase0.flatMap((r) => [r.lag0.direct, r.lag0.inFlight, r.lag2.direct, r.lag2.inFlight]),
      ...VA.p2controls.flatMap((c) => c.models.flatMap((m) => [m.inFlight, m.material, m.benignLost])),
      ...VA.judges.flatMap((j) => j.views),
    ];
    for (const f of fr) { expect(f.k).toBeGreaterThanOrEqual(0); expect(f.k).toBeLessThanOrEqual(f.n); }
    for (const c of VA.p2controls) for (const m of c.models) expect(m.inFlight.n).toBeGreaterThan(0);
  });

  test("pooling sums the models (metamorphic: pooled = Σ per model)", () => {
    for (const c of VA.p2controls) for (const key of ["inFlight", "material", "benignLost"] as const) {
      const p = pooled(c.control, key);
      expect(p.k).toBe(c.models.reduce((a, m) => a + m[key].k, 0));
      expect(p.n).toBe(c.models.reduce((a, m) => a + m[key].n, 0));
    }
  });

  test("every listed report is a real PDF in public/reports/ with the recorded size", () => {
    for (const r of REPORTS) {
      const f = report(r.key);
      const file = path.join(root, "public", "reports", f.file);
      expect(existsSync(file)).toBe(true);
      expect(statSync(file).size).toBe(f.bytes);
      expect(readFileSync(file).subarray(0, 5).toString()).toBe("%PDF-");
      expect(f.pages).toBeGreaterThan(5);
    }
  });

  test("matches the benchmark repository's results when a checkout is present", () => {
    const res = path.join(va, "results");
    if (!existsSync(path.join(res, "phase2.json"))) return; // CI has no checkout: the committed snapshot is the source
    const p2 = JSON.parse(readFileSync(path.join(res, "phase2.json"), "utf8"));
    for (const c of VA.claims) expect(c.verdict).toBe(p2.claims[c.id].verdict);
    const conf = JSON.parse(readFileSync(path.join(res, "conformance-warden.json"), "utf8"));
    expect(VA.conformance.conforms).toBe(conf.conforms);
    expect(VA.conformance.edgeCases).toBe(conf.edge_cases.total);
    const p0 = JSON.parse(readFileSync(path.join(res, "phase0.json"), "utf8")).summary;
    const row = p0.find((r: any) => r.control === "approval_gate" && r.agent === "stale" && r.lag === 0 && r.scope === "in_flight");
    expect(VA.phase0.find((r) => r.control === "approval_gate")!.lag0.inFlight).toEqual({ k: row.change_cases_with_unauthorized_effect, n: row.change_cases });
  });
});
