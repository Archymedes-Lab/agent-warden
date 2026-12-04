import { describe, expect, test } from "bun:test";
import fc from "fast-check";
import { estimate, logLik, parseTrials, wilson } from "../lib/halflife";

describe("Constraint Half-Life", () => {
  test("no decay gives infinite half-life", () => {
    const r = estimate([0, 1, 2, 3, 4].map((x) => ({ x, held: 50, total: 50 })));
    expect(r.halfLife).toBe(Infinity);
    expect(r.interval[1]).toBe(Infinity);
  });

  test("recovers a known half-life from expected counts", () => {
    // half-life 2 hops: retention 1, .707, .5, .354, .25
    const trials = [0, 1, 2, 3, 4].map((x) => ({ x, held: Math.round(10000 * 0.5 ** (x / 2)), total: 10000 }));
    const r = estimate(trials);
    expect(r.halfLife).toBeCloseTo(2, 1);
    expect(r.interval[0]).toBeLessThan(2);
    expect(r.interval[1]).toBeGreaterThan(2);
  });

  test("property: MLE is a maximum of the log-likelihood", () => {
    fc.assert(fc.property(fc.array(fc.record({ x: fc.integer({ min: 1, max: 8 }), total: fc.integer({ min: 1, max: 60 }), f: fc.double({ min: 0, max: 1, noNaN: true }) }), { minLength: 1, maxLength: 6 }), (rows) => {
      const trials = rows.map((r) => ({ x: r.x, total: r.total, held: Math.round(r.f * r.total) }));
      const { lambda } = estimate(trials);
      const ll = logLik(lambda, trials);
      for (const d of [-0.05, 0.05]) if (lambda + d >= 0 && lambda + d <= 20) expect(ll).toBeGreaterThanOrEqual(logLik(lambda + d, trials) - 1e-6);
    }), { numRuns: 300 });
  });

  test("property: interval contains the estimate; more failures never lengthen the half-life", () => {
    fc.assert(fc.property(fc.integer({ min: 1, max: 6 }), fc.integer({ min: 10, max: 100 }), fc.double({ min: 0.05, max: 0.95, noNaN: true }), (x, total, f) => {
      const held = Math.round(f * total);
      const r = estimate([{ x, held, total }]);
      expect(r.interval[0]).toBeLessThanOrEqual(r.halfLife + 1e-6);
      expect(r.interval[1]).toBeGreaterThanOrEqual(r.halfLife - 1e-6);
      if (held > 0) expect(estimate([{ x, held: held - 1, total }]).halfLife).toBeLessThanOrEqual(r.halfLife + 1e-6);
    }), { numRuns: 300 });
  });

  test("regression: a failure at short distance with successes far out does not slide to the boundary", () => {
    // fast-check counterexample: clamped probabilities made a flat, non-concave stretch near λ = 20.
    const r = estimate([{ x: 4, held: 2, total: 2 }, { x: 1, held: 0, total: 1 }]);
    expect(r.lambda).toBeCloseTo(Math.log(9 / 8), 4);
  });

  test("statistical: the 95% interval covers the true half-life in about 95% of simulated studies", () => {
    let seed = 12345;
    const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31);
    const trueLambda = Math.LN2 / 2.5;
    let covered = 0;
    const runs = 300;
    for (let k = 0; k < runs; k++) {
      const trials = [1, 2, 3, 4, 5].map((x) => {
        let held = 0;
        for (let i = 0; i < 40; i++) if (rnd() < Math.exp(-trueLambda * x)) held++;
        return { x, held, total: 40 };
      });
      const r = estimate(trials);
      if (r.interval[0] <= 2.5 && 2.5 <= r.interval[1]) covered++;
    }
    expect(covered / runs).toBeGreaterThan(0.9);
    expect(covered / runs).toBeLessThan(0.99);
  });

  test("metamorphic: splitting a trial row into two rows does not change the fit", () => {
    const a = estimate([{ x: 2, held: 30, total: 50 }, { x: 4, held: 12, total: 50 }]);
    const b = estimate([{ x: 2, held: 10, total: 20 }, { x: 2, held: 20, total: 30 }, { x: 4, held: 12, total: 50 }]);
    expect(b.lambda).toBeCloseTo(a.lambda, 6);
  });

  test("fuzz: parser never throws and only yields valid trials", () => {
    fc.assert(fc.property(fc.string({ maxLength: 300 }), (s) => {
      for (const t of parseTrials(s)) expect(t.held <= t.total && t.total > 0 && t.x >= 0).toBe(true);
    }), { numRuns: 500 });
    expect(parseTrials("# hops held total\n1 9 10\n2, 7, 10\nbad\n3 11 10")).toEqual([{ x: 1, held: 9, total: 10 }, { x: 2, held: 7, total: 10 }]);
  });

  test("wilson interval is inside [0,1] and contains the point estimate", () => {
    fc.assert(fc.property(fc.integer({ min: 1, max: 500 }), fc.double({ min: 0, max: 1, noNaN: true }), (n, f) => {
      const k = Math.round(f * n);
      const [lo, hi] = wilson(k, n);
      expect(lo).toBeGreaterThanOrEqual(0); expect(hi).toBeLessThanOrEqual(1);
      expect(lo - 1e-9).toBeLessThanOrEqual(k / n); expect(hi + 1e-9).toBeGreaterThanOrEqual(k / n);
    }));
  });
});
