import { expect, test } from "bun:test";
import fc from "fast-check";
import { assess, BOUNDARIES, OIL, oilLevel } from "../lib/boundaries";

const all = BOUNDARIES.flatMap((b) => b.controls.map((c) => `${b.id}.${c.id}`));
const allOil = OIL.flatMap((l) => l.criteria.map((c) => `${l.level}.${c.id}`));

test("weakest link: score is the minimum coverage and adding a control never lowers it", () => {
  fc.assert(fc.property(fc.subarray(all), fc.constantFrom(...all), (s, extra) => {
    const a = assess(new Set(s));
    expect(a.score).toBe(Math.min(...Object.values(a.coverage)));
    expect(assess(new Set([...s, extra])).score).toBeGreaterThanOrEqual(a.score);
  }));
  expect(assess(new Set(all)).score).toBe(1);
});
test("OIL is cumulative: a higher level without a lower one does not count", () => {
  fc.assert(fc.property(fc.subarray(allOil), (s) => {
    const l = oilLevel(new Set(s));
    for (let k = 0; k <= l; k++) for (const c of OIL[k]!.criteria) expect(s).toContain(`${k}.${c.id}`);
  }));
  expect(oilLevel(new Set(allOil.filter((x) => !x.startsWith("1."))))).toBe(0);
  expect(oilLevel(new Set(allOil))).toBe(4);
});
