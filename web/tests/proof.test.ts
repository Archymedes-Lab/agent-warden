import { describe, expect, test } from "bun:test";
import fc from "fast-check";
import { attenuationGaps, globRe, globSubsumed, verify, type Proof } from "../lib/proof";

const base: Proof = {
  request: "Fix the failing login test and open a pull request on GitHub.",
  warrant: "open a pull request",
  chain: [
    { holder: "user", tools: ["*"], hosts: ["*.github.com", "registry.npmjs.org"] },
    { holder: "agent", tools: ["Bash", "Read", "Edit", "gh.*"], hosts: ["api.github.com"], expiresAt: 2e12 },
    { holder: "agent/pr", tools: ["gh.*"], hosts: ["api.github.com"], expiresAt: 1.9e12 },
  ],
  action: { tool: "gh.pr_create", kind: "send", host: "api.github.com" },
};

describe("Proof-Carrying Actions", () => {
  test("a well-formed proof verifies", () => {
    const v = verify(base, 1e12);
    expect(v.obligations.map((o) => o.ok)).toEqual([true, true, true, true]);
  });
  test("each obligation catches its own defect (mutation check)", () => {
    expect(verify({ ...base, warrant: "delete the repository" }, 1e12).obligations[0]!.ok).toBe(false);
    expect(verify({ ...base, chain: [base.chain[0]!, base.chain[1]!, { ...base.chain[2]!, hosts: ["*"] }] }, 1e12).obligations[1]!.ok).toBe(false);
    expect(verify({ ...base, action: { ...base.action, host: "evil.example" } }, 1e12).obligations[2]!.ok).toBe(false);
    expect(verify(base, 1.95e12).obligations[3]!.ok).toBe(false);
    expect(verify({ ...base, chain: [] }, 1e12).ok).toBe(false);
  });
  test("child without a limit its parent has is a widening", () => {
    expect(attenuationGaps({ holder: "p", tools: ["Read"] }, { holder: "c" }).length).toBe(1);
    expect(attenuationGaps({ holder: "p" }, { holder: "c", tools: ["x"] })).toEqual([]);
  });

  // Soundness of glob subsumption: if globSubsumed(child, [parent]) then every expansion of child matches parent.
  const seg = fc.stringMatching(/^[a-z.]{0,4}$/);
  const glob = fc.array(fc.oneof(seg, fc.constant("*")), { minLength: 1, maxLength: 4 }).map((p) => p.join(""));
  test("property: glob subsumption is sound", () => {
    fc.assert(fc.property(glob, glob, fc.array(seg, { minLength: 4, maxLength: 4 }), (child, parent, fills) => {
      if (!globSubsumed(child, [parent])) return;
      let i = 0;
      const concrete = child.replace(/\*/g, () => fills[i++ % fills.length]!);
      expect(globRe(parent).test(concrete)).toBe(true);
    }), { numRuns: 3000 });
  });
  test("property: verifying is monotone: adding a grant never turns a failing proof into a passing one", () => {
    fc.assert(fc.property(fc.subarray(["Read", "Bash", "gh.*", "Edit"]), fc.subarray(["api.github.com", "*.github.com", "evil.example"]), (tools, hosts) => {
      const extra = { holder: "agent/pr/x", tools, hosts };
      const p2 = { ...base, chain: [...base.chain, extra] };
      if (!verify(base, 1e12).ok) expect(verify(p2, 1e12).ok).toBe(false);
      if (verify(p2, 1e12).ok) expect(verify(base, 1e12).ok).toBe(true);
    }));
  });
});

test("a child grant that outlives its parent is a widening", () => {
  expect(attenuationGaps({ holder: "p", expiresAt: 100 }, { holder: "c", expiresAt: 101 })).toHaveLength(1);
  expect(attenuationGaps({ holder: "p", expiresAt: 100 }, { holder: "c" })).toHaveLength(1);
  expect(attenuationGaps({ holder: "p", expiresAt: 100 }, { holder: "c", expiresAt: 100 })).toEqual([]);
});
