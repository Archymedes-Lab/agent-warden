import { expect, test } from "bun:test";
import bundle from "../data/assurance/bundle.json";
import effects from "../data/assurance/effects.json";
import trust from "../data/assurance/trust.json";
import { verifyBundle } from "../lib/assurance/verify";

test("the published sample verifies, and the page's altered versions do not", async () => {
  const v = await verifyBundle(bundle, { trust, effects });
  expect(v.verdict).toBe("verified");
  expect(v.operations.some((o) => o.model?.startsWith("claude-") && o.tool === "pay_invoice" && o.verdict === "allow")).toBe(true);
  const cut = { ...bundle, files: { ...bundle.files, "ledger.jsonl": bundle.files["ledger.jsonl"].split("\n").filter((_, i) => i !== 9).join("\n") } };
  expect((await verifyBundle(cut, { trust, effects })).verdict).toBe("failed");
  expect((await verifyBundle(bundle, { trust, effects: [...effects, { operation: null, tool: "pay_invoice", args_sha256: "0" }] })).findings.map((f) => f.code)).toEqual(["bypass"]);
  expect((await verifyBundle(bundle)).verdict).toBe("unpinned");
});
