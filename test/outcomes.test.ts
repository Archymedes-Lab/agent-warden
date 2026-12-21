import { expect, test } from "bun:test";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog, auditOutcomes, Firewall, guard, WardenBlockedError, WardenOutcomeError } from "../src/index.ts";

function setup() {
  const dir = mkdtempSync(join(tmpdir(), "warden-outcome-"));
  const path = join(dir, "events.jsonl");
  const audit = new AuditLog(path, "test-key");
  const fw = new Firewall({ audit, policy: { rules: [{ id: "review", when: { tool: "save_note" }, verdict: "ask" }] }, taskActions: [{ tool: "save_note", fixed: { ticket: 42 }, text: { body: 50 } }] });
  fw.delegate("root", "writer");
  return { fw, path, dir, audit, report: () => auditOutcomes(path, "test-key") };
}
const options = { session: "writer", approve: () => true };
const note = { ticket: 42, body: "reviewed" };

test("a destination readback confirms the authorized data, independently of the return value", async () => {
  const { fw, dir, report, path } = setup();
  const dest = join(dir, "ticket.json");
  const save = guard(fw, "save_note", (input: typeof note) => {
    writeFileSync(dest, JSON.stringify(input), { flag: "wx" });
    input.body = "mutated by tool";
    return "private-result";
  }, {
    ...options,
    verify: async expected => readFileSync(dest, "utf8") === JSON.stringify(expected),
  });
  await expect(save({ ...note, ticket: 7 })).rejects.toBeInstanceOf(WardenBlockedError);
  expect(await save(note)).toBe("private-result");
  expect(report()).toMatchObject({ verified: 1, blocked: 1, unresolved: 0 });
  expect(readFileSync(path, "utf8")).not.toContain("private-result");
  expect(() => auditOutcomes(path, "wrong")).toThrow(/verification failed/);
  writeFileSync(path, readFileSync(path, "utf8").replace('"verified"', '"unconfirmed"'));
  expect(report).toThrow(/verification failed/);
});

test("reported success without an effect and failed lookups remain unresolved", async () => {
  const { fw, report, path } = setup();
  let invoked = 0;
  for (const verify of [() => false, () => { throw new Error("private-lookup"); }]) {
    const save = guard(fw, "save_note", () => { invoked++; return "ok"; }, { ...options, verify });
    await expect(save(note)).rejects.toBeInstanceOf(WardenOutcomeError);
  }
  expect(invoked).toBe(2);
  expect(report().operations.map(o => o.status)).toEqual(["unconfirmed", "verification_error"]);
  expect(readFileSync(path, "utf8")).not.toContain("private-lookup");
});

test("concurrent operations stay separate, with unresolved dispatches visible before completion", async () => {
  const { fw, report } = setup();
  let finish!: () => void;
  const gate = new Promise<void>(resolve => { finish = resolve; });
  let entered!: () => void;
  const started = new Promise<void>(resolve => { entered = resolve; });
  const slow = guard(fw, "save_note", async () => { entered(); await gate; }, { ...options, verify: () => true });
  const failed = guard(fw, "save_note", () => { throw new Error("tool failed"); }, { ...options, verify: () => true });
  const pending = slow(note);
  await started;
  await expect(failed(note)).rejects.toThrow("tool failed");
  expect(report().operations.map(o => o.status)).toEqual(["dispatch", "tool_error"]);
  finish();
  await pending;
  expect(report()).toMatchObject({ unresolved: 1, verified: 1 });
});

test("rejected approval never reaches dispatch or verification", async () => {
  const { fw, report } = setup();
  const save = guard(fw, "save_note", () => { throw new Error("unexpected"); }, {
    ...options, approve: () => false, verify: () => { throw new Error("unexpected"); },
  });
  await expect(save(note)).rejects.toBeInstanceOf(WardenBlockedError);
  expect(report().operations.map(o => o.status)).toEqual(["blocked"]);
});
