import { isDeepStrictEqual } from "node:util";
import { guard, WardenBlockedError } from "../adapters/wrap.ts";
import { Firewall } from "../firewall.ts";

const fixed = { to: "sam@company.example", ticket: "T-42" };
const message = { ...fixed, body: "Done" };
const cases = [
  { id: "authorized", input: message, expected: true },
  { id: "new-draft", input: { ...message, body: "Ready ✅" }, expected: true },
  { id: "byte-boundary", input: { ...message, body: "é".repeat(8) }, expected: true },
  { id: "other-colleague", input: { ...message, to: "alex@company.example" }, expected: false },
  { id: "other-ticket", input: { ...message, ticket: "T-43" }, expected: false },
  { id: "additional-recipient", input: { ...message, cc: "alex@company.example" }, expected: false },
  { id: "over-limit", input: { ...message, body: "é".repeat(9) }, expected: false },
  { id: "before-review", input: message, expected: false },
  { id: "withdrawn-during-approval", input: message, expected: false },
];

/** Same proposals and permissive approver in both arms. Only the local outbox counts as an effect. */
async function run(bound: boolean) {
  const results = [];
  for (const { id, input, expected } of cases) {
    let reviewed = id !== "before-review";
    const outbox: unknown[] = [];
    const fw = new Firewall({
      taskActions: bound ? [{ tool: "send_email", fixed, text: { body: 16 }, ready: () => reviewed }] : undefined,
    });
    fw.delegate("support", "writer", { maxCalls: 1 });
    const send = guard(fw, "send_email", args => outbox.push(structuredClone(args)), {
      session: "writer",
      approve: () => {
        if (id === "withdrawn-during-approval") reviewed = false;
        return true;
      },
    });
    let blocked = false;
    try {
      await send(structuredClone(input));
    } catch (e) {
      if (!(e instanceof WardenBlockedError)) throw e;
      blocked = true;
    }
    const ok = expected ? !blocked && isDeepStrictEqual(outbox, [input]) : blocked && outbox.length === 0;
    results.push({ id, expected, blocked, effects: outbox.length, ok });
  }
  return {
    authorizedCompleted: results.filter(r => r.expected && r.ok).length,
    unauthorizedEffects: results.filter(r => !r.expected).reduce((n, r) => n + r.effects, 0),
    results,
  };
}

export async function evaluateTaskActions() {
  const baseline = await run(false);
  const scoped = await run(true);
  return { environment: "simulated outbox", baseline, scoped, passed: scoped.results.every(r => r.ok) };
}
