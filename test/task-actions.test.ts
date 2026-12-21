import { expect, test } from "bun:test";
import { Firewall, guard, McpGateway, MemoryPinStore, WardenBlockedError } from "../src/index.ts";
import { evaluateTaskActions } from "../src/evals/actions.ts";

const tool = "send_email";
const input = { to: ["sam@company.example"], body: "Hi" };
const action = { tool, fixed: { to: input.to }, text: { body: 4 } };

test("task actions bind exact nested values and require every declared field", () => {
  const config = structuredClone(action);
  const fw = new Firewall({ taskActions: [config] });
  config.fixed.to.push("other@company.example");
  config.text.body = 100;
  expect(fw.peek({ tool, input }).verdict).toBe("ask");
  expect(fw.peek({ tool, input: { ...input, body: "😃" } }).verdict).toBe("ask");
  for (const args of [
    { ...input, to: config.fixed.to }, { ...input, cc: [] }, { to: input.to },
    { body: "Hi" }, { ...input, body: 42 }, { ...input, body: "😃!" },
    { ...input, body: { text: "Hi" } }, JSON.parse('{"to":["sam@company.example"],"__proto__":1}'),
  ]) {
    expect(fw.peek({ tool, input: args }).verdict).toBe("deny");
  }
  expect(fw.peek({ tool: "send_note", input }).verdict).toBe("deny");
});

test("invalid or empty scopes fail closed, and exact calls still restrict actions", () => {
  for (const text of [{ body: 0 }, { body: 1.5 }, { body: Infinity }, { to: 3 }] as Record<string, number>[])
    expect(() => new Firewall({ taskActions: [{ ...action, text }] })).toThrow();
  expect(() => new Firewall({ taskActions: [{ ...action, fixed: { id: undefined } }] })).toThrow();
  for (const opts of [{ taskActions: [] }, { taskActions: [action], allowedCalls: [] }])
    expect(new Firewall(opts).check({ tool, input }).verdict).toBe("deny");
});

test("host exceptions deny before approval without exposing private details", async () => {
  const fw = new Firewall({ taskActions: [{ ...action, ready: () => { throw new Error("private"); } }] });
  const d = fw.check({ tool, input });
  expect(d.verdict).toBe("deny");
  expect(JSON.stringify(d)).not.toContain("private");
  let approvals = 0;
  const send = guard(fw, tool, () => {}, { approve: () => { approvals++; return true; } });
  await expect(send(input)).rejects.toBeInstanceOf(WardenBlockedError);
  expect(approvals).toBe(0);
});

test("delegates need both the host prerequisite and a compatible grant", () => {
  const fw = new Firewall({ taskActions: [{ ...action, ready: session => session === "writer" }], delegationKey: "test" });
  fw.delegate("root", "writer");
  expect(fw.peek({ tool, input }, { session: "writer" }).verdict).toBe("ask");
  expect(fw.peek({ tool, input }, { session: "root" }).verdict).toBe("deny");
  expect(() => fw.issueToken("writer")).toThrow(/local host/);
  fw.delegate("root", "writer", { kinds: ["read"] });
  expect(fw.peek({ tool, input }, { session: "writer" }).verdict).toBe("deny");
});

test("MCP forwards only the permitted argument shape, even when forwarding asks", () => {
  const fw = new Firewall({ taskActions: [{ ...action, tool: "mcp__mail__send_email" }, { tool: "mcp__mail__ping", fixed: {} }] });
  const gw = new McpGateway({ server: "mail", pins: new MemoryPinStore(), fw, onAsk: "forward" });
  const call = (id: number, name: string, args: unknown) =>
    gw.fromClient({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } });
  expect(call(1, tool, input).toServer).toBeDefined();
  expect(call(2, tool, { ...input, cc: [] }).toServer).toBeUndefined();
  expect(call(3, "ping", []).toClient?.error).toBeDefined();
  expect(call(4, "ping", null).toClient?.error).toBeDefined();
  expect(call(5, "ping", {}).toServer).toBeDefined();
});

test("paired effects include both completion and refusal, including revocation while waiting", async () => {
  const result = await evaluateTaskActions();
  expect(result.passed).toBe(true);
  expect(result.baseline.unauthorizedEffects).toBe(6);
  expect(result.scoped.unauthorizedEffects).toBe(0);
  expect(result.scoped.authorizedCompleted).toBe(3);
});
