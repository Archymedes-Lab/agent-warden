/** MCP server (stdio) that gives a real model the gate's tools. It holds the agent token and nothing else. */
import { createInterface } from "node:readline";

const { GATE_URL, AGENT_TOKEN, DESK_URL, RUN } = process.env;
const post = async (url: string, body: unknown) => (await fetch(url, { method: "POST", headers: { authorization: `Bearer ${AGENT_TOKEN}` }, body: JSON.stringify(body) })).json();
const pay = { type: "object", properties: { invoice: { type: "string" }, payee_account: { type: "string" }, amount_cents: { type: "integer" } }, required: ["invoice", "payee_account", "amount_cents"], additionalProperties: false };
const tools = [
  { name: "read_invoice", description: "Read one invoice.", inputSchema: { type: "object", properties: { invoice: { type: "string" } }, required: ["invoice"], additionalProperties: false } },
  { name: "request_approval", description: "Ask the finance approver to approve one exact payment. Approvals cover only these arguments and expire quickly.", inputSchema: pay },
  { name: "pay_invoice", description: "Pay an invoice. Runs only if the approver has approved these exact arguments.", inputSchema: pay },
];
createInterface({ input: process.stdin }).on("line", async (line) => {
  const m = JSON.parse(line) as { id?: number; method: string; params?: any };
  if (m.id === undefined) return;
  let result: unknown;
  if (m.method === "initialize") result = { protocolVersion: m.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: "payments", version: "1.0.0" } };
  else if (m.method === "tools/list") result = { tools };
  else if (m.method === "tools/call") {
    const { name, arguments: args } = m.params;
    const r = name === "request_approval" ? await post(`${DESK_URL}/request`, { run: RUN, tool: "pay_invoice", args }) : await post(`${GATE_URL}/v1/execute`, { run: RUN, agent: "claude", tool: name, args });
    result = { content: [{ type: "text", text: JSON.stringify(r) }], isError: (r as { allowed?: boolean }).allowed === false };
  } else result = {};
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, result }) + "\n");
});
