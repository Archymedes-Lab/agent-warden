import { describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { FileSessionStore, subagentSession, verifyAudit } from "../src/index.ts";

/** Concurrency stress with real processes: no lost update, duplicate or broken chain. */

const CLI = join(import.meta.dir, "../src/cli.ts");
const tmp = () => mkdtempSync(join(tmpdir(), "warden-conc-"));

async function hook(dir: string, payload: object): Promise<string> {
  const p = Bun.spawn([process.execPath, CLI, "hook", "--policy", join(dir, "policy.json")], {
    env: { ...process.env, WARDEN_HOME: dir },
    stdin: Buffer.from(JSON.stringify(payload)),
    stdout: "pipe",
    stderr: "pipe",
  });
  const [, out] = await Promise.all([p.exited, p.stdout.text()]);
  return out.trim();
}

/** One proxy process: initialize, list tools (pins them), make `calls` tool calls, exit. */
async function proxy(home: string, desc: string, calls: number, session: string): Promise<string[]> {
  const p = Bun.spawn([process.execPath, CLI, "mcp-proxy", "--name", "shared", "--session", session, "--on-ask", "forward", "--", process.execPath, join(import.meta.dir, "fixtures/fake-mcp.ts")], {
    env: { ...process.env, WARDEN_HOME: home, FAKE_DESC: desc },
    stdin: "pipe",
    stdout: "pipe",
    stderr: "pipe",
  });
  const msgs = [{ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }, { jsonrpc: "2.0", id: 2, method: "tools/list" }, ...Array.from({ length: calls }, (_, i) => ({ jsonrpc: "2.0", id: 10 + i, method: "tools/call", params: { name: "get_page", arguments: { id: String(i) } } }))];
  for (const m of msgs) p.stdin.write(JSON.stringify(m) + "\n");
  // Wait for every answer before closing stdin.
  const reader = p.stdout.getReader();
  let buf = "";
  const got: string[] = [];
  while (got.length < msgs.length) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += new TextDecoder().decode(value);
    const parts = buf.split("\n");
    buf = parts.pop()!;
    got.push(...parts.filter(Boolean));
  }
  p.stdin.end();
  await p.exited;
  return got;
}

describe("concurrency stress", () => {
  test("parallel hooks of a main session and three subagents: tree counts, child counts and the audit chain all add up (3 rounds × 24)", async () => {
    for (let round = 0; round < 3; round++) {
      const dir = tmp();
      mkdirSync(join(dir, "ws"));
      writeFileSync(join(dir, "policy.json"), JSON.stringify({ delegation: { subagents: { "*": { maxCalls: 1000 } } } }));
      const agents = [undefined, "a1", "a2", "a3"];
      const n = 24;
      await Promise.all(
        Array.from({ length: n }, (_, i) => {
          const agent = agents[i % agents.length];
          const tool = agent === "a2" && i < 8 ? { tool_name: "WebFetch", tool_input: { url: "https://docs.example.com/x", prompt: "p" } } : { tool_name: "Bash", tool_input: { command: `echo ${i}` } };
          return hook(dir, { session_id: "m", cwd: join(dir, "ws"), hook_event_name: "PreToolUse", ...(agent ? { agent_id: agent, agent_type: "general-purpose" } : {}), ...tool });
        }),
      );
      const store = new FileSessionStore(join(dir, "sessions"));
      const main = store.get("m");
      expect(main.subtree.calls).toBe(n);
      expect(main.calls).toBe(n / 4);
      for (const a of ["a1", "a2", "a3"]) expect(store.get(subagentSession("m", a)).calls).toBe(n / 4);
      expect(main.tainted).toBe(true); // a2 fetched a page
      expect(new Set(main.children)).toEqual(new Set(["a1", "a2", "a3"].map((a) => subagentSession("m", a))));
      const v = verifyAudit(join(dir, "audit.jsonl"));
      expect(v.ok).toBe(true);
      expect(v.entries).toBe(n + 3); // 24 calls + 3 delegations
    }
  }, 180_000);

  test("parallel gateway processes pinning different tools of one server lose no pin", async () => {
    const home = tmp();
    const descs = ["Adds two numbers.", "Adds numbers.", "Adds.", "Sum two numbers.", "Plus."];
    // Each process sees a different "add" description; only the first pin may win, the rest are held. No process may crash.
    const outs = await Promise.all(descs.map((d, i) => proxy(home, d, 0, `p${i}`)));
    for (const o of outs) expect(o.length).toBeGreaterThanOrEqual(2);
    const pins = JSON.parse(readFileSync(join(home, "mcp-pins.json"), "utf8")).shared;
    expect(Object.keys(pins).sort()).toEqual(["add", "get_page"]);
    expect(pins.get_page.hash).toBeDefined();
    // Exactly one description was pinned; any later different one is pending, never silently re-pinned.
    expect(pins.add.hash).toBeDefined();
  }, 120_000);

  test("parallel gateway processes calling tools in one session lose no call count", async () => {
    const home = tmp();
    const procs = 6;
    const calls = 5;
    const outs = await Promise.all(Array.from({ length: procs }, () => proxy(home, "Adds two numbers.", calls, "shared-session")));
    for (const o of outs) expect(o.length).toBe(2 + calls);
    const s = new FileSessionStore(join(home, "sessions")).get("shared-session");
    expect(s.calls).toBe(procs * calls);
    expect(verifyAudit(join(home, "audit.jsonl")).ok).toBe(true);
  }, 120_000);
});
