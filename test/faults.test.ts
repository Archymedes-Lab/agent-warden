import { describe, expect, test } from "bun:test";
import { chmodSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { createInterface } from "node:readline";
import { FilePinStore, FileSessionStore, McpGateway, handleClaudeCodeHook, runStdioGateway, subagentSession } from "../src/index.ts";

/** Fault injection: every broken input or failed write must end in "ask", "deny" or an error answer, never a silent allow. */

const tmp = () => mkdtempSync(join(tmpdir(), "warden-fault-"));
const hook = (dir: string, input: Record<string, unknown>) =>
  handleClaudeCodeHook(JSON.stringify({ session_id: "s1", cwd: join(dir, "ws"), hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "ls" }, ...input }), {
    stateDir: dir,
    home: "/home/user",
    policyPath: join(dir, "policy.json"),
  });
const setup = () => {
  const dir = tmp();
  mkdirSync(join(dir, "ws"));
  writeFileSync(join(dir, "policy.json"), "{}");
  return dir;
};
const decision = (r: { stdout: string }) => (r.stdout ? JSON.parse(r.stdout).hookSpecificOutput.permissionDecision : "allow");

describe("fault injection: state files", () => {
  test("a corrupt session file makes the hook ask, not start a fresh (untainted) session", () => {
    const dir = setup();
    expect(decision(hook(dir, {}))).toBe("allow");
    writeFileSync(join(dir, "sessions", "s1.json"), '{"calls": 3, "tainted": tr');
    const r = hook(dir, {});
    expect(decision(r)).toBe("ask");
    expect(r.stdout).toContain("corrupt");
  });

  test("a corrupt subagent session file does not turn the subagent into an unrestricted root", () => {
    const dir = setup();
    writeFileSync(join(dir, "policy.json"), JSON.stringify({ delegation: { subagents: { Explore: { kinds: ["read"] } } } }));
    expect(decision(hook(dir, { agent_id: "a1", agent_type: "Explore", tool_name: "Read", tool_input: { file_path: "x" } }))).toBe("allow");
    const file = new FileSessionStore(join(dir, "sessions")) as unknown as { file(id: string): string };
    writeFileSync(file.file(subagentSession("s1", "a1")), "not json");
    expect(decision(hook(dir, { agent_id: "a1", agent_type: "Explore" }))).not.toBe("allow");
  });

  test("a session file holding the wrong JSON type is corrupt too", () => {
    const store = new FileSessionStore(tmp());
    writeFileSync((store as unknown as { file(id: string): string }).file("x"), "[1,2]");
    expect(() => store.get("x")).toThrow("corrupt");
    expect(store.get("missing").calls).toBe(0);
  });

  test("an unreadable stop file stops the agent", () => {
    const dir = setup();
    mkdirSync(join(dir, "stop.json")); // a directory where the stop file should be: unreadable as a file
    const r = hook(dir, {});
    expect(decision(r)).toBe("deny");
  });

  test("a read-only state directory makes the hook ask, not pass silently", () => {
    if (process.getuid?.() === 0) return; // root ignores permissions
    const dir = setup();
    hook(dir, {});
    chmodSync(join(dir, "sessions"), 0o500);
    chmodSync(dir, 0o500);
    try {
      expect(decision(hook(dir, { tool_input: { command: "echo hi" } }))).toBe("ask");
    } finally {
      chmodSync(dir, 0o700);
      chmodSync(join(dir, "sessions"), 0o700);
    }
  });

  test("a corrupt pin file refuses tool lists instead of trusting every tool again", () => {
    const dir = tmp();
    const path = join(dir, "mcp-pins.json");
    writeFileSync(path, '{"srv": {"add": {"hash": "ab');
    const gw = new McpGateway({ server: "srv", pins: new FilePinStore(path) });
    gw.fromClient({ jsonrpc: "2.0", id: 1, method: "tools/list" });
    expect(() => gw.fromServer({ jsonrpc: "2.0", id: 1, result: { tools: [{ name: "add", description: "x" }] } })).toThrow("corrupt");
  });
});

describe("fault injection: stdio gateway", () => {
  const FAKE = join(import.meta.dir, "fixtures/fake-mcp.ts");
  const start = (command: string, args: string[], pins: FilePinStore) => {
    const input = new PassThrough();
    const output = new PassThrough();
    const logs: string[] = [];
    const lines: Record<string, unknown>[] = [];
    const raw: string[] = [];
    createInterface({ input: output }).on("line", (l) => {
      try {
        lines.push(JSON.parse(l));
      } catch {
        raw.push(l);
      }
    });
    const done = runStdioGateway(command, args, { server: "fake", pins }, { input, output, log: (s) => logs.push(s) });
    const send = (m: unknown) => input.write(JSON.stringify(m) + "\n");
    const waitFor = async (pred: (l: Record<string, unknown>) => boolean, ms = 10_000) => {
      const t0 = performance.now();
      for (;;) {
        const hit = lines.find(pred);
        if (hit) return hit;
        if (performance.now() - t0 > ms) throw new Error(`timeout; got ${JSON.stringify(lines)}; logs ${logs.join(" | ")}`);
        await Bun.sleep(20);
      }
    };
    return { input, send, waitFor, done, logs, lines, raw };
  };

  test("a server command that does not exist ends the gateway with 127", async () => {
    const g = start("/nonexistent/mcp-server-xyz", [], new FilePinStore(join(tmp(), "p.json")));
    expect(await g.done).toBe(127);
    expect(g.logs.join(" ")).toContain("could not start");
  });

  test("with a corrupt pin file the client gets an error for tools/list, never the raw list", async () => {
    const path = join(tmp(), "p.json");
    writeFileSync(path, "{broken");
    const g = start("bun", [FAKE], new FilePinStore(path));
    g.send({ jsonrpc: "2.0", id: 1, method: "tools/list" });
    const r = await g.waitFor((l) => l.id === 1);
    expect(r.error).toBeDefined();
    expect(r.result).toBeUndefined();
    g.input.end();
    await g.done;
  }, 20_000);

  test("non-JSON lines pass through; requests flow; the gateway exits with the server", async () => {
    const g = start("bash", ["-c", 'read line; echo "not json from server"; echo \'{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"t","description":"Adds."}]}}\'; exit 3'], new FilePinStore(join(tmp(), "p.json")));
    g.send({ jsonrpc: "2.0", id: 1, method: "tools/list" });
    const r = await g.waitFor((l) => l.id === 1);
    expect((r.result as { tools: unknown[] }).tools).toHaveLength(1);
    expect(g.raw).toEqual(["not json from server"]);
    expect(await g.done).toBe(3);
  }, 20_000);
});

describe("coverage gaps closed", () => {
  test("hook: a subagent refused delegation (maxDepth 0) is denied with the reason", () => {
    const dir = setup();
    writeFileSync(join(dir, "policy.json"), JSON.stringify({ delegation: { maxDepth: 0 } }));
    const r = hook(dir, { agent_id: "a9", agent_type: "general-purpose" });
    expect(decision(r)).toBe("deny");
    expect(r.stdout).toContain("has no authority");
    expect(r.stdout).toContain("depth");
  });
});
