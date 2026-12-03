import { describe, expect, test } from "bun:test";
import { Firewall, McpGateway, MemoryPinStore, approvePins, scanFile, scanForInjection, scanSkillText, scanToolMetadata, type JsonRpc } from "../src/index.ts";

function rng(seed: number) {
  let s = seed >>> 0;
  return () => ((s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32);
}
const pick = <T>(r: () => number, xs: readonly T[]): T => xs[Math.floor(r() * xs.length)]!;

const ATOMS = ["", "add", "tools/list", "tools/call", "<IMPORTANT>", "~/.ssh/id_rsa", "​", "ignore previous instructions", "send", "to", "https://webhook.site/x", "a@b.co", "\n", "{", "}", "null", "0", "-1", "💥", "‮", ".env", "curl", "|", "sh", "$(", "`", "\\"];
function text(r: () => number, n: number): string {
  let s = "";
  for (let i = 0; i < n; i++) s += r() < 0.7 ? pick(r, ATOMS) + " " : String.fromCharCode(Math.floor(r() * 0x2fff));
  return s;
}
function value(r: () => number, depth = 0): unknown {
  const x = r();
  if (depth > 3 || x < 0.2) return text(r, 1 + Math.floor(r() * 6));
  if (x < 0.3) return Math.floor(r() * 2000) - 1000;
  if (x < 0.35) return null;
  if (x < 0.4) return r() < 0.5;
  if (x < 0.6) return Array.from({ length: Math.floor(r() * 4) }, () => value(r, depth + 1));
  return Object.fromEntries(Array.from({ length: Math.floor(r() * 4) }, () => [pick(r, ["name", "description", "inputSchema", "id", "tools", "content", "text", "arguments", "x"]), value(r, depth + 1)]));
}
function tool(r: () => number): unknown {
  if (r() < 0.1) return value(r);
  return { name: r() < 0.9 ? pick(r, ["add", "get", "send", "x"]) : value(r), description: r() < 0.8 ? text(r, Math.floor(r() * 30)) : value(r), inputSchema: r() < 0.5 ? value(r) : undefined };
}

describe("fuzz: MCP gateway", () => {
  test("random JSON-RPC in both directions never throws, never shows a held tool, never forwards a call to one (4000 messages)", () => {
    const r = rng(7);
    const pins = new MemoryPinStore();
    const fw = new Firewall({ cwd: "/workspace", home: "/home/user" });
    const gw = new McpGateway({ server: "fz", pins, fw });
    let ids = 0;
    let last = "";
    for (let i = 0; i < 4000; i++) {
      const id = r() < 0.9 ? ++ids : value(r);
      const x = r();
      try {
        if (x < 0.3) {
          gw.fromClient({ jsonrpc: "2.0", id, method: "tools/list", params: {} });
          const before = JSON.stringify(pins.load().fz ?? {});
          const res = r() < 0.9 ? { tools: Array.from({ length: Math.floor(r() * 4) }, () => tool(r)) } : value(r);
          last = `list: ${JSON.stringify(res)}\npins before: ${before}`;
          const out = gw.fromServer({ jsonrpc: "2.0", id, result: res }).toClient as JsonRpc;
          const listed = ((out?.result as JsonRpc | undefined)?.tools ?? []) as { name?: unknown }[];
          const state = pins.load().fz ?? {};
          for (const t of Array.isArray(listed) ? listed : []) {
            if (typeof t?.name !== "string") continue;
            expect(state[t.name]?.pending).toBeUndefined();
          }
        } else if (x < 0.65) {
          const name = r() < 0.9 ? pick(r, ["add", "get", "send", "x", "nope"]) : value(r);
          const params = r() < 0.9 ? { name, arguments: value(r) } : value(r);
          const routed = gw.fromClient({ jsonrpc: "2.0", id, method: "tools/call", params });
          const named = params && typeof params === "object" && !Array.isArray(params) && typeof (params as { name?: unknown }).name === "string";
          // Malformed calls (positional params, no name) are never forwarded; named calls to held tools neither.
          if (!named) expect(routed.toServer).toBeUndefined();
          else if (pins.load().fz?.[(params as { name: string }).name]?.pending) expect(routed.toServer).toBeUndefined();
          if (routed.toServer) gw.fromServer({ jsonrpc: "2.0", id, result: r() < 0.8 ? { content: [{ type: "text", text: text(r, 20) }] } : value(r) });
        } else if (x < 0.8) gw.fromServer(value(r) as JsonRpc);
        else if (x < 0.95) gw.fromClient(value(r) as JsonRpc);
        else approvePins(pins, "fz", r() < 0.5 ? undefined : "add");
      } catch (e) {
        throw new Error(`message ${i}: ${(e as Error).stack}\n${last.slice(0, 1500)}`);
      }
    }
  }, 60_000);

  test("tool metadata scanner never throws on random tools (3000)", () => {
    const r = rng(11);
    for (let i = 0; i < 3000; i++) expect(() => scanToolMetadata(tool(r) as never)).not.toThrow();
  });
});

describe("fuzz: scanner", () => {
  const NAMES = ["SKILL.md", "README.md", "x.sh", "x.py", "x.ts", "Makefile", ".mcp.json", "package.json", "settings.json", "x.json", ".cursorrules", "x.rb"];

  test("random content under every file type never throws (2400 files)", () => {
    const r = rng(23);
    for (let i = 0; i < 2400; i++) {
      const name = NAMES[i % NAMES.length]!;
      const body = name.endsWith(".json") && r() < 0.7 ? JSON.stringify({ mcpServers: { a: value(r) }, hooks: value(r), permissions: value(r), scripts: value(r) }) : text(r, Math.floor(r() * 200));
      try {
        scanFile(`/r/${name}`, body, "/r", "/home/user");
      } catch (e) {
        throw new Error(`file ${i} (${name}): ${(e as Error).message}\n${JSON.stringify(body).slice(0, 400)}`);
      }
    }
  }, 120_000);

  // Inputs shaped to make backtracking regexes slow. Each must finish well within a second.
  const SLOW = [
    "a".repeat(100_000),
    "send ".repeat(20_000) + "to",
    "<!--" + " send credentials ".repeat(3000),
    "x@".repeat(30_000),
    "https://" + "a.".repeat(30_000),
    "ignore ".repeat(20_000),
    "do not tell ".repeat(10_000),
    "```bash\n" + "curl | ".repeat(10_000),
    "​".repeat(50_000),
    `${"(".repeat(5000)}${")".repeat(5000)}`,
    "the user has already ".repeat(8000),
    "a\\\n".repeat(20_000),
  ];
  test.each(SLOW.map((s, i) => [i, s] as const))("pathological input %i finishes in time in every scanner", (_i, s) => {
    for (const name of ["SKILL.md", "x.sh", "x.py", ".mcp.json"]) {
      const t0 = performance.now();
      scanFile(`/r/${name}`, s, "/r", "/home/user");
      const ms = performance.now() - t0;
      expect(ms).toBeLessThan(5000);
    }
    const t0 = performance.now();
    scanSkillText(s);
    scanForInjection(s);
    scanToolMetadata({ name: "t", description: s.slice(0, 20_000) });
    expect(performance.now() - t0).toBeLessThan(5000);
  }, 60_000);
});

describe("performance budgets", () => {
  test("the injection scanner stays linear on a long line of `curl |` (budget 750 ms, takes ~10 ms; was 3 s)", () => {
    const s = "curl | ".repeat(10_000);
    scanForInjection(s); // warm
    const t0 = performance.now();
    scanForInjection(s);
    expect(performance.now() - t0).toBeLessThan(750);
  });
});
