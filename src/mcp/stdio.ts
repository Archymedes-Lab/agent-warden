import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import { type JsonRpc, McpGateway, type GatewayOptions } from "./gateway.ts";

/**
 * Run the gateway over stdio: the client talks to us on stdin/stdout, we run
 * the real server as a child process. MCP's stdio transport is one JSON-RPC
 * message per line. Lines that are not JSON are passed through unchanged.
 */
export function runStdioGateway(
  command: string,
  args: string[],
  opts: GatewayOptions,
  io: { input?: Readable; output?: Writable; log?: (s: string) => void } = {},
): Promise<number> {
  const input = io.input ?? process.stdin;
  const output = io.output ?? process.stdout;
  const log = io.log ?? ((s: string) => process.stderr.write(`agent-warden: ${s}\n`));
  const gw = new McpGateway(opts);
  const child = spawn(command, args, { stdio: ["pipe", "pipe", "inherit"], env: process.env });

  const send = (stream: Writable, msg: JsonRpc | string) => stream.write(`${typeof msg === "string" ? msg : JSON.stringify(msg)}\n`);

  const route = (line: string, from: "client" | "server") => {
    if (!line.trim()) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      send(from === "client" ? child.stdin! : output, line);
      return;
    }
    const msgs = Array.isArray(parsed) ? parsed : [parsed];
    for (const m of msgs) {
      if (!m || typeof m !== "object") continue;
      try {
        const r = from === "client" ? gw.fromClient(m as JsonRpc) : gw.fromServer(m as JsonRpc);
        if (r.toServer) send(child.stdin!, r.toServer);
        if (r.toClient) send(output, r.toClient);
      } catch (e) {
        // Fail closed for calls, open for everything else: never drop the session silently.
        const msg = m as JsonRpc;
        log(`gateway error: ${(e as Error).message}`);
        if (from === "client" && msg.method === "tools/call" && msg.id !== undefined)
          send(output, { jsonrpc: "2.0", id: msg.id, error: { code: -32001, message: `agent-warden error, call refused: ${(e as Error).message}` } });
        else send(from === "client" ? child.stdin! : output, msg);
      }
    }
  };

  createInterface({ input: child.stdout! }).on("line", (l) => route(l, "server"));
  const rl = createInterface({ input });
  rl.on("line", (l) => route(l, "client"));
  rl.on("close", () => child.stdin?.end());

  return new Promise((resolve) => {
    child.on("error", (e) => {
      log(`could not start ${command}: ${e.message}`);
      resolve(127);
    });
    child.on("exit", (code, signal) => resolve(code ?? (signal ? 1 : 0)));
  });
}
