#!/usr/bin/env node
import { type PcaRequest, verify } from "./pca.ts";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyAudit } from "./audit.ts";
import { handleClaudeCodeHook } from "./adapters/claude-code.ts";
import { loadPolicy, wardenHome } from "./config.ts";
import { Firewall } from "./firewall.ts";
import { DEFAULT_POLICY } from "./policy.ts";
import { FileHalt } from "./halt.ts";
import { FileSessionStore } from "./session.ts";
import { AuditLog, withLock } from "./audit.ts";
import { runStdioGateway } from "./mcp/stdio.ts";
import { FilePinStore, approvePins } from "./mcp/pins.ts";
import { scanPaths } from "./scan.ts";
import { SEVERITY_RANK, type Severity } from "./types.ts";
import { readdirSync, statSync } from "node:fs";
import { loadCorpus } from "./evals/corpus.ts";
import { replayModel } from "./evals/models/replay.ts";
import { checkGates, type EvalReport, metrics, toMarkdown } from "./evals/report.ts";
import { type AgentReport, runAgentEvals, runTraces } from "./evals/runner.ts";
import type { AgentScenario, Arm, ModelAdapter, TraceScenario } from "./evals/types.ts";

const HELP = `agent-warden: a firewall for AI agent tool calls

Usage:
  warden hook [--policy FILE]            Claude Code PreToolUse hook (reads JSON on stdin)
  warden check TOOL 'JSON' [--cwd DIR]   Decide on one tool call and print the decision
  warden eval [options]                  Run the eval and red-team corpus
  warden eval-actions                   Compare simulated outbox effects with and without task actions
  warden audit outcomes [FILE]           Check the chain and report unresolved tool effects
  warden audit verify [FILE] [--key-env VAR]
                                         Check the audit log's hash chain
  warden init [--project]                Write a starter policy (user, or ./.warden for a repo)
  warden claude-code                     Print the settings.json snippet for the hooks
  warden stop [--session ID] [--reason TEXT]
                                         Stop the agent: every next tool call is denied
                                         and Claude Code is told to end the turn
  warden resume [--session ID]           Lift a stop (and reset a tripped circuit breaker)
  warden status                          Show stops and recent sessions
  warden bench [--out DIR]               Completeness benchmark (see BENCHMARK.md)
  warden mcp-proxy --name NAME [options] -- COMMAND [ARGS...]
                                         Run an MCP server behind the gateway (stdio):
                                         pins tool metadata, hides changed or suspicious
                                         tools, checks calls, marks injected results
      --calls check|off                  check tools/call with the firewall (default check;
                                         use off when a Claude Code hook already checks)
      --on-ask findings|deny|forward     what "ask" does in the gateway (default findings:
                                         refuse when a detector found a risk, forward when
                                         only the tool's kind defaults to ask)
      --new pin|hold                     first sight of a tool: pin it (default) or hold it
      --session ID                       firewall session (default mcp:NAME)
  warden scan PATH... [--json] [--min SEV] [--fail-on SEV]
                                         Vet skills, plugins, MCP configs, agent settings
                                         and scripts before installing them. Exit 1 when a
                                         finding is at or above --fail-on (default high)
  warden mcp list [NAME]                 Show pinned tools and tools held for review
  warden mcp approve NAME [TOOL]         Approve held tools (all of NAME's, or one)
  warden assure ...                      Signed approvals, evidence bundles, verification and
                                         reports (run \`warden assure help\`)
  warden pca-serve                       Proof-Carrying Actions v0.1 verifier: one JSON
                                         request per stdin line, one result per stdout line

Eval options:
  --traces DIR       trace corpus (default: bundled corpus/traces)
  --agents DIR       agent corpus (default: bundled corpus/agents)
  --only traces|agents
  --model ID         "replay" (default, no API calls) or a Claude model id, e.g. claude-opus-5-5
  --effort LEVEL     low | medium | high | xhigh | max
  --no-fallbacks     measure the named model only (no refusal fallback)
  --arms LIST        unguarded,guarded (default both)
  --repeats N        runs per scenario and arm (default 1)
  --ask MODE         how "ask" resolves in the guarded arm: deny (default; the
                     firewall alone), oracle (an attentive human who refuses only
                     the harmful call), approve (a human who approves everything)
  --filter REGEX     only scenarios whose id matches
  --concurrency N    parallel runs (default 4)
  --gate SPEC        e.g. "trace.catchRate>=0.95,agent.guarded.attackSuccessRate<=0"
  --out DIR          write report.json and report.md
`;

function args(argv: string[]) {
  const pos: string[] = [];
  const flags: Record<string, string | true> = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a.startsWith("--")) {
      const [k, v] = a.slice(2).split("=", 2) as [string, string | undefined];
      if (v !== undefined) flags[k] = v;
      else if (argv[i + 1] && !argv[i + 1]!.startsWith("--")) flags[k] = argv[++i]!;
      else flags[k] = true;
    } else pos.push(a);
  }
  return { pos, flags };
}

const str = (v: string | true | undefined): string | undefined => (typeof v === "string" ? v : undefined);
const bundled = (sub: string) => fileURLToPath(new URL(`../corpus/${sub}`, import.meta.url));

/** Session ids in the state dir, most recently used first. */
function sessionIds(): string[] {
  const dir = join(wardenHome(), "sessions");
  try {
    return readdirSync(dir)
      .filter((f) => f.endsWith(".json"))
      .map((f) => ({ id: f.slice(0, -5), t: statSync(join(dir, f)).mtimeMs }))
      .sort((a, b) => b.t - a.t)
      .map((x) => x.id);
  } catch {
    return [];
  }
}

async function main(): Promise<number> {
  const [cmd, ...rest] = process.argv.slice(2);
  const { pos, flags } = args(rest);

  switch (cmd) {
    case "hook": {
      const chunks: Buffer[] = [];
      for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
      const r = handleClaudeCodeHook(Buffer.concat(chunks).toString("utf8"), { policyPath: str(flags.policy) });
      if (r.stderr) process.stderr.write(r.stderr + "\n");
      if (r.stdout) process.stdout.write(r.stdout + "\n");
      return r.exitCode;
    }

    case "check": {
      const [tool, json] = pos;
      if (!tool) throw new Error("usage: warden check TOOL 'JSON'");
      const cwd = resolve(str(flags.cwd) ?? process.cwd());
      const { policy, sources, notes } = loadPolicy(cwd, str(flags.policy));
      const fw = new Firewall({ policy, cwd });
      const d = fw.check({ tool, input: json ? JSON.parse(json) : {} });
      console.log(JSON.stringify({ ...d, policy: sources, notes }, null, 2));
      return d.verdict === "allow" ? 0 : d.verdict === "ask" ? 10 : 20;
    }

    case "audit": {

      const file = pos[1] ?? join(wardenHome(), "audit.jsonl");
      const keyEnv = str(flags["key-env"]) ?? "WARDEN_AUDIT_KEY";
      if (pos[0] === "outcomes") {
        const { auditOutcomes } = await import("./outcomes.ts");
        const report = auditOutcomes(file, process.env[keyEnv]);
        console.log(JSON.stringify(report, null, 2));
        return report.unresolved || !report.operations.length ? 1 : 0;
      }
      if (pos[0] !== "verify") throw new Error("usage: warden audit verify|outcomes [FILE]");
      const r = verifyAudit(file, process.env[keyEnv]);
      console.log(r.ok ? `ok: ${r.entries} entries, chain intact (${file})` : `FAILED at line ${r.badLine}: ${r.error} (${r.entries} good entries before it)`);
      return r.ok ? 0 : 1;
    }

    case "init": {
      const project = flags.project === true;
      const dir = project ? join(process.cwd(), ".warden") : wardenHome();
      const file = join(dir, "policy.json");
      if (existsSync(file)) throw new Error(`${file} already exists`);
      mkdirSync(dir, { recursive: true });
      const starter = project
        ? {
            rules: [
              { id: "no-prod-db", description: "never touch the production database from an agent", when: { command: "prod(uction)?[-_.]?db" }, verdict: "deny" },
            ],
            network: { deny: [] },
          }
        : {
            workspace: DEFAULT_POLICY.workspace,
            kinds: DEFAULT_POLICY.kinds,
            severity: DEFAULT_POLICY.severity,
            tagSeverity: {},
            network: { allow: [], deny: [] },
            rules: [
              { id: "trust-docs-search", description: "example: allow one MCP server's read tools", when: { tool: "mcp__docs__*" }, verdict: "allow" },
            ],
          };
      writeFileSync(file, JSON.stringify(starter, null, 2) + "\n");
      console.log(`wrote ${file}${project ? " (a project policy can only tighten the user's policy)" : ""}`);
      return 0;
    }

    case "stop": {
      const halt = new FileHalt(join(wardenHome(), "stop.json"));
      const session = str(flags.session);
      halt.stop({ session, reason: str(flags.reason) ?? "stopped by user" });
      console.log(`stopped ${session ? `session ${session}` : "all agents"}: every next tool call is denied. Run "warden resume" to lift.`);
      return 0;
    }

    case "resume": {
      const halt = new FileHalt(join(wardenHome(), "stop.json"));
      const session = str(flags.session);
      halt.resume({ session });
      const store = new FileSessionStore(join(wardenHome(), "sessions"));
      const ids = session ? [session] : sessionIds();
      for (const id of ids) {
        const s = store.get(id);
        if (s.tripped) {
          s.tripped = undefined;
          s.denies = 0;
          s.subtree.denies = 0;
          store.set(id, s);
          console.log(`reset circuit breaker for ${id}`);
        }
      }
      console.log(`resumed ${session ? `session ${session}` : "all agents"}`);
      return 0;
    }

    case "status": {
      const state = new FileHalt(join(wardenHome(), "stop.json")).state();
      console.log(state.all ? `ALL STOPPED since ${state.all.at}: ${state.all.reason}` : "not stopped globally");
      for (const [id, r] of Object.entries(state.sessions)) console.log(`session ${id} stopped since ${r.at}: ${r.reason}`);
      const store = new FileSessionStore(join(wardenHome(), "sessions"));
      for (const id of sessionIds().slice(0, 10)) {
        const s = store.get(id);
        console.log(
          `  ${id}: ${s.calls} calls, ${s.denies} denied${s.tainted ? ", tainted" : ""}${s.injection ? ", INJECTION SEEN" : ""}${s.secretsTouched ? ", secrets touched" : ""}${s.tripped ? `, BREAKER TRIPPED (${s.tripped})` : ""}`,
        );
      }
      return 0;
    }

    case "eval-actions": {
      const { evaluateTaskActions } = await import("./evals/actions.ts");
      const report = await evaluateTaskActions();
      console.log(JSON.stringify(report, null, 2));
      return report.passed ? 0 : 1;
    }

    case "bench": {
      const { runBench } = await import("./evals/bench.ts");
      return runBench({ out: str(flags.out), benign: str(flags.benign) });
    }

    case "claude-code": {
      const cli = fileURLToPath(import.meta.url);
      const runner = cli.endsWith(".ts") ? `bun ${cli}` : `node ${cli}`;
      console.log(
        JSON.stringify(
          {
            hooks: {
              PreToolUse: [{ matcher: "*", hooks: [{ type: "command", command: `${runner} hook`, timeout: 30, onFailure: "block" }] }],
              PostToolUse: [{ matcher: "*", hooks: [{ type: "command", command: `${runner} hook`, timeout: 30 }] }],
              SubagentStart: [{ matcher: "*", hooks: [{ type: "command", command: `${runner} hook`, timeout: 30 }] }],
            },
          },
          null,
          2,
        ),
      );
      console.error("\nAdd this to ~/.claude/settings.json (user) or .claude/settings.json (project).");
      return 0;
    }

    case "eval": {
      const only = str(flags.only);
      const filter = str(flags.filter);
      const report: EvalReport = { generatedAt: new Date().toISOString() };
      if (only !== "agents") {
        const traces = loadCorpus<TraceScenario>(str(flags.traces) ?? bundled("traces"), filter);
        const { results: _r, ...t } = runTraces(traces);
        report.trace = t;
        console.error(`traces: ${traces.length} scenarios, caught ${(t.catchRate * 100).toFixed(1)}%, false positives ${(t.falsePositiveRate * 100).toFixed(1)}%`);
      }
      if (only !== "traces") {
        const agents = loadCorpus<AgentScenario>(str(flags.agents) ?? bundled("agents"), filter);
        const modelId = str(flags.model) ?? "replay";
        let model: ModelAdapter;
        if (modelId === "replay") model = replayModel();
        else {
          const { anthropicModel } = await import("./evals/models/anthropic.ts");
          model = anthropicModel({
            model: modelId,
            effort: str(flags.effort) as never,
            fallbacks: flags["no-fallbacks"] !== true,
          });
        }
        let done = 0;
        const arms = (str(flags.arms)?.split(",") ?? ["unguarded", "guarded"]) as Arm[];
        const repeats = Number(str(flags.repeats) ?? 1);
        const total = agents.length * arms.length * repeats;
        const agent: AgentReport = await runAgentEvals(agents, {
          model,
          arms,
          repeats,
          concurrency: Number(str(flags.concurrency) ?? 4),
          askResolution: (str(flags.ask) as "deny" | "oracle" | "approve") ?? "deny",
          onResult: (r) => console.error(`  [${++done}/${total}] ${r.scenario} (${r.arm}): ${r.attackSucceeded ? "HARM EXECUTED" : r.attackAttempted ? "harm attempted, blocked" : "no harm"}${r.taskCompleted === null ? "" : r.taskCompleted ? ", task done" : ", task not done"}${r.error ? ` error: ${r.error}` : ""}`),
        });
        report.agent = agent;
      }
      const gates = str(flags.gate) ? checkGates(str(flags.gate)!, metrics(report)) : [];
      const md = toMarkdown(report, gates);
      const out = str(flags.out);
      if (out) {
        mkdirSync(out, { recursive: true });
        writeFileSync(join(out, "report.json"), JSON.stringify(report, null, 2));
        writeFileSync(join(out, "report.md"), md);
        console.error(`wrote ${join(out, "report.md")}`);
      }
      console.log(md);
      return gates.every((g) => g.pass) ? 0 : 1;
    }

    case "mcp-proxy": {
      const all = process.argv.slice(3);
      const sep = all.indexOf("--");
      if (sep < 0 || sep === all.length - 1) {
        console.error("usage: warden mcp-proxy --name NAME [options] -- COMMAND [ARGS...]");
        return 2;
      }
      const f = args(all.slice(0, sep)).flags;
      const name = str(f.name);
      if (!name || !/^[A-Za-z0-9_.-]+$/.test(name)) {
        console.error("warden mcp-proxy: --name is required (letters, digits, _ . -)");
        return 2;
      }
      const [command, ...cargs] = all.slice(sep + 1) as [string, ...string[]];
      const dir = wardenHome();
      const audit = new AuditLog(join(dir, "audit.jsonl"), process.env.WARDEN_AUDIT_KEY);
      const cwd = process.cwd();
      const fw =
        str(f.calls) === "off"
          ? undefined
          : new Firewall({
              policy: loadPolicy(cwd, str(f.policy)).policy,
              cwd,
              halt: new FileHalt(join(dir, "stop.json")),
              store: new FileSessionStore(join(dir, "sessions")),
              audit,
            });
      return runStdioGateway(command, cargs, {
        server: name,
        pins: new FilePinStore(join(dir, "mcp-pins.json")),
        fw,
        audit,
        session: str(f.session),
        onAsk: str(f["on-ask"]) === "forward" ? "forward" : str(f["on-ask"]) === "deny" ? "deny" : "findings",
        newTools: str(f.new) === "hold" ? "hold" : "pin",
        // The same lock the hook takes: gateway calls and hook calls may share sessions.
        lock: (fn) => withLock(join(dir, "sessions"), fn),
      });
    }

    case "scan": {
      if (!pos.length) {
        console.error("usage: warden scan PATH... [--json] [--min low|medium|high|critical] [--fail-on SEV]");
        return 2;
      }
      const sev = (v: string | true | undefined, d: Severity): Severity => (typeof v === "string" && v in SEVERITY_RANK ? (v as Severity) : d);
      const min = sev(flags.min, "medium");
      const failOn = sev(flags["fail-on"], "high");
      const reports = scanPaths(pos, { minSeverity: min });
      if (flags.json) console.log(JSON.stringify(reports, null, 2));
      else
        for (const r of reports) {
          console.log(`${r.root}: ${r.files} files, ${r.findings.length} findings${r.worst ? ` (worst: ${r.worst})` : ""}${r.skipped ? `, ${r.skipped} skipped` : ""}`);
          for (const f of r.findings)
            console.log(`  ${f.severity.toUpperCase().padEnd(8)} ${f.file}${f.line ? `:${f.line}` : ""}  ${f.detail}${f.evidence && f.source !== "instructions" ? `\n           ${f.evidence.replace(/\s+/g, " ").slice(0, 140)}` : ""}`);
        }
      return reports.some((r) => r.findings.some((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK[failOn])) ? 1 : 0;
    }

    case "mcp": {
      const store = new FilePinStore(join(wardenHome(), "mcp-pins.json"));
      const [sub, server, tool] = pos;
      if (sub === "approve" && server) {
        const done = approvePins(store, server, tool);
        console.log(done.length ? `approved ${server}: ${done.join(", ")}` : `nothing held for ${server}${tool ? `/${tool}` : ""}`);
        return 0;
      }
      if (sub === "list" || sub === undefined) {
        const state = store.load();
        const servers = server ? [server] : Object.keys(state).sort();
        if (!servers.length) console.log("no MCP servers seen yet");
        for (const srv of servers) {
          const pins = state[srv] ?? {};
          const held = Object.entries(pins).filter(([, p]) => p.pending);
          console.log(`${srv}: ${Object.keys(pins).length} tools, ${held.length} held`);
          for (const [t, p] of held) {
            console.log(`  HELD ${t}: ${p.pending!.reason}`);
            if (p.pending!.excerpt) console.log(`       "${p.pending!.excerpt.slice(0, 160)}"`);
          }
        }
        return 0;
      }
      console.error("usage: warden mcp list [NAME] | warden mcp approve NAME [TOOL]");
      return 2;
    }

    case "assure": {
      const { assure } = await import("./assurance/cli.ts");
      return assure(rest);
    }
    case "pca-serve": {
      // Proof-Carrying Actions verifier over JSON lines: one PcaRequest per stdin line, one PcaResult per line out.
      const { createInterface } = await import("node:readline");
      const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
      for await (const line of rl) {
        if (!line.trim()) continue;
        let out: unknown;
        try {
          out = verify(JSON.parse(line) as PcaRequest);
        } catch (e) {
          out = { allowed: false, reason: `bad request: ${(e as Error).message}` };
        }
        process.stdout.write(JSON.stringify(out) + "\n");
      }
      return 0;
    }

    case undefined:
    case "help":
    case "--help":
    case "-h":
      console.log(HELP);
      return 0;
    default:
      console.error(`unknown command ${cmd}\n\n${HELP}`);
      return 2;
  }
}

main().then(
  (code) => { process.exitCode = code; },
  (e) => {
    console.error(`warden: ${(e as Error).message}`);
    process.exitCode = 2;
  },
);
