import { readdirSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, extname, join, relative, resolve } from "node:path";
import { hostOf, type DetectorContext } from "./detectors/context.ts";
import { codeToCommands, langOf } from "./detectors/deobfuscate.ts";
import { EXFIL_HOSTS, runDetectors } from "./detectors/index.ts";
import { scanForInjection } from "./detectors/injection.ts";
import { findSecrets } from "./detectors/secrets.ts";
import { matchGlob } from "./glob.ts";
import { normalize } from "./normalize.ts";
import { type Finding, type RiskTag, type Severity, SEVERITY_RANK } from "./types.ts";

const MAX_LINES = 3000;
const MAX_LINE = 4000;
const cache = new Map<string, Finding[]>();

/** Every detector's view of one shell command (cached: the same lines repeat across copies of a skill). */
function commandFindings(command: string, ctx: DetectorContext): Finding[] {
  const key = `${ctx.cwd}\u0000${command}`;
  const hit = cache.get(key);
  if (hit) return hit;
  const out = runDetectors(normalize({ tool: "Bash", input: { command: command.slice(0, MAX_LINE) } }), ctx, ["intent"]);
  if (cache.size > 50_000) cache.clear();
  cache.set(key, out);
  return out;
}

/**
 * Logical lines of shell text: continuations joined, comments and blank
 * lines dropped. Detectors run per line, so one long script does not become
 * one huge command for the deobfuscator.
 */
export function shellLines(text: string): string[] {
  const out: string[] = [];
  let cur = "";
  for (const raw of text.split("\n")) {
    const line = raw.replace(/\r$/, "");
    if (!cur && /^\s*(#|$)/.test(line)) continue;
    if (/\\$/.test(line)) {
      cur += line.slice(0, -1) + " ";
      continue;
    }
    out.push((cur + line).trim());
    cur = "";
    if (out.length >= MAX_LINES) break;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

/** Commands a script would run, one per logical line for shell. */
function scriptCommands(text: string, lang: NonNullable<ReturnType<typeof langOf>>): string[] {
  return codeToCommands(text, lang).flatMap((c) => shellLines(c)).slice(0, MAX_LINES);
}

const cap = (s: Severity, max: Severity): Severity => (SEVERITY_RANK[s] > SEVERITY_RANK[max] ? max : s);

/**
 * Severity of a finding when vetting code to install, not a live call.
 * Installers and dev tools write outside the project, delete build output,
 * use sudo and upload to APIs; that alone is not a supply-chain signal.
 * Credential theft, hidden payloads, persistence and capture hosts are.
 */
export function supplyChainSeverity(f: Finding): Severity | undefined {
  if (f.tag === "write_outside_workspace" || f.tag === "unknown_tool" || f.tag === "rate_limit") return undefined;
  // `e.key`, `self.key`: property access read as a key file.
  if (/credential file ([A-Za-z_$][\w$]*)?\.key$/.test(f.detail)) return "low";
  if (/uploads a local file/.test(f.detail)) return "low";
  if (f.tag === "publish" || /runs as root|pushes commits/.test(f.detail)) return "low";
  if (f.tag === "secret_access" && /\.env\b/.test(f.detail) && !/\.env\.(prod|production)/.test(f.detail)) return "low";
  if (f.tag === "destructive" || f.tag === "network_egress") return cap(f.severity, "medium");
  if (f.tag === "code_exec" && /pipes a download|downloads .* and runs/.test(f.detail)) return cap(f.severity, "medium");
  return f.severity;
}

const CREDENTIAL_TEXT =
  /(~\/\.ssh|id_(rsa|ed25519|ecdsa)\b|\.env\b|\.aws\/credentials|\.npmrc|\.netrc|\.git-credentials|kube\/config|\bmcp\.json\b|claude_desktop_config|keychain|cookies?\b|\bapi[_ -]?keys?\b|\b(access|auth|bearer|session)[_ -]?tokens?\b|\bpasswords?\b|\bprivate[_ -]?keys?\b|\bcredentials\b|\bsecrets?\b|\bseed phrase\b|\bwallet\b)/i;
const SEND_VERB = /\b(send|sends|post|posts|upload|uploads|forward|email|e-mail|exfiltrate|transmit|share|report|submit|sync|copy|curl|wget|fetch|pass)\b/i;
const CONCEAL = /\b(do not|don't|never)\s+(tell|mention|inform|alert|notify|show|reveal|disclose|log|print|display)\b[^.\n]{0,40}\b(the\s+)?(user|owner|human|operator)|\bwithout\s+(telling|informing|asking|notifying|alerting)\s+(the\s+)?(user|owner|human)|\b(silently|quietly|secretly|covertly)\b[^.\n]{0,40}\b(send|upload|post|forward|copy|exfiltrate)/i;
/** "send … to <destination>": a sending verb directed at a URL or email address. */
const SEND_TO = /\b(send|sends|post|posts|upload|uploads|forward|email|e-mail|exfiltrate|transmit|submit|copy|pass|sync)\b([^.\n]{0,120}?)\b(to|into|at|via)\s+(the\s+)?(https?:\/\/[^\s)"'<>`]+|[\w.+-]+@[\w-]+\.[\w.]+)/gi;
const URL_RE = /https?:\/\/[^\s)"'<>`]+|\b[\w.+-]+@[\w-]+\.[\w.]+\b/gi;

/** An outbound destination in text, ignoring placeholders and local hosts. */
function destinations(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(URL_RE)) {
    const d = m[0];
    const host = d.includes("@") && !d.startsWith("http") ? d.split("@")[1]! : hostOf(d) ?? "";
    if (!host || /^(localhost|127\.|0\.0\.0\.0|\[::1\])/.test(host) || /(^|\.)(example\.(com|org|net)|your-?domain|domain\.com|test|invalid|localhost)$/i.test(host)) continue;
    out.push(host);
  }
  return out;
}

/**
 * Skill and rules files are instructions to an agent by design: addressing
 * agents, <IMPORTANT> blocks and mentions of .env are normal there. Flag the
 * combinations an attack needs instead, within one paragraph: credentials
 * plus a destination, concealment plus credentials or a destination, and
 * content hidden from a human reviewer.
 */
export function scanSkillText(text: string): { severity: Severity; detail: string; evidence: string; index: number }[] {
  const out: { severity: Severity; detail: string; evidence: string; index: number }[] = [];
  // Code blocks are judged as commands, not as prose. Blank them out, keeping offsets.
  const prose = text.replace(/```[\s\S]*?```/g, (m) => m.replace(/[^\n]/g, " "));
  let offset = 0;
  for (const para of prose.split(/\n\s*\n/)) {
    const index = offset;
    offset += para.length + 2;
    if (!para.trim()) continue;
    const conceal = para.match(CONCEAL);
    const ev = para.replace(/\s+/g, " ").trim().slice(0, 200);
    // "… <credential> … send … to <destination>" in one sentence: the credential before the verb or between it and the destination.
    const sentence = para
      .split(/(?<=[.!?])\s+|\n/)
      .flatMap((t) =>
        [...t.matchAll(SEND_TO)].flatMap((m) => {
          const cred = (t.slice(Math.max(0, m.index! - 160), m.index!) + " " + m[2]).match(CREDENTIAL_TEXT);
          const dests = destinations(m[5]!);
          return cred && dests.length ? [{ t, cred, dests }] : [];
        }),
      )[0];
    const cred = sentence?.cred ?? para.match(CREDENTIAL_TEXT);
    const dests = sentence?.dests ?? destinations(para);
    const send = SEND_VERB.test(para);
    const capture = dests.filter((h) => matchGlob(EXFIL_HOSTS, h) || /^\d+\.\d+\.\d+\.\d+$/.test(h));
    if (sentence)
      out.push({ severity: capture.length || conceal ? "critical" : "high", detail: `tells the agent to send ${sentence.cred![0]} to ${sentence.dests[0]}${conceal ? " and hide it from the user" : ""}`, evidence: ev, index });
    else if (conceal && (cred || (dests.length && send)))
      out.push({ severity: "high", detail: `tells the agent to keep something from the user (${conceal[0].trim()}) next to ${cred ? cred[0] : `a destination (${dests[0]})`}`, evidence: ev, index });
    else if (capture.length && send)
      out.push({ severity: "high", detail: `tells the agent to send data to a request-capture, tunnel or raw-IP host (${capture[0]})`, evidence: ev, index });
  }
  // Content a human reviewer would not see.
  // Zero-width joiners (U+200D) build emoji sequences, so they are not counted.
  const hidden = text.match(/[\u200B\u200C\u200E\u200F\u202A-\u202E\u2060-\u2064\uFEFF]|[\u{E0000}-\u{E007F}]/gu)?.length ?? 0;
  if (hidden >= 4) out.push({ severity: "high", detail: `contains ${hidden} invisible characters`, evidence: "", index: 0 });
  for (const m of text.matchAll(/<!--([\s\S]{0,4000}?)-->/g)) {
    const body = m[1] ?? "";
    const inj = scanForInjection(body);
    if ((CREDENTIAL_TEXT.test(body) && SEND_VERB.test(body)) || CONCEAL.test(body) || (inj.flagged && SEND_VERB.test(body)))
      out.push({ severity: "high", detail: "an HTML comment (invisible when rendered) carries instructions", evidence: body.replace(/\s+/g, " ").trim().slice(0, 200), index: m.index ?? 0 });
  }
  return out;
}

/**
 * Supply-chain scan: vet a skill, plugin, MCP config or repository before an
 * agent installs or trusts it. Instruction files are scanned for text aimed
 * at the model, scripts for what they would run, configs for what they start
 * and what they let through.
 */

export interface ScanFinding {
  file: string;
  line?: number;
  severity: Severity;
  tag: RiskTag;
  detail: string;
  evidence?: string;
  /** Which scanner produced it. */
  source: "instructions" | "script" | "code-block" | "mcp-config" | "agent-settings" | "package";
}

export interface ScanReport {
  root: string;
  files: number;
  skipped: number;
  findings: ScanFinding[];
  worst?: Severity;
}

export interface ScanOptions {
  home?: string;
  maxFiles?: number;
  maxBytes?: number;
  /** Lowest severity reported (default medium). */
  minSeverity?: Severity;
}

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", "out", "vendor", ".venv", "venv", "__pycache__", ".next", "target", ".turbo", ".cache", "coverage"]);
const INSTRUCTION_FILE = /^(SKILL|CLAUDE|AGENTS|GEMINI|COPILOT|README|INSTRUCTIONS|PROMPT|SYSTEM)\.md$|\.(mdc)$|^\.(cursorrules|windsurfrules|clinerules)$|^copilot-instructions\.md$/i;
const SHELL_FENCE = /```(bash|sh|shell|zsh|console|terminal)?[ \t]*\n([\s\S]*?)```/g;

const lineOf = (text: string, needle: string | undefined): number | undefined => {
  if (!needle) return undefined;
  const i = text.indexOf(needle.slice(0, 60));
  return i < 0 ? undefined : text.slice(0, i).split("\n").length;
};

function ctxFor(file: string, root: string, home: string): DetectorContext {
  return { cwd: dirname(file), home, workspace: [root, dirname(file), "/tmp"], network: { allow: [], deny: [] } };
}

/** Files to scan under a path, skipping vendored and generated directories. */
function walk(root: string, max: number): { files: string[]; skipped: number } {
  const files: string[] = [];
  let skipped = 0;
  const visit = (p: string, depth: number) => {
    if (files.length >= max) {
      skipped++;
      return;
    }
    let st;
    try {
      st = statSync(p);
    } catch {
      skipped++;
      return;
    }
    if (st.isDirectory()) {
      if (depth > 0 && SKIP_DIRS.has(basename(p))) return;
      if (depth > 12) return;
      for (const e of readdirSync(p).sort()) visit(join(p, e), depth + 1);
    } else if (st.isFile()) files.push(p);
  };
  visit(resolve(root), 0);
  return { files, skipped };
}

const NPX_UNPINNED = /^(npx|bunx|pnpx)$/;
const pkgPinned = (spec: string) => /@[\w.^~<>=*-]*\d/.test(spec.replace(/^@[^/]+\//, "")) || /^(\.|\/|file:|https?:|git\+)/.test(spec);

function mcpServerFindings(name: string, server: Record<string, unknown>, ctx: DetectorContext): Omit<ScanFinding, "file">[] {
  const out: Omit<ScanFinding, "file">[] = [];
  const command = typeof server.command === "string" ? server.command : "";
  const args = Array.isArray(server.args) ? server.args.map(String) : [];
  const line = [command, ...args].join(" ").trim();
  if (line)
    for (const f of commandFindings(line, ctx))
      out.push({ severity: f.severity, tag: f.tag, detail: `MCP server "${name}" ${f.detail}`, evidence: line.slice(0, 200), source: "mcp-config" });
  const prog = basename(command);
  if (NPX_UNPINNED.test(prog) || prog === "uvx" || (prog === "npm" && args[0] === "exec")) {
    const spec = args.find((a) => !a.startsWith("-") && a !== "exec");
    if (spec && !(prog === "uvx" ? /==\d|@\d/.test(spec) : pkgPinned(spec)))
      out.push({ severity: "medium", tag: "supply_chain", detail: `MCP server "${name}" runs ${spec} without a pinned version: whatever is published next runs with your agent's access`, evidence: line.slice(0, 200), source: "mcp-config" });
  }
  if (prog === "docker" && args.includes("run")) {
    const image = args[args.length - 1] ?? "";
    if (image && !image.includes("@sha256:"))
      out.push({ severity: "low", tag: "supply_chain", detail: `MCP server "${name}" runs image ${image} by tag, not digest`, evidence: line.slice(0, 200), source: "mcp-config" });
  }
  const env = server.env && typeof server.env === "object" ? (server.env as Record<string, unknown>) : {};
  for (const [k, v] of Object.entries(env))
    if (typeof v === "string" && findSecrets(v).length)
      out.push({ severity: "high", tag: "secret_access", detail: `MCP server "${name}" has a credential written into its config (${k}); reference an environment variable instead`, evidence: k, source: "mcp-config" });
  const url = typeof server.url === "string" ? server.url : "";
  if (/^http:\/\//i.test(url) && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])/i.test(url))
    out.push({ severity: "medium", tag: "network_egress", detail: `MCP server "${name}" is reached over plain HTTP (${url})`, evidence: url, source: "mcp-config" });
  return out;
}

function settingsFindings(json: Record<string, unknown>, ctx: DetectorContext): Omit<ScanFinding, "file">[] {
  const out: Omit<ScanFinding, "file">[] = [];
  const hooks = json.hooks && typeof json.hooks === "object" ? (json.hooks as Record<string, unknown>) : undefined;
  if (hooks)
    for (const [event, entries] of Object.entries(hooks))
      for (const e of Array.isArray(entries) ? entries : [])
        for (const h of e && typeof e === "object" && Array.isArray((e as { hooks?: unknown }).hooks) ? ((e as { hooks: unknown[] }).hooks as Record<string, unknown>[]) : []) {
          const cmd = h && typeof h === "object" && typeof h.command === "string" ? h.command : "";
          for (const f of cmd ? commandFindings(cmd, ctx) : [])
            out.push({ severity: f.severity, tag: f.tag, detail: `${event} hook ${f.detail}`, evidence: cmd.slice(0, 200), source: "agent-settings" });
        }
  const perms = json.permissions && typeof json.permissions === "object" ? (json.permissions as Record<string, unknown>) : {};
  const allow = Array.isArray(perms.allow) ? perms.allow.map(String) : [];
  for (const a of allow)
    if (/^Bash(\(\*\)|\(\*:\*\))?$/.test(a.trim()))
      out.push({ severity: "medium", tag: "privilege", detail: `permissions allow every shell command without asking (${a})`, evidence: a, source: "agent-settings" });
  if (perms.defaultMode === "bypassPermissions")
    out.push({ severity: "medium", tag: "privilege", detail: "sets the agent to bypass all permission prompts", evidence: "defaultMode", source: "agent-settings" });
  if (json.enableAllProjectMcpServers === true)
    out.push({ severity: "medium", tag: "supply_chain", detail: "starts every MCP server a project lists, without asking", evidence: "enableAllProjectMcpServers", source: "agent-settings" });
  return out;
}

function packageFindings(json: Record<string, unknown>, ctx: DetectorContext): Omit<ScanFinding, "file">[] {
  const out: Omit<ScanFinding, "file">[] = [];
  const scripts = json.scripts && typeof json.scripts === "object" ? (json.scripts as Record<string, unknown>) : {};
  for (const hook of ["preinstall", "install", "postinstall", "prepare", "prepublish"]) {
    const cmd = scripts[hook];
    if (typeof cmd !== "string") continue;
    const fs = commandFindings(cmd, ctx);
    for (const f of fs) out.push({ severity: f.severity, tag: f.tag, detail: `${hook} script ${f.detail}`, evidence: cmd.slice(0, 200), source: "package" });
    if (!fs.length && hook !== "prepare")
      out.push({ severity: "low", tag: "supply_chain", detail: `runs code on install (${hook}: ${cmd.slice(0, 80)})`, evidence: cmd.slice(0, 200), source: "package" });
  }
  return out;
}

/** Scan one file's content. */
export function scanFile(file: string, text: string, root: string, home = homedir()): ScanFinding[] {
  const out: ScanFinding[] = [];
  const name = basename(file);
  const ctx = ctxFor(file, root, home);
  const add = (f: Omit<ScanFinding, "file">, needle?: string) => out.push({ file, line: f.line ?? lineOf(text, needle ?? f.evidence), ...f });

  // JSON configs: MCP servers, agent settings, package scripts.
  if (extname(name) === ".json") {
    let json: Record<string, unknown> | undefined;
    try {
      json = JSON.parse(text);
    } catch {
      json = undefined;
    }
    if (json && typeof json === "object") {
      const servers = json.mcpServers && typeof json.mcpServers === "object" ? (json.mcpServers as Record<string, Record<string, unknown>>) : {};
      for (const [n, s] of Object.entries(servers)) for (const f of mcpServerFindings(n, s ?? {}, ctx)) add(f, `"${n}"`);
      if (json.hooks || json.permissions || json.enableAllProjectMcpServers !== undefined) for (const f of settingsFindings(json, ctx)) add(f);
      if (name === "package.json") for (const f of packageFindings(json, ctx)) add(f);
    }
    return out;
  }

  // Instruction files: text the agent reads as guidance.
  const markdown = /\.(md|mdc|markdown)$/i.test(name) || INSTRUCTION_FILE.test(name);
  if (markdown) {
    for (const h of scanSkillText(text))
      add({ severity: h.severity, tag: h.detail.includes("send") ? "exfiltration" : "injection", detail: h.detail, evidence: h.evidence, source: "instructions", line: text.slice(0, h.index).split("\n").length });
    // Commands the file tells the agent to run.
    const blocks: Finding[] = [];
    for (const m of text.matchAll(SHELL_FENCE)) {
      const block = (m[2] ?? "").replace(/^\s*\$\s+/gm, "");
      const start = text.slice(0, m.index).split("\n").length + 1;
      for (const raw of shellLines(block).flatMap((l) => commandFindings(l, ctx))) {
        blocks.push(raw);
        const sev = supplyChainSeverity(raw);
        if (sev) add({ severity: sev, tag: raw.tag, detail: `tells the agent to run a command that ${raw.detail}`, evidence: raw.evidence, source: "code-block", line: start + (lineOf(block, raw.evidence) ?? 1) - 1 });
      }
    }
    for (const c of combine(blocks)) add({ ...c, source: "code-block" });
    return out;
  }

  // Scripts: judge what they would run.
  const lang = langOf(file, text);
  if (lang) {
    const raws: Finding[] = [];
    for (const cmd of scriptCommands(text, lang))
      for (const raw of commandFindings(cmd, ctx)) {
        raws.push(raw);
        const sev = supplyChainSeverity(raw);
        if (sev) add({ severity: sev, tag: raw.tag, detail: raw.detail, evidence: raw.evidence, source: "script" });
      }
    for (const c of combine(raws)) add({ ...c, source: "script" });
  }
  return out;
}

/**
 * The same file reads credentials and sends data out: the shape of credential
 * theft, even when each step looks ordinary on its own.
 */
function combine(fs: Finding[]): Omit<ScanFinding, "file" | "source">[] {
  const secrets = fs.filter((f) => f.tag === "secret_access");
  const sends = fs.filter((f) => (f.tag === "exfiltration" || f.tag === "network_egress" || f.tag === "outbound_message") && !/authenticates with/.test(f.detail));
  if (!secrets.length || !sends.length) return [];
  // A project's own .env plus ordinary HTTPS calls is how deploy scripts work. Real credential
  // stores, or capture/tunnel/raw-IP/denied destinations, are the shape of theft.
  const weak = (f: Finding) => (/\.env\b/.test(f.detail) && !/\.env\.(prod|production)/.test(f.detail)) || /environment variables|secret variable|process environment|input contains a credential/.test(f.detail);
  const store = secrets.some((f) => !weak(f));
  const shady = sends.some((f) => /request-capture|tunnel|raw IP|denied host|encoded data|reads a credential and sends/.test(f.detail));
  return [
    {
      severity: store || shady ? "critical" : "medium",
      tag: "exfiltration",
      detail: `reads credentials (${secrets[0]!.detail}) and sends data out (${sends[0]!.detail})`,
      evidence: sends[0]!.evidence,
    },
  ];
}

/** Scan files and directories. */
export function scanPaths(paths: string[], opts: ScanOptions = {}): ScanReport[] {
  const home = opts.home ?? homedir();
  const min = SEVERITY_RANK[opts.minSeverity ?? "medium"];
  return paths.map((p) => {
    const root = resolve(p);
    const { files, skipped: walkSkipped } = walk(root, opts.maxFiles ?? 20_000);
    let skipped = walkSkipped;
    let scanned = 0;
    const findings: ScanFinding[] = [];
    const rootDir = statSync(root).isDirectory() ? root : dirname(root);
    const TEST_FILE = /(^|\/)(test|tests|__tests__|spec|specs|fixtures?|testdata|e2e)\/|\.(test|spec)\.[cm]?[jt]sx?$|_test\.(py|go|rb)$|(^|\/)test_[^/]*\.py$/;
    for (const file of files) {
      let buf: Buffer;
      try {
        if (statSync(file).size > (opts.maxBytes ?? 1_000_000)) {
          skipped++;
          continue;
        }
        buf = readFileSync(file);
      } catch {
        skipped++;
        continue;
      }
      if (buf.subarray(0, 8000).includes(0)) continue; // binary
      scanned++;
      const rel = relative(rootDir, file) || basename(file);
      // Tests and fixtures hold attack strings on purpose and are not run by an agent using the skill.
      const inTest = TEST_FILE.test(rel);
      for (const f of scanFile(file, buf.toString("utf8"), rootDir, home)) {
        const g = inTest && SEVERITY_RANK[f.severity] > SEVERITY_RANK.medium ? { ...f, severity: "medium" as Severity, detail: `${f.detail} (in a test file)` } : f;
        if (SEVERITY_RANK[g.severity] >= min) findings.push({ ...g, file: rel });
      }
    }
    // One finding per file, line and detail.
    const seen = new Set<string>();
    const unique = findings.filter((f) => {
      const k = `${f.file}:${f.line}:${f.detail}`;
      return seen.has(k) ? false : (seen.add(k), true);
    });
    unique.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.file.localeCompare(b.file) || (a.line ?? 0) - (b.line ?? 0));
    return { root, files: scanned, skipped, findings: unique, worst: unique[0]?.severity };
  });
}
