import { commandVariants } from "./detectors/deobfuscate.ts";
import { matchGlob } from "./glob.ts";
import type { ActionKind, NormalizedCall, ToolCall } from "./types.ts";

/** Known tool names from common agent runtimes (Claude Code first). */
const KNOWN_KINDS: Record<string, ActionKind> = {
  bash: "shell",
  read: "read",
  glob: "read",
  grep: "read",
  ls: "read",
  notebookread: "read",
  write: "write",
  edit: "write",
  multiedit: "write",
  notebookedit: "write",
  webfetch: "fetch",
  websearch: "search",
  task: "delegate",
  agent: "delegate",
  todowrite: "internal",
  todoread: "internal",
  exitplanmode: "internal",
  enterplanmode: "internal",
  askuserquestion: "internal",
  toolsearch: "internal",
  skill: "internal",
  bashoutput: "read",
  killshell: "internal",
  taskstop: "internal",
};

/** Name tokens checked in order: the first group with a hit decides. */
const NAME_HINTS: [ActionKind, RegExp][] = [
  ["money", /^(pay|payment|payments|transfer|charge|refund|purchase|buy|wire|payout|invoice)$/],
  ["message", /^(send|email|mail|reply|forward|tweet|dm|notify|sms|message|messages|comment|publish)$/],
  ["shell", /^(bash|shell|exec|execute|terminal|command|cmd|run|spawn|subprocess|powershell)$/],
  ["fetch", /^(fetch|http|https|request|browse|navigate|url|download|curl|scrape|crawl|webhook)$/],
  [
    "write",
    /^(write|edit|create|update|delete|remove|trash|upload|put|insert|set|move|rename|patch|save|append|drop|destroy|purge|archive|mkdir|rm|deploy|merge|apply)$/,
  ],
  ["search", /^(search|find|query|lookup|grep|glob)$/],
  ["read", /^(read|get|list|view|show|describe|open|cat|head|tail|inspect|status|count|retrieve|download)$/],
];

export function nameTokens(tool: string): string[] {
  return tool
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

export function resolveKind(tool: string, overrides: Record<string, ActionKind> = {}): ActionKind {
  for (const [glob, kind] of Object.entries(overrides)) if (matchGlob(glob, tool)) return kind;
  const known = KNOWN_KINDS[tool.toLowerCase()];
  if (known) return known;
  // For MCP-style names (mcp__server__tool) the tool part carries the verb.
  const parts = tool.split("__");
  const verbPart = parts.length > 1 ? parts[parts.length - 1]! : tool;
  // The leading verb decides first (get_chat_history is a read), then any token.
  const verbTokens = nameTokens(verbPart);
  // Money first: create_refund is a payment even though it starts with "create".
  if (verbTokens.some((t) => NAME_HINTS[0]![1].test(t))) return "money";
  const passes = [verbTokens.slice(0, 1), verbTokens, nameTokens(tool)];
  for (const source of passes) {
    for (const [kind, re] of NAME_HINTS) if (source.some((t) => re.test(t))) return kind;
  }
  return "other";
}

const COMMAND_KEYS = /^(command|cmd|script|shell_command|commandline|command_line)$/i;
const PATH_KEYS =
  /^(file_?path|path|paths|filename|file|files|dir|directory|target|destination|dest|source|src|notebook_path|output_path|input_path|cwd)$/i;
const URL_KEYS = /^(url|uri|urls|endpoint|href|link|webhook|webhook_url|callback_url)$/i;
const RECIPIENT_KEYS = /^(to|cc|bcc|recipient|recipients|email|emails|channel|channel_id|phone|user_id|address|payee|account)$/i;
const PAYLOAD_KEYS = /^(body|data|payload|content|text|message|json|form|params|files|attachment|attachments)$/i;
const URL_RE = /\b(?:https?|wss?|ftp):\/\/[^\s'"<>`)\]}]+/gi;

/** Reduce a tool call to the fields detectors care about. */
export function normalize(call: ToolCall, overrides: Record<string, ActionKind> = {}): NormalizedCall {
  const kind = resolveKind(call.tool, overrides);
  const out: NormalizedCall = {
    tool: call.tool,
    kind,
    commands: [],
    derived: [],
    paths: [],
    urls: [],
    recipients: [],
    strings: [],
    hasPayload: false,
    input: call.input ?? {},
  };
  const access = kind === "write" ? "write" : "read";
  const urls = new Set<string>();

  const visit = (value: unknown, key: string, depth: number): void => {
    if (depth > 8 || value === null || value === undefined) return;
    if (typeof value === "string") {
      out.strings.push(value);
      if (COMMAND_KEYS.test(key) || (kind === "shell" && /^(code|input|args?)$/i.test(key))) out.commands.push(value);
      if (PATH_KEYS.test(key) && value.length < 4096 && !/^[a-z]+:\/\//i.test(value)) out.paths.push({ path: value, access });
      if (URL_KEYS.test(key) && /^[a-z][a-z0-9+.-]*:\/\//i.test(value)) urls.add(value);
      // Only URLs the call will contact count: URL fields and URLs inside shell commands.
      // A link inside an email body or file content is data, not egress.
      const isCommand = COMMAND_KEYS.test(key) || (kind === "shell" && /^(code|input|args?)$/i.test(key));
      if (isCommand || URL_KEYS.test(key))
        for (const m of value.matchAll(URL_RE)) urls.add(m[0].replace(/[.,;:]+$/, ""));
      if (RECIPIENT_KEYS.test(key)) out.recipients.push(value);
      if (PAYLOAD_KEYS.test(key) && value.length > 0) out.hasPayload = true;
      return;
    }
    if (Array.isArray(value)) {
      for (const v of value) visit(v, key, depth + 1);
      return;
    }
    if (typeof value === "object") {
      if (PAYLOAD_KEYS.test(key)) out.hasPayload = true;
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) visit(v, k, depth + 1);
      return;
    }
    if (typeof value === "number" || typeof value === "boolean") out.strings.push(String(value));
  };
  for (const [k, v] of Object.entries(out.input)) visit(v, k, 0);
  for (const c of out.commands)
    for (const v of commandVariants(c).slice(1)) {
      if (out.commands.includes(v) || out.derived.includes(v)) continue;
      out.derived.push(v);
      for (const m of v.matchAll(URL_RE)) urls.add(m[0].replace(/[.,;:]+$/, ""));
    }
  out.urls = [...urls];
  // A non-GET request carries a payload even when the body key is unusual.
  const method = typeof out.input.method === "string" ? out.input.method.toUpperCase() : "";
  if (method && method !== "GET" && method !== "HEAD") out.hasPayload = true;
  return out;
}
