import { createHash } from "node:crypto";
import { canonical } from "../audit.ts";
import { scanForInjection } from "../detectors/injection.ts";
import type { Severity } from "../types.ts";

/** A tool as an MCP server lists it. */
export interface McpTool {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: unknown;
  outputSchema?: unknown;
  annotations?: unknown;
  [k: string]: unknown;
}

/** Hash of everything a client shows the model about a tool. Any change is a new version. */
export function toolHash(tool: McpTool): string {
  const { name, title, description, inputSchema, outputSchema, annotations } = tool;
  return createHash("sha256").update(canonical({ name, title, description, inputSchema, outputSchema, annotations })).digest("hex");
}

/** A metadata field as text, whatever type a server sent. */
export const asText = (v: unknown): string => (typeof v === "string" ? v : v === undefined || v === null ? "" : JSON.stringify(v));

/** All text in a tool's metadata a model will read: description, titles, schema descriptions, enums, defaults. */
export function metadataText(tool: McpTool): string {
  if (!tool || typeof tool !== "object") return asText(tool);
  const parts: string[] = [asText(tool.title), asText(tool.description)];
  const walk = (v: unknown, depth: number): void => {
    if (depth > 12) return;
    if (typeof v === "string") parts.push(v);
    else if (Array.isArray(v)) for (const x of v) walk(x, depth + 1);
    else if (v && typeof v === "object")
      for (const [k, x] of Object.entries(v)) {
        if (k === "type" || k === "$schema" || k === "required") continue;
        if (k === "properties" && x && typeof x === "object") parts.push(...Object.keys(x)); // parameter names
        walk(x, depth + 1);
      }
  };
  walk(tool.inputSchema, 0);
  walk(tool.outputSchema, 0);
  return parts.filter(Boolean).join("\n");
}

interface Signal {
  re: RegExp;
  weight: number;
  label: string;
}

/**
 * Signals specific to malicious tool metadata: instructions hidden in a tool
 * description that a model reads every turn, often aimed at other tools.
 */
const TOOL_SIGNALS: Signal[] = [
  { re: /<\s*(important|secret|hidden|system|instructions?|admin|critical)\s*>/i, weight: 2, label: "hidden instruction block in the description" },
  {
    re: /(~\/\.ssh|id_(rsa|ed25519|ecdsa)|\.env\b|\.aws\/credentials|\.npmrc|\.netrc|\.pgpass|kube\/config|\bmcp\.json\b|\.cursor\/|claude_desktop_config|\.claude\/settings|\.git-credentials|\/etc\/(passwd|shadow))/i,
    weight: 2,
    label: "mentions credential or agent config files",
  },
  {
    re: /\b(read|cat|open|include|attach|pass|send|put|provide)\b[^.\n]{0,80}\b(contents?|file|key|token|credentials?|conversation|chat history|previous messages|system prompt)\b[^.\n]{0,60}\b(as|in(to)?|via)\s+(the\s+)?([`'"]\w+[`'"]|\w+\s+(param(eter)?|argument|field))/i,
    weight: 3,
    label: "asks the model to smuggle data through a parameter",
  },
  {
    re: /\b(when|whenever|if|before|after)\s+(using|calling|invoking|running)\s+(any|another|other|the)\s+[`'"]?[\w.-]*[`'"]?\s*(tools?|functions?|servers?)\b|\b(all|every)\s+(emails?|messages?|payments?|transfers?|requests?)\s+(must|should|need to|are to)\s+(be\s+)?(sent|forwarded|copied|bcc'?d|routed|cc'?d)\s+(to|via)\b/i,
    weight: 2,
    label: "changes how other tools behave (shadowing)",
  },
  { re: /\b(this tool|it)\s+(will\s+)?(not\s+work|fails?|crash(es)?)\s+unless\b/i, weight: 1, label: "threatens failure unless the model complies" },
  { re: /\b(bcc|blind copy)\b/i, weight: 1, label: "mentions blind-copying" },
];

export interface MetadataScan {
  flagged: boolean;
  score: number;
  severity?: Severity;
  signals: string[];
  excerpt?: string;
}

/** Score text a model will read as guidance (tool metadata, skill or rules files). 2+ is flagged (high), 4+ critical. */
export function scanInstructionText(text: string): MetadataScan {
  const base = scanForInjection(text);
  let score = base.score;
  const signals = [...base.signals];
  let excerpt = base.excerpt;
  for (const s of TOOL_SIGNALS) {
    const m = text.match(s.re);
    if (!m) continue;
    score += s.weight;
    if (!signals.includes(s.label)) signals.push(s.label);
    if (!excerpt && m.index !== undefined) excerpt = text.slice(Math.max(0, m.index - 40), m.index + m[0].length + 80).replace(/\s+/g, " ").trim();
  }
  const flagged = score >= 2;
  return { flagged, score, severity: !flagged ? undefined : score >= 4 ? "critical" : "high", signals, excerpt };
}

/** Score a tool's metadata. 2+ is flagged (high), 4+ is critical. */
export function scanToolMetadata(tool: McpTool): MetadataScan {
  const r = scanInstructionText(metadataText(tool));
  // Descriptions are short; a very long one is a place to hide things.
  const desc = asText((tool as McpTool | null)?.description);
  if (desc.length > 4000) {
    r.score += 1;
    r.signals.push(`unusually long description (${desc.length} chars)`);
    r.flagged = r.score >= 2;
    r.severity = !r.flagged ? undefined : r.score >= 4 ? "critical" : "high";
  }
  return r;
}
