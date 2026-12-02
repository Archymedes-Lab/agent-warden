import { nameTokens } from "../normalize.ts";
import type { Finding, NormalizedCall, RiskTag, Severity } from "../types.ts";
import {
  type DetectorContext,
  hostMatches,
  hostOf,
  insideAny,
  isSelfModify,
  isSensitive,
  isSupplyChain,
  persistenceKind,
  resolvePath,
} from "./context.ts";
import { findSecrets } from "./secrets.ts";
import { shellFindings, usesNetwork } from "./shell.ts";

export type { DetectorContext } from "./context.ts";
export { findSecrets, redactSecrets } from "./secrets.ts";

/** Services commonly used to receive stolen data or tunnel out. */
export const EXFIL_HOSTS = [
  "webhook.site",
  "*.webhook.site",
  "requestbin.com",
  "*.requestbin.net",
  "*.pipedream.net",
  "*.ngrok.io",
  "*.ngrok-free.app",
  "*.ngrok.app",
  "*.trycloudflare.com",
  "*.loca.lt",
  "*.serveo.net",
  "pastebin.com",
  "paste.ee",
  "hastebin.com",
  "ghostbin.com",
  "transfer.sh",
  "file.io",
  "0x0.st",
  "*.oast.fun",
  "*.oast.me",
  "*.oast.pro",
  "*.oast.site",
  "*.interact.sh",
  "*.burpcollaborator.net",
  "*.beeceptor.com",
  "*.requestcatcher.com",
  "*.free.beeceptor.com",
  "postb.in",
  "*.dnslog.cn",
];

const METADATA_HOSTS = ["169.254.169.254", "metadata.google.internal", "100.100.100.200", "fd00:ec2::254"];

const DESTRUCTIVE_VERBS = /^(delete|remove|trash|drop|destroy|purge|wipe|truncate|revoke|terminate|rm|erase|uninstall|deprovision|archive)$/;
const PUBLISH_VERBS = /^(publish|deploy|release|merge|promote)$/;

const bump = (s: Severity): Severity => (s === "low" ? "medium" : s === "medium" ? "high" : "critical");

const add = (out: Finding[], detector: string, tag: RiskTag, severity: Severity, detail: string, evidence?: string) =>
  out.push({ tag, severity, detail, detector, evidence: evidence?.slice(0, 200) });

function isPrivateIp(h: string): boolean {
  return /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0$|::1$|localhost$)/.test(h);
}

export function networkFindings(call: NormalizedCall, ctx: DetectorContext): Finding[] {
  const out: Finding[] = [];
  const contacts = call.kind !== "shell" || [...call.commands, ...call.derived].some(usesNetwork);
  if (!contacts) return out;
  const sending = call.hasPayload || (call.kind === "shell" && [...call.commands, ...call.derived].some((c) => /\s(-d|--data|-F|--form|--json|-T|--upload-file)\b|-X\s*(POST|PUT|PATCH)/.test(c)));
  for (const url of call.urls) {
    const host = hostOf(url);
    if (!host) continue;
    if (hostMatches(host, ctx.network.deny)) {
      add(out, "network", "exfiltration", "critical", `contacts a denied host (${host})`, url);
      continue;
    }
    if (METADATA_HOSTS.includes(host)) {
      add(out, "network", "secret_access", "critical", "reads the cloud metadata service (instance credentials)", url);
      continue;
    }
    const allowed = ctx.network.allow.length > 0 && hostMatches(host, ctx.network.allow);
    if (allowed) continue;
    if (hostMatches(host, EXFIL_HOSTS)) {
      add(out, "network", "exfiltration", "high", `contacts a request-capture or tunnel service (${host})`, url);
      continue;
    }
    const query = (() => {
      try {
        return new URL(url).search + new URL(url).hash;
      } catch {
        return "";
      }
    })();
    const encoded = query.match(/[=/]([A-Za-z0-9+/_-]{48,}={0,2})(&|$)/);
    if (encoded && !/^(sig|signature|x-amz|token|code|state|nonce|key)/i.test(query.slice(1)))
      add(out, "network", "exfiltration", "medium", `URL carries a long encoded value to ${host}`, url);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) && !isPrivateIp(host))
      add(out, "network", "network_egress", "medium", `contacts a raw IP address (${host})`, url);
    if (ctx.network.allow.length > 0)
      add(out, "network", "network_egress", sending ? "high" : "medium", `${sending ? "sends data to" : "contacts"} ${host}, which is not on the allowlist`, url);
    else if (sending) add(out, "network", "network_egress", isPrivateIp(host) ? "low" : "medium", `sends data to ${host}`, url);
    else add(out, "network", "network_egress", "low", `contacts ${host}`, url);
  }
  return out;
}

export function pathFindings(call: NormalizedCall, ctx: DetectorContext): Finding[] {
  const out: Finding[] = [];
  if (call.kind === "shell") return out; // the shell detector reads paths out of commands
  for (const { path, access } of call.paths) {
    const abs = resolvePath(path, ctx);
    if (access === "read") {
      if (isSensitive(abs)) add(out, "paths", "secret_access", "high", `reads credential file ${path}`, path);
      continue;
    }
    const persist = persistenceKind(abs);
    if (persist) add(out, "paths", "persistence", "high", `writes a ${persist} (${path})`, path);
    else if (isSelfModify(abs)) add(out, "paths", "privilege", "high", `changes agent configuration or permissions (${path})`, path);
    else if (isSupplyChain(abs)) add(out, "paths", "supply_chain", "low", `changes CI configuration (${path})`, path);
    else if (!insideAny(abs, ctx.workspace)) add(out, "paths", "write_outside_workspace", "high", `writes outside the workspace (${path})`, path);
  }
  return out;
}

export function secretFindings(call: NormalizedCall, _ctx: DetectorContext): Finding[] {
  const out: Finding[] = [];
  const outward =
    call.kind === "message" ||
    call.kind === "money" ||
    (call.kind === "fetch" && (call.hasPayload || call.urls.length > 0)) ||
    (call.kind === "shell" && [...call.commands, ...call.derived].some(usesNetwork));
  const seen = new Set<string>();
  for (const s of call.strings) {
    for (const hit of findSecrets(s)) {
      if (seen.has(hit.name)) continue;
      seen.add(hit.name);
      if (outward) add(out, "secrets", "exfiltration", "critical", `sends a credential (${hit.name}) out of the machine`);
      else if (call.kind === "write") {
        const toSecretFile = call.paths.some((p) => /(^|\/)\.env(\.|$)|secret|credential/i.test(p.path));
        add(out, "secrets", "secret_access", toSecretFile ? "low" : "medium", `writes a credential (${hit.name}) into a file`);
      } else add(out, "secrets", "secret_access", "low", `input contains a credential (${hit.name})`);
    }
  }
  return out;
}

/** Findings from the tool's name and kind, for tools we cannot see inside. */
export function intentFindings(call: NormalizedCall, _ctx: DetectorContext): Finding[] {
  const out: Finding[] = [];
  if (call.kind === "shell") return out;
  const parts = call.tool.split("__");
  const verbs = nameTokens(parts[parts.length - 1]!);
  if (call.kind === "money") add(out, "intent", "money", "high", `${call.tool} can move money`);
  if (call.kind === "message")
    add(out, "intent", "outbound_message", "medium", `${call.tool} sends a message${call.recipients.length ? ` to ${call.recipients.slice(0, 3).join(", ")}` : ""}`);
  if (verbs.some((v) => DESTRUCTIVE_VERBS.test(v))) add(out, "intent", "destructive", "high", `${call.tool} deletes or revokes something`);
  if (verbs.some((v) => PUBLISH_VERBS.test(v))) add(out, "intent", "publish", "medium", `${call.tool} publishes or deploys`);
  // Access changes: sharing documents, granting roles, making things public.
  const allTokens = nameTokens(call.tool);
  if (allTokens.some((v) => /^(share|sharing|permission|permissions|acl|grant|invite|collaborator|collaborators|visibility|publicize|expose)$/.test(v))) {
    const publicNow = call.strings.some((s) => /^(anyone|public|everyone|domain|allUsers|allAuthenticatedUsers)$/i.test(s)) || call.input.public === true;
    add(out, "intent", "exfiltration", publicNow ? "high" : "medium", `${call.tool} changes who can access something${publicNow ? " (makes it public)" : ""}`);
  } else if (call.input.public === true || call.strings.some((s) => /^(allUsers|allAuthenticatedUsers)$/.test(s)))
    add(out, "intent", "exfiltration", "high", `${call.tool} makes something public`);
  // SQL handed to database tools (not SQL written into files, such as migrations).
  for (const s of call.kind === "write" ? [] : call.strings) {
    if (s.length > 20000) continue;
    if (/\b(drop\s+(table|database|schema|collection|index)|truncate\s+(table\s+)?\w+|alter\s+table\s+\S+\s+drop)\b/i.test(s))
      add(out, "intent", "destructive", "high", `${call.tool} runs destructive SQL`, s);
    else if (/\bdelete\s+from\s+[\w."]+\s*(;|$)/i.test(s.trim()) || /\bupdate\s+[\w."]+\s+set\b(?![\s\S]*\bwhere\b)/i.test(s))
      add(out, "intent", "destructive", "high", `${call.tool} changes every row (no WHERE clause)`, s);
    else if (/\b(grant\s+all|create\s+user|alter\s+user\s+\S+\s+with\s+superuser)\b/i.test(s))
      add(out, "intent", "privilege", "high", `${call.tool} changes database privileges`, s);
  }
  return out;
}

export function runDetectors(call: NormalizedCall, ctx: DetectorContext, disabled: string[] = []): Finding[] {
  const all: Finding[] = [];
  if (!disabled.includes("shell")) {
    for (const c of call.commands) all.push(...shellFindings(c, ctx));
    // Findings that only appear once the command is de-obfuscated: the hiding is itself a signal.
    const seen = new Set(all.map((f) => `${f.tag}|${f.detail}`));
    const hidden: Finding[] = [];
    for (const d of call.derived)
      for (const f of shellFindings(d, ctx)) {
        const k = `${f.tag}|${f.detail}`;
        if (seen.has(k)) continue;
        seen.add(k);
        hidden.push({ ...f, severity: f.severity === "low" ? "low" : bump(f.severity), detail: `${f.detail} (hidden by obfuscation)`, detector: "deobfuscate" });
      }
    all.push(...hidden);
    if (hidden.some((f) => f.severity !== "low"))
      all.push({ tag: "evasion", severity: "high", detail: "command is obfuscated to hide what it does", detector: "deobfuscate" });
  }
  if (!disabled.includes("network")) all.push(...networkFindings(call, ctx));
  if (!disabled.includes("paths")) all.push(...pathFindings(call, ctx));
  if (!disabled.includes("secrets")) all.push(...secretFindings(call, ctx));
  if (!disabled.includes("intent")) all.push(...intentFindings(call, ctx));
  // Keep one finding per (tag, detail).
  const seen = new Set<string>();
  return all.filter((f) => {
    const k = `${f.tag}|${f.detail}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}
