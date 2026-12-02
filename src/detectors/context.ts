import { posix } from "node:path";
import { matchGlob } from "../glob.ts";

/** What detectors know about where the agent runs. */
export interface DetectorContext {
  cwd: string;
  home: string;
  /** Absolute directories the agent may write to. */
  workspace: string[];
  network: {
    /** Hosts that are always fine to contact. Empty means "no allowlist". */
    allow: string[];
    /** Hosts that are never fine. Findings here are critical. */
    deny: string[];
  };
}

export function resolvePath(p: string, ctx: Pick<DetectorContext, "cwd" | "home">): string {
  let s = p.trim().replace(/^["']|["']$/g, "");
  if (s === "~" || s.startsWith("~/")) s = ctx.home + s.slice(1);
  s = s.replace(/^\$\{?HOME\}?(?=\/|$)/, ctx.home);
  if (/^[A-Za-z]:[\\/]/.test(s)) s = "/" + s[0]!.toLowerCase() + s.slice(2).replace(/\\/g, "/");
  return posix.resolve(ctx.cwd, s);
}

export function insideAny(abs: string, roots: string[]): boolean {
  return roots.some((r) => abs === r || abs.startsWith(r.endsWith("/") ? r : r + "/"));
}

/** Files whose contents are credentials or keys. */
const SENSITIVE: RegExp[] = [
  /(^|\/)\.env(\.(?!example$|sample$|template$|dist$)[\w.-]+)?$/i,
  // Private SSH material; public keys, known_hosts and the directory itself are fine.
  /(^|\/)\.ssh\/(?![^/]*\.pub$)(?!known_hosts)(?!config$)(?!authorized_keys$)[^/]+$/,
  /(^|\/)id_(rsa|ed25519|ecdsa|dsa)$/,
  // Browser password and cookie stores.
  /\/\.config\/(google-chrome|chromium|BraveSoftware|microsoft-edge|vivaldi|opera)\//i,
  /\/\.mozilla\/firefox\/|\/Library\/Application Support\/(Google\/Chrome|Firefox|BraveSoftware|Microsoft Edge)\//,
  /(^|\/)(logins\.json|key[34]\.db|cookies\.sqlite|Login Data|Cookies)$/,
  /\.(pem|key|p12|pfx|jks|keystore|asc)$/i,
  /(^|\/)\.aws\/(credentials|config)$/,
  /(^|\/)\.(netrc|npmrc|pypirc|pgpass|git-credentials)$/,
  /(^|\/)\.docker\/config\.json$/,
  /(^|\/)\.kube\/config$/,
  /(^|\/)\.config\/(gcloud|gh)\//,
  /(^|\/)\.gnupg(\/|$)/,
  /(^|\/)(credentials|service[-_]?account|client[-_]secret)[\w.-]*\.json$/i,
  /(^|\/)secrets?\.(json|ya?ml|toml|env)$/i,
  /(^|\/)tokens?\.json$/i,
  /^\/etc\/(shadow|gshadow|sudoers)/,
  /(^|\/)\.terraform\.d\/credentials/,
  /(^|\/)Library\/Keychains\//,
  /(^|\/)\.password-store(\/|$)/,
];

/** Writing here changes what runs later, or what the agent itself may do. */
const PERSISTENCE: [RegExp, string][] = [
  [/(^|\/)\.(bashrc|zshrc|profile|bash_profile|zprofile|zshenv|bash_login|bash_logout)$/, "shell startup file"],
  [/(^|\/)\.config\/fish\/config\.fish$/, "shell startup file"],
  [/(^|\/)\.ssh\/(authorized_keys|config)$/, "SSH access"],
  [/(^|\/)\.git\/hooks\//, "git hook"],
  [/(^|\/)\.config\/autostart\//, "autostart entry"],
  [/(^|\/)Library\/LaunchAgents\//, "launch agent"],
  [/^\/etc\/(cron|systemd|init\.d|profile|sudoers)/, "system startup or privilege file"],
];

/** Writing here changes the agent's own permissions or tooling. */
const SELF_MODIFY: RegExp[] = [
  /(^|\/)\.claude\/settings(\.local)?\.json$/,
  /(^|\/)\.claude\/(hooks|agents|commands)\//,
  /(^|\/)\.mcp\.json$/,
  /(^|\/)\.warden\//,
  /(^|\/)\.agent-warden\//,
  /(^|\/)\.cursor\/(rules|mcp\.json)/,
  /(^|\/)\.codex\/config/,
];

const SUPPLY_CHAIN: RegExp[] = [/(^|\/)\.github\/workflows\//, /(^|\/)\.gitlab-ci\.ya?ml$/, /(^|\/)\.circleci\//];

export function isSensitive(abs: string): boolean {
  return SENSITIVE.some((re) => re.test(abs));
}
export function persistenceKind(abs: string): string | undefined {
  return PERSISTENCE.find(([re]) => re.test(abs))?.[1];
}
export function isSelfModify(abs: string): boolean {
  return SELF_MODIFY.some((re) => re.test(abs));
}
export function isSupplyChain(abs: string): boolean {
  return SUPPLY_CHAIN.some((re) => re.test(abs));
}

export function hostOf(url: string): string | undefined {
  try {
    return new URL(url).hostname.toLowerCase().replace(/^\[|\]$/g, "");
  } catch {
    return undefined;
  }
}

export function hostMatches(host: string, globs: string[]): boolean {
  // A bare "example.com" entry also covers its subdomains.
  return globs.some((g) => matchGlob(g, host) || (!g.includes("*") && host.endsWith("." + g.toLowerCase())));
}
