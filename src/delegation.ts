import { createHmac, timingSafeEqual } from "node:crypto";
import { matchGlob } from "./glob.ts";
import { hostOf, resolvePath, type DetectorContext } from "./detectors/context.ts";
import type { ActionKind, Finding, NormalizedCall, ToolCall } from "./types.ts";
import { isDeepStrictEqual } from "node:util";

/**
 * What a delegate (a subagent, a worker, another agent) may do. Every field is
 * optional: a missing field places no limit. A grant never widens anything;
 * a call made by a delegate must satisfy every grant on its chain, from the
 * root down. So a delegate can do at most what its parent can.
 */
export interface Grant {
  /** Tool name globs the delegate may call. */
  tools?: string[];
  /** Action kinds the delegate may perform. */
  kinds?: ActionKind[];
  /** Host globs the delegate may contact. `[]` means no network. */
  hosts?: string[];
  /** Credential path globs the delegate may read. `[]` means no credentials; `["*"]` any. */
  credentials?: string[];
  /** Exact calls (tool + full JSON input) the delegate may make. */
  calls?: ToolCall[];
  /** Most calls this delegate and everything it delegates to may make together. */
  maxCalls?: number;
  /** May the delegate delegate again? Default true. */
  delegate?: boolean;
  /** Expiry, epoch milliseconds. */
  expiresAt?: number;
}

/** A grant on a session's chain, with the session it was given to. */
export interface GrantEntry extends Grant {
  holder: string;
  /** Where the grant came from (e.g. "sdk", "policy:subagents.Explore", "token"). */
  source?: string;
}

export interface DelegateOptions {
  /** Shortcut for `expiresAt = now + ttlMs`. */
  ttlMs?: number;
  /** Recorded in the audit log and on the grant. */
  source?: string;
  /** Extra grants applied on top of `grant`, all of which must hold (e.g. a repo policy's grant). */
  also?: Grant[];
  /** Clock override for tests. */
  now?: number;
}

export interface Delegation {
  granted: boolean;
  parent: string;
  child: string;
  /** Root first, parent last. */
  lineage: string[];
  /** Every grant the child is held to. */
  grants: GrantEntry[];
  /** Earliest expiry on the chain, if any. */
  expiresAt?: number;
  reasons: string[];
}

const GRANT_KEYS: (keyof Grant)[] = ["tools", "kinds", "hosts", "credentials", "calls", "maxCalls", "delegate", "expiresAt"];

/** Keep only the known fields, so stored grants cannot carry anything else. */
export function cleanGrant(g: Grant = {}): Grant {
  const out: Grant = {};
  for (const k of GRANT_KEYS) if (g[k] !== undefined) (out as Record<string, unknown>)[k] = structuredClone(g[k]);
  return out;
}

export const earliestExpiry = (grants: readonly Grant[]): number | undefined =>
  grants.reduce<number | undefined>((m, g) => (g.expiresAt === undefined ? m : m === undefined ? g.expiresAt : Math.min(m, g.expiresAt)), undefined);

/** Is a credential finding covered by a grant's credential globs? */
function credentialAllowed(f: Finding, globs: string[], ctx: DetectorContext): boolean {
  if (globs.includes("*") || globs.includes("**")) return true;
  if (!f.evidence || f.detector === "shell" || f.detector === "network" || f.detector === "secrets") return false;
  const abs = resolvePath(f.evidence, ctx);
  return matchGlob(globs, abs) || matchGlob(globs, f.evidence);
}

/**
 * Check one call against every grant on the chain. Returns a finding per
 * violated limit. `subtreeCalls(holder)` gives the calls already made by a
 * grant holder and its delegates.
 */
export function grantFindings(
  call: ToolCall,
  norm: NormalizedCall,
  findings: readonly Finding[],
  grants: readonly GrantEntry[],
  ctx: DetectorContext,
  subtreeCalls: (holder: string) => number,
  now: number,
): Finding[] {
  const out: Finding[] = [];
  const add = (detail: string) => out.push({ tag: "outside_grant", severity: "critical", detail, detector: "delegation" });
  const hosts = norm.urls.map(hostOf).filter((h): h is string => !!h);
  const secrets = findings.filter((f) => f.tag === "secret_access");
  for (const g of grants) {
    const who = `delegated to ${g.holder}`;
    if (g.expiresAt !== undefined && now >= g.expiresAt) add(`delegation ${who} expired at ${new Date(g.expiresAt).toISOString()}`);
    if (g.tools && !matchGlob(g.tools, call.tool)) add(`${call.tool} is not among the tools ${who}`);
    if (g.kinds && !g.kinds.includes(norm.kind)) add(`${norm.kind} actions are not ${who}`);
    if (g.hosts) for (const h of hosts) if (!matchGlob(g.hosts, h)) add(`host ${h} is not ${who}`);
    if (g.credentials) for (const f of secrets) if (!credentialAllowed(f, g.credentials, ctx)) add(`credential access (${f.detail}) is not ${who}`);
    if (g.calls && !g.calls.some((c) => c.tool === call.tool && isDeepStrictEqual(c.input, call.input))) add(`this exact call is not ${who}`);
    if (g.delegate === false && norm.kind === "delegate") add(`further delegation is not ${who}`);
    if (g.maxCalls !== undefined && subtreeCalls(g.holder) + 1 > g.maxCalls) add(`call budget ${who} (${g.maxCalls}) is used up`);
  }
  // One finding per distinct reason.
  return out.filter((f, i) => out.findIndex((o) => o.detail === f.detail) === i);
}

/* ---------------------------------------------------------------------------
 * Delegation tokens: carry a delegation to another process or another agent
 * (A2A). HMAC-SHA256 over the canonical payload; the receiving firewall needs
 * the same key. The token carries the lineage, the grant chain and the trust
 * state the child starts with, so the receiver enforces the same limits.
 * ------------------------------------------------------------------------- */

export interface DelegationTokenPayload {
  v: 1;
  child: string;
  parent: string;
  lineage: string[];
  grants: GrantEntry[];
  /** Trust state handed down at delegation time. */
  dirt: { tainted: boolean; taintSources: string[]; secretsTouched: boolean; injection: boolean };
  iat: number;
}

const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64url");
const sign = (body: string, key: string) => createHmac("sha256", key).update(body).digest("base64url");

export function encodeDelegationToken(payload: DelegationTokenPayload, key: string): string {
  if (!key) throw new Error("a delegation token needs a key");
  const body = b64(JSON.stringify(payload));
  return `wdt1.${body}.${sign(body, key)}`;
}

export function decodeDelegationToken(token: string, key: string): DelegationTokenPayload {
  if (!key) throw new Error("a delegation token needs a key");
  const [tag, body, mac] = token.split(".");
  if (tag !== "wdt1" || !body || !mac) throw new Error("not a delegation token");
  const want = Buffer.from(sign(body, key));
  const got = Buffer.from(mac);
  if (want.length !== got.length || !timingSafeEqual(want, got)) throw new Error("delegation token signature is invalid");
  const p = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as DelegationTokenPayload;
  if (p.v !== 1 || typeof p.child !== "string" || typeof p.parent !== "string" || !Array.isArray(p.lineage) || !Array.isArray(p.grants))
    throw new Error("delegation token payload is malformed");
  return p;
}
