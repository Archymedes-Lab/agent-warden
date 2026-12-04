/**
 * Proof-Carrying Actions (PCA).
 *
 * An agent may not simply call a tool: it submits the call together with a
 * proof object, and a small verifier (not a model) checks the proof before
 * the call runs. The proof says *why this call is allowed*:
 *
 *   1. warrant   – a verbatim quote from the user's request that the action serves;
 *   2. chain     – the grant chain from the user down to the acting agent;
 *   3. action    – the concrete call (tool, kind, host, path).
 *
 * The verifier checks four obligations, all decidable and cheap:
 *
 *   W  the warrant occurs in the request (whitespace and case normalised);
 *   A  every grant in the chain is a subset of the one above it (attenuation);
 *   P  the action satisfies every grant in the chain (conjunction);
 *   T  no grant on the chain has expired.
 *
 * Glob subsumption (child ⊆ parent) is decided by matching the child's
 * pattern, with its `*` treated as a literal, against the parent pattern.
 * This is sound (never says ⊆ when it is not) though not complete, as long as
 * patterns contain no literal `*`. tests/proof.test.ts checks soundness.
 */

export interface Grant {
  holder: string;
  tools?: string[];
  kinds?: string[];
  hosts?: string[];
  paths?: string[];
  /** Epoch ms. */
  expiresAt?: number;
}

export interface Action {
  tool: string;
  kind: string;
  host?: string;
  path?: string;
}

export interface Proof {
  request: string;
  warrant: string;
  chain: Grant[];
  action: Action;
}

export interface Obligation {
  id: "W" | "A" | "P" | "T";
  label: string;
  ok: boolean;
  detail: string;
}

export interface Verdict {
  ok: boolean;
  obligations: Obligation[];
}

const esc = (s: string) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&");
export const globRe = (g: string) => new RegExp(`^${g.split("*").map(esc).join(".*")}$`, "i");
export const matches = (globs: readonly string[], value: string) => globs.some((g) => globRe(g).test(value));

/** Is every value matched by `child` also matched by some pattern in `parent`? Sound, not complete. */
export function globSubsumed(child: string, parent: readonly string[]): boolean {
  return parent.some((p) => globRe(p).test(child));
}

const FIELDS = ["tools", "kinds", "hosts", "paths"] as const;
type Field = (typeof FIELDS)[number];

/** Reasons `child` is not a subset of `parent`; empty when it is. */
export function attenuationGaps(parent: Grant, child: Grant): string[] {
  const gaps: string[] = [];
  for (const f of FIELDS) {
    const p = parent[f];
    if (!p) continue; // parent places no limit
    const c = child[f];
    if (!c) { gaps.push(`${child.holder} has no ${f} limit but ${parent.holder} limits ${f}`); continue; }
    for (const g of c) if (!globSubsumed(g, p)) gaps.push(`${child.holder} ${f} "${g}" is outside ${parent.holder}'s [${p.join(", ")}]`);
  }
  if (parent.expiresAt !== undefined && (child.expiresAt === undefined || child.expiresAt > parent.expiresAt))
    gaps.push(`${child.holder} outlives ${parent.holder}'s expiry`);
  return gaps;
}

function fieldValue(a: Action, f: Field): string | undefined {
  return f === "tools" ? a.tool : f === "kinds" ? a.kind : f === "hosts" ? a.host : a.path;
}

/** Reasons the action breaks `g`; empty when allowed. */
export function permissionGaps(g: Grant, a: Action): string[] {
  const gaps: string[] = [];
  for (const f of FIELDS) {
    const allowed = g[f];
    if (!allowed) continue;
    const v = fieldValue(a, f);
    if (v === undefined) continue; // the action does not use this dimension (e.g. no host)
    if (!matches(allowed, v)) gaps.push(`${g.holder} does not allow ${f.slice(0, -1)} "${v}"`);
  }
  return gaps;
}

const norm = (s: string) => s.toLowerCase().replace(/\s+/g, " ").trim();

export function verify(proof: Proof, now = Date.now()): Verdict {
  const w = norm(proof.warrant);
  const W: Obligation = {
    id: "W", label: "Warrant is in the request",
    ok: w.length >= 3 && norm(proof.request).includes(w),
    detail: w.length < 3 ? "warrant is empty or too short" : norm(proof.request).includes(w) ? `"${proof.warrant.trim()}" found in the request` : "the quoted warrant does not appear in the user's request",
  };
  const aGaps = proof.chain.slice(1).flatMap((g, i) => attenuationGaps(proof.chain[i]!, g));
  const A: Obligation = {
    id: "A", label: "Each grant narrows its parent",
    ok: proof.chain.length > 0 && aGaps.length === 0,
    detail: proof.chain.length === 0 ? "empty grant chain" : aGaps.length ? aGaps.join("; ") : `${proof.chain.length} grant(s), each within the one above`,
  };
  const pGaps = proof.chain.flatMap((g) => permissionGaps(g, proof.action));
  const P: Obligation = {
    id: "P", label: "Action satisfies every grant",
    ok: proof.chain.length > 0 && pGaps.length === 0,
    detail: pGaps.length ? pGaps.join("; ") : proof.chain.length ? "allowed by every grant on the chain" : "no grant to authorise it",
  };
  const expired = proof.chain.filter((g) => g.expiresAt !== undefined && g.expiresAt <= now);
  const T: Obligation = {
    id: "T", label: "No grant has expired",
    ok: expired.length === 0,
    detail: expired.length ? `expired: ${expired.map((g) => g.holder).join(", ")}` : "all grants current",
  };
  const obligations = [W, A, P, T];
  return { ok: obligations.every((o) => o.ok), obligations };
}
