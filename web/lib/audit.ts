/**
 * Reading agent-warden audit logs in the browser (or Bun): parsing and
 * hash-chain verification with Web Crypto. The canonical form and the hash
 * rule are the same as src/audit.ts in agent-warden: sha256 over JSON with
 * sorted keys of every field except `hash`, and `prev` is the previous hash.
 * HMAC-keyed logs cannot be checked without the key; we say so.
 */

export interface AuditEntry {
  seq: number;
  ts: string;
  session: string;
  tool: string;
  kind: string;
  verdict: string;
  reasons: string[];
  rules: string[];
  tags: string[];
  tainted: boolean;
  input: unknown;
  prev: string;
  hash: string;
}

export const GENESIS = "0".repeat(64);

export function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object")
    return `{${Object.keys(value as object)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical((value as Record<string, unknown>)[k])}`)
      .join(",")}}`;
  return JSON.stringify(value) ?? "null";
}

export async function sha256(text: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export interface ParseResult {
  entries: AuditEntry[];
  errors: string[];
}

const isEntry = (v: unknown): v is AuditEntry => {
  const e = v as AuditEntry;
  return !!e && typeof e === "object" && Number.isInteger(e.seq) && typeof e.session === "string" && typeof e.tool === "string" &&
    typeof e.verdict === "string" && typeof e.hash === "string" && typeof e.prev === "string" && Array.isArray(e.reasons) && Array.isArray(e.tags);
};

export function parseAudit(text: string): ParseResult {
  const entries: AuditEntry[] = [];
  const errors: string[] = [];
  text.split("\n").forEach((line, i) => {
    if (!line.trim()) return;
    try {
      const v = JSON.parse(line);
      if (isEntry(v)) entries.push(v);
      else errors.push(`line ${i + 1}: not an audit entry`);
    } catch {
      errors.push(`line ${i + 1}: not JSON`);
    }
  });
  return { entries, errors };
}

export interface ChainResult {
  ok: boolean;
  /** "unkeyed" = plain sha256 verified; "keyed-or-tampered" = hashes do not match plain sha256. */
  mode: "verified" | "broken" | "keyed-or-tampered" | "empty";
  checked: number;
  firstBad?: number;
  detail: string;
}

export async function verifyChain(entries: readonly AuditEntry[]): Promise<ChainResult> {
  if (entries.length === 0) return { ok: false, mode: "empty", checked: 0, detail: "no entries" };
  let prev = entries[0]!.seq === 0 ? GENESIS : entries[0]!.prev; // a tail of a longer log starts mid-chain
  let hashMismatch: number | undefined;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i]!;
    if (i > 0 && e.seq !== entries[i - 1]!.seq + 1)
      return { ok: false, mode: "broken", checked: i, firstBad: e.seq, detail: `sequence jumps from ${entries[i - 1]!.seq} to ${e.seq}: entries missing or reordered` };
    if (e.prev !== prev)
      return { ok: false, mode: "broken", checked: i, firstBad: e.seq, detail: `entry ${e.seq} does not link to the entry before it` };
    const { hash, ...body } = e;
    if (hashMismatch === undefined && (await sha256(canonical(body))) !== hash) hashMismatch = e.seq;
    prev = hash;
  }
  if (hashMismatch !== undefined) {
    // Links are intact but contents do not hash: either an HMAC-keyed log or edited contents.
    return { ok: false, mode: "keyed-or-tampered", checked: entries.length, firstBad: hashMismatch,
      detail: `links intact, but entry ${hashMismatch} does not match its sha256: an HMAC-keyed log (verify with \`warden verify\` and the key) or edited contents` };
  }
  return { ok: true, mode: "verified", checked: entries.length, detail: `${entries.length} entries, every hash and link verified` };
}
