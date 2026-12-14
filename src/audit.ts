import { createHash, createHmac } from "node:crypto";
import { appendFileSync, closeSync, existsSync, fstatSync, mkdirSync, openSync, readFileSync, readSync, statSync, unlinkSync, writeSync } from "node:fs";
import { dirname } from "node:path";
import { redactSecrets } from "./detectors/secrets.ts";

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

const GENESIS = "0".repeat(64);
const MAX_STRING = 2000;

/** Redact credentials and shorten long strings, keeping a hash of what was cut. */
export function redactValue(value: unknown, depth = 0): unknown {
  if (depth > 8) return "[…]";
  if (typeof value === "string") {
    const s = redactSecrets(value);
    if (s.length <= MAX_STRING) return s;
    const digest = createHash("sha256").update(value).digest("hex").slice(0, 16);
    return `${s.slice(0, MAX_STRING)}…[+${s.length - MAX_STRING} chars, sha256:${digest}]`;
  }
  if (Array.isArray(value)) return value.slice(0, 200).map((v) => redactValue(v, depth + 1));
  if (value && typeof value === "object")
    return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([k, v]) => [k, redactValue(v, depth + 1)]));
  return value;
}

/** JSON with sorted keys, so the hash does not depend on key order. */
export function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object")
    return `{${Object.keys(value as object)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical((value as Record<string, unknown>)[k])}`)
      .join(",")}}`;
  return JSON.stringify(value) ?? "null";
}

function digest(body: Omit<AuditEntry, "hash">, key?: string): string {
  const text = canonical(body);
  return key ? createHmac("sha256", key).update(text).digest("hex") : createHash("sha256").update(text).digest("hex");
}

function lastLine(path: string): string | undefined {
  if (!existsSync(path)) return undefined;
  const fd = openSync(path, "r");
  try {
    const size = fstatSync(fd).size;
    if (size === 0) return undefined;
    const len = Math.min(size, 256 * 1024);
    const buf = Buffer.alloc(len);
    readSync(fd, buf, 0, len, size - len);
    const lines = buf.toString("utf8").split("\n").filter((l) => l.trim());
    return lines[lines.length - 1];
  } finally {
    closeSync(fd);
  }
}

const sleeper = new Int32Array(new SharedArrayBuffer(4));
const held = new Map<string, number>();

function holderAlive(lock: string): boolean {
  try {
    const pid = Number(readFileSync(lock, "utf8").trim().split(/\s+/)[0]);
    if (!Number.isInteger(pid) || pid <= 0) return true; // being written; assume alive (see the empty-file rule below)
    if (pid === process.pid) return true;
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "EPERM";
  }
}

/**
 * Cross-process lock with O_EXCL. Hook processes run in parallel when an
 * agent issues parallel tool calls; without this the audit chain could fork
 * and session counters could lose updates. The lock file holds the owner's
 * pid: a lock whose owner has exited, or that is older than 10 s, is stale.
 * Re-entrant within a process.
 */
export function withLock<T>(path: string, fn: () => T, timeoutMs = 20_000): T {
  const lock = `${path}.lock`;
  const depth = held.get(lock) ?? 0;
  if (depth > 0) {
    held.set(lock, depth + 1);
    try {
      return fn();
    } finally {
      held.set(lock, depth);
    }
  }
  // Monotonic: wall-clock jumps (common under WSL and after sleep) must not end the wait early.
  const deadline = performance.now() + timeoutMs;
  let fd: number | undefined;
  while (fd === undefined) {
    try {
      fd = openSync(lock, "wx", 0o600);
      writeSync(fd, `${process.pid} ${Date.now()}\n`);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
      try {
        // Only a lock whose holder is dead is taken over. Age alone is wall-clock based and a jump
        // forward would make a live lock look stale, letting two writers in. An empty lock file
        // (holder died between create and write) is taken over after a minute.
        const st = statSync(lock);
        const age = Date.now() - st.mtimeMs;
        if ((age > 200 && !holderAlive(lock)) || (st.size === 0 && age > 60_000)) unlinkSync(lock);
      } catch {
        /* raced with another remover */
      }
      if (performance.now() > deadline) throw new Error(`audit log is locked (${lock})`);
      Atomics.wait(sleeper, 0, 0, 2 + Math.floor(Math.random() * 6));
    }
  }
  held.set(lock, 1);
  try {
    return fn();
  } finally {
    held.delete(lock);
    closeSync(fd);
    try {
      unlinkSync(lock);
    } catch {
      /* already gone */
    }
  }
}

/**
 * Append-only, hash-chained JSONL. Each entry commits to the one before it, so
 * editing or deleting a past entry breaks every later hash. With a key, the
 * chain is an HMAC chain: someone without the key cannot rebuild it.
 */
export class AuditLog {
  constructor(
    readonly path: string,
    private key?: string,
  ) {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  }

  append(e: Omit<AuditEntry, "seq" | "prev" | "hash" | "ts" | "input"> & { input: unknown; ts?: string }): AuditEntry {
    return withLock(this.path, () => this.appendUnlocked(e));
  }

  private appendUnlocked(e: Omit<AuditEntry, "seq" | "prev" | "hash" | "ts" | "input"> & { input: unknown; ts?: string }): AuditEntry {
    const last = lastLine(this.path);
    let prev = GENESIS;
    let seq = 0;
    if (last) {
      const parsed = JSON.parse(last) as AuditEntry;
      prev = parsed.hash;
      seq = parsed.seq + 1;
    }
    const body: Omit<AuditEntry, "hash"> = {
      seq,
      ts: e.ts ?? new Date().toISOString(),
      session: e.session,
      tool: e.tool,
      kind: e.kind,
      verdict: e.verdict,
      reasons: e.reasons.map(redactSecrets),
      rules: e.rules,
      tags: e.tags,
      tainted: e.tainted,
      input: redactValue(e.input),
      prev,
    };
    const entry: AuditEntry = { ...body, hash: digest(body, this.key) };
    appendFileSync(this.path, JSON.stringify(entry) + "\n", { mode: 0o600 });
    return entry;
  }
}

export interface VerifyResult {
  ok: boolean;
  entries: number;
  /** 1-based line of the first entry that fails. */
  badLine?: number;
  error?: string;
}

export function verifyAudit(path: string, key?: string): VerifyResult {
  return verifyLines(readFileSync(path, "utf8"), key);
}

/** Verify and consume the same snapshot even if a writer is appending. */
export function readVerifiedAudit(path: string, key?: string): AuditEntry[] {
  const entries: AuditEntry[] = [];
  const result = verifyLines(readFileSync(path, "utf8"), key, entries);
  if (!result.ok) throw new Error(`audit verification failed at line ${result.badLine}: ${result.error}`);
  return entries;
}

function verifyLines(text: string, key?: string, entries?: AuditEntry[]): VerifyResult {
  const lines = text.split("\n");
  let prev = GENESIS;
  let seq = 0;
  let n = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (!line.trim()) continue;
    let entry: AuditEntry;
    try {
      entry = JSON.parse(line);
    } catch {
      return { ok: false, entries: n, badLine: i + 1, error: "line is not JSON" };
    }
    const { hash, ...body } = entry;
    if (entry.prev !== prev) return { ok: false, entries: n, badLine: i + 1, error: "chain broken: prev does not match the previous hash" };
    if (entry.seq !== seq) return { ok: false, entries: n, badLine: i + 1, error: `sequence gap: expected ${seq}, found ${entry.seq}` };
    if (digest(body, key) !== hash) return { ok: false, entries: n, badLine: i + 1, error: "hash mismatch: entry was altered" };
    entries?.push(entry);
    prev = hash;
    seq++;
    n++;
  }
  return { ok: true, entries: n };
}
