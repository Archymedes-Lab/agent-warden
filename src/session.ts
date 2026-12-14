import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { GrantEntry } from "./delegation.ts";
import type { RiskTag, Severity } from "./types.ts";

/** What the firewall remembers about one agent session. */
export interface SessionState {
  calls: number;
  /** The session has read content an attacker could have written. */
  tainted: boolean;
  taintSources: string[];
  /** The session has touched credentials (read a key file, dumped env...). */
  secretsTouched: boolean;
  tagCounts: Partial<Record<RiskTag, number>>;
  /** Content this session read was flagged as a prompt injection. */
  injection: boolean;
  injectionSignals: string[];
  /** Calls denied so far (feeds the circuit breaker). */
  denies: number;
  /** Set when the circuit breaker trips; every later call is denied until resumed. */
  tripped?: string;
  /** Scripts this session wrote that would do something risky when run. */
  scripts: Record<string, { tag: RiskTag; severity: Severity; detail: string }[]>;
  /** The session that delegated to this one. */
  parent?: string;
  /** Ancestors, root first, parent last. Empty for a root session. */
  lineage: string[];
  /** Delegate sessions this session created (most recent last, capped). */
  children?: string[];
  /** Grants this session is held to (its own and every ancestor's). */
  grants: GrantEntry[];
  /** Calls, denials and tags of this session and all its delegates together. */
  subtree: { calls: number; denies: number; tags: Partial<Record<RiskTag, number>> };
}

export const freshSession = (): SessionState => ({
  calls: 0,
  tainted: false,
  taintSources: [],
  secretsTouched: false,
  tagCounts: {},
  injection: false,
  injectionSignals: [],
  denies: 0,
  scripts: {},
  lineage: [],
  grants: [],
  subtree: { calls: 0, denies: 0, tags: {} },
});

export interface SessionStore {
  get(id: string): SessionState;
  set(id: string, state: SessionState): void;
}

export class MemorySessionStore implements SessionStore {
  private map = new Map<string, SessionState>();
  get(id: string): SessionState {
    return structuredClone(this.map.get(id) ?? freshSession());
  }
  set(id: string, state: SessionState): void {
    this.map.set(id, structuredClone(state));
  }
}

/** One JSON file per session. Used by the hook, where every call is a new process. */
export class FileSessionStore implements SessionStore {
  constructor(private dir: string) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  private file(id: string): string {
    return join(this.dir, `${id.replace(/[^A-Za-z0-9_.-]/g, "_").slice(0, 120) || "default"}.json`);
  }
  get(id: string): SessionState {
    let text: string;
    try {
      text = readFileSync(this.file(id), "utf8");
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return freshSession();
      throw e;
    }
    // A session file that exists but cannot be read must not turn into a fresh session:
    // that would drop taint, delegation limits and counts. Fail so the caller fails closed.
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new Error(`session state for ${id} is corrupt (${this.file(id)})`);
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error(`session state for ${id} is corrupt (${this.file(id)})`);
    const fresh = freshSession();
    const s = { ...fresh, ...(parsed as Partial<SessionState>) };
    s.subtree = { ...fresh.subtree, ...(s.subtree ?? {}) };
    return s;
  }
  set(id: string, state: SessionState): void {
    const f = this.file(id);
    const tmp = `${f}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(state), { mode: 0o600 });
    renameSync(tmp, f);
  }
}
