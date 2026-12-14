import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { withLock } from "../audit.ts";

/** What the gateway remembers about one tool of one server. */
export interface ToolPin {
  /** Hash of the approved metadata. Absent while the tool waits for a first approval. */
  hash?: string;
  firstSeen: string;
  approvedAt?: string;
  /** "tofu": pinned on first sight; "user": approved with `warden mcp approve`. */
  approvedBy?: "tofu" | "user";
  /** Metadata seen that differs from the approved version, or a first version that was flagged. */
  pending?: { hash: string; seen: string; reason: string; excerpt?: string; description?: string };
}

export type PinState = Record<string, Record<string, ToolPin>>;

export interface PinStore {
  load(): PinState;
  save(state: PinState): void;
  /** Read, change and write back as one step (other processes wait). */
  update<T>(fn: (state: PinState) => T): T;
}

export class MemoryPinStore implements PinStore {
  private s: PinState = {};
  load(): PinState {
    return structuredClone(this.s);
  }
  save(state: PinState): void {
    this.s = structuredClone(state);
  }
  update<T>(fn: (state: PinState) => T): T {
    const s = this.load();
    const out = fn(s);
    this.save(s);
    return out;
  }
}

export class FilePinStore implements PinStore {
  constructor(readonly path: string) {}
  load(): PinState {
    let text: string;
    try {
      text = readFileSync(this.path, "utf8");
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return {};
      throw e;
    }
    // A corrupt pin file must not reset trust (every tool would be pinned again on first sight).
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new Error(`MCP pin file is corrupt (${this.path}); fix or remove it after reviewing your servers`);
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error(`MCP pin file is corrupt (${this.path})`);
    return parsed as PinState;
  }
  save(state: PinState): void {
    mkdirSync(dirname(this.path), { recursive: true, mode: 0o700 });
    const tmp = `${this.path}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(state, null, 1), { mode: 0o600 });
    renameSync(tmp, this.path);
  }
  update<T>(fn: (state: PinState) => T): T {
    mkdirSync(dirname(this.path), { recursive: true, mode: 0o700 });
    return withLock(this.path, () => {
      const s = this.load();
      const out = fn(s);
      this.save(s);
      return out;
    });
  }
}

/** Approve what is pending: one tool, or every pending tool of a server. Returns the tools approved. */
export function approvePins(store: PinStore, server: string, tool?: string, now = new Date()): string[] {
  return store.update((s) => {
    const pins = (s[server] ??= {});
    const done: string[] = [];
    for (const [name, p] of Object.entries(pins)) {
      if (tool && name !== tool) continue;
      if (!p.pending) continue;
      p.hash = p.pending.hash;
      p.approvedAt = now.toISOString();
      p.approvedBy = "user";
      delete p.pending;
      done.push(name);
    }
    return done;
  });
}
