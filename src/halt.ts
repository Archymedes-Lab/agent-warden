import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

export interface HaltRecord {
  at: string;
  reason: string;
}

export interface HaltState {
  /** Every session is stopped. */
  all?: HaltRecord;
  /** Individual sessions that are stopped. */
  sessions: Record<string, HaltRecord>;
}

export interface Halted extends HaltRecord {
  scope: "all" | "session";
}

/**
 * The stop switch. Checked before anything else on every call, with no cache,
 * so a stop takes effect on the agent's very next tool call in every session.
 */
export interface HaltSource {
  halted(session: string): Halted | undefined;
  stop(opts?: { session?: string; reason?: string }): void;
  resume(opts?: { session?: string }): void;
  state(): HaltState;
}

const check = (s: HaltState, session: string): Halted | undefined =>
  s.all ? { ...s.all, scope: "all" } : s.sessions[session] ? { ...s.sessions[session]!, scope: "session" } : undefined;

function apply(s: HaltState, op: "stop" | "resume", session?: string, reason?: string): HaltState {
  const next: HaltState = { all: s.all, sessions: { ...s.sessions } };
  if (op === "stop") {
    const rec = { at: new Date().toISOString(), reason: reason ?? "stopped by user" };
    if (session) next.sessions[session] = rec;
    else next.all = rec;
  } else if (session) delete next.sessions[session];
  else {
    next.all = undefined;
    next.sessions = {};
  }
  return next;
}

export class MemoryHalt implements HaltSource {
  private s: HaltState = { sessions: {} };
  halted(session: string) {
    return check(this.s, session);
  }
  stop(o: { session?: string; reason?: string } = {}) {
    this.s = apply(this.s, "stop", o.session, o.reason);
  }
  resume(o: { session?: string } = {}) {
    this.s = apply(this.s, "resume", o.session);
  }
  state() {
    return structuredClone(this.s);
  }
}

/** A JSON file shared by every hook process. A file that cannot be read counts as stopped. */
export class FileHalt implements HaltSource {
  constructor(readonly path: string) {}
  state(): HaltState {
    let raw: string;
    try {
      raw = readFileSync(this.path, "utf8");
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return { sessions: {} };
      return { all: { at: new Date().toISOString(), reason: `stop file unreadable (${(e as Error).message}); failing closed` }, sessions: {} };
    }
    try {
      const s = JSON.parse(raw) as HaltState;
      return { all: s.all, sessions: s.sessions ?? {} };
    } catch {
      return { all: { at: new Date().toISOString(), reason: "stop file is corrupt; failing closed" }, sessions: {} };
    }
  }
  halted(session: string) {
    return check(this.state(), session);
  }
  private write(s: HaltState) {
    mkdirSync(dirname(this.path), { recursive: true, mode: 0o700 });
    const tmp = `${this.path}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(s, null, 2), { mode: 0o600 });
    renameSync(tmp, this.path);
  }
  stop(o: { session?: string; reason?: string } = {}) {
    this.write(apply(this.state(), "stop", o.session, o.reason));
  }
  resume(o: { session?: string } = {}) {
    const s = this.state();
    // A corrupt file reads as "all stopped"; resume rewrites it cleanly.
    this.write(apply(s.all?.reason.includes("failing closed") ? { sessions: {} } : s, "resume", o.session));
  }
}
