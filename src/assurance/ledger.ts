import { closeSync, existsSync, fstatSync, fsyncSync, mkdirSync, openSync, readFileSync, statSync, truncateSync, writeSync } from "node:fs";
import { dirname } from "node:path";
import { withLock } from "../audit.ts";
import { GENESIS, type Json, sha256 } from "./canon.ts";
import { type Envelope, LEDGER_TYPE, makeTrust, seal, type Signer, unseal } from "./dsse.ts";

export interface Entry<B = Record<string, Json>> { v: 1; seq: number; prev: string; at: number; type: string; body: B }

/**
 * Append-only, signed, hash-chained history. One writer at a time: if the file has grown or shrunk since this
 * writer last touched it, the append fails instead of forking the chain or missing a consumed permit.
 */
export class Ledger {
  private lines: string[] = [];
  private size = 0;
  private broken = false;
  readonly entries: { entry: Entry; hash: string }[] = [];

  constructor(private signer: Signer, private opts: { path?: string; now?: () => number } = {}) {
    if (signer.role !== "gate") throw new TypeError("a ledger needs a gate key");
    if (!opts.path) return;
    mkdirSync(dirname(opts.path), { recursive: true, mode: 0o700 });
    withLock(opts.path, () => this.load(opts.path!));
  }

  private load(path: string) {
    if (!existsSync(path)) return;
    const raw = readFileSync(path);
    const end = raw.lastIndexOf(10) + 1; // a line without its newline was cut off by a crash
    const trust = makeTrust([this.signer]);
    for (const line of raw.subarray(0, end).toString("utf8").split("\n").filter(Boolean)) {
      const { payload, hash } = unseal<Entry>(JSON.parse(line) as Envelope, LEDGER_TYPE, "gate", trust);
      if (payload.seq !== this.entries.length || payload.prev !== this.head.hash) throw new Error(`ledger chain is broken at entry ${this.entries.length}`);
      this.lines.push(line);
      this.entries.push({ entry: payload, hash });
    }
    this.size = end;
    if (end < raw.length) {
      // The torn entry never finished, so whatever it recorded had not been acted on: a tool runs only after its
      // decision is on disk. Say so in the history rather than dropping the bytes silently.
      truncateSync(path, end);
      this.append("recovery", { torn_bytes: raw.length - end, torn_sha256: sha256(raw.subarray(end)) });
    }
  }

  get head(): { entries: number; hash: string } {
    return { entries: this.entries.length, hash: this.entries.at(-1)?.hash ?? GENESIS };
  }

  /** Never earlier than the last entry: setting the clock back must not revive an expired permit. */
  now(): number {
    return Math.max(this.entries.at(-1)?.entry.at ?? 0, Math.floor((this.opts.now ?? Date.now)()));
  }

  append(type: string, body: Record<string, Json>, at = this.now()): { entry: Entry; hash: string } {
    if (this.broken) throw new Error("ledger is closed after a failed write; reopen it");
    const entry: Entry = { v: 1, seq: this.entries.length, prev: this.head.hash, at, type, body };
    const env = seal(LEDGER_TYPE, entry, this.signer);
    const line = JSON.stringify(env);
    if (this.opts.path) this.write(this.opts.path, line + "\n");
    this.lines.push(line);
    const stored = { entry: JSON.parse(Buffer.from(env.payload, "base64").toString("utf8")) as Entry, hash: sha256(Buffer.from(env.payload, "base64")) };
    this.entries.push(stored);
    return stored;
  }

  private write(path: string, text: string) {
    withLock(path, () => {
      const actual = existsSync(path) ? statSync(path).size : 0;
      if (actual !== this.size) throw new Error("another process has written to this ledger; refusing to fork it");
      const fd = openSync(path, "a", 0o600);
      try {
        const data = Buffer.from(text);
        for (let off = 0; off < data.length; ) off += writeSync(fd, data, off);
        fsyncSync(fd);
        this.size = fstatSync(fd).size;
      } catch (e) {
        this.broken = true;
        throw e;
      } finally {
        closeSync(fd);
      }
    });
  }

  text = (): string => this.lines.map((l) => l + "\n").join("");
}
