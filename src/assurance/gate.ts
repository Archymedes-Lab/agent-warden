import { randomUUID } from "node:crypto";
import { redactValue } from "../audit.ts";
import { type AssurancePolicy, type AuthorityEvent, checkPolicy, type Permit } from "./authority.ts";
import { canon, digestOf, GENESIS, type Json } from "./canon.ts";
import { AUTHORITY_TYPE, type Envelope, type Signer, type Trust, unseal } from "./dsse.ts";
import { type Entry, Ledger } from "./ledger.ts";
import type { Reason } from "./reasons.ts";

/** Refusals a fresh human approval can cure, as opposed to refusals that will stand. */
const REAPPROVE = new Set<Reason>([
  "missing_permit", "unknown_permit", "expired", "permit_used", "args_mismatch", "tool_mismatch", "policy_changed", "context_unbound", "context_changed",
  "condition_missing", "condition_changed", "ttl_exceeds_policy", "revoked", "wrong_audience",
]);

/** A tool held by the gate. The agent never sees the implementation or its credential. */
export interface GatedTool {
  version: string;
  run(args: Record<string, Json>, ctx: { operation: string; conditions: Record<string, Json> }): Promise<unknown> | unknown;
  /** Read the facts approvals depend on from the system of record. */
  observe?(args: Record<string, Json>): Promise<Record<string, Json>> | Record<string, Json>;
  /** Look at the destination, not the tool's reply, to confirm the effect. */
  confirm?(args: Record<string, Json>, output: unknown, operation: string): Promise<boolean> | boolean;
  /** For tools that bring information in: name where it came from, and the gate records it as a source for the run. */
  source?(args: Record<string, Json>): string;
}

export type ContextChange =
  | { kind: "source"; uri: string; sha256: string; via: string }
  | { kind: "model"; model: string }
  | { kind: "instructions"; sha256: string };

export interface ActionRequest {
  run: string;
  agent: string;
  tool: string;
  args: Record<string, Json>;
  /** Leave out and the gate looks for a permit that covers these exact arguments. */
  permit?: string;
  operation?: string;
  /** How the action got here, e.g. ["agent", "queued"]. Claimed by the caller. */
  lineage?: string[];
}
export type Outcome = "confirmed" | "completed" | "unconfirmed" | "error";
export interface ActionResult {
  allowed: boolean;
  operation: string;
  permit: string | null;
  reasons: Reason[];
  /** True when a new approval could make this succeed. */
  reauthorize: boolean;
  outcome?: Outcome;
  output?: unknown;
  error?: string;
}

interface RunState { revision: string; model: string | null }
interface Held { permit: Permit; issued: number; revoked: boolean; used: number }

export interface GateOptions {
  signer: Signer;
  trust: Trust;
  tools: Record<string, GatedTool>;
  ledgerPath?: string;
  now?: () => number;
}

const ID = /^[\w.:@/-]{1,200}$/;
function needId(v: unknown, what: string): asserts v is string {
  if (typeof v !== "string" || !ID.test(v)) throw new TypeError(`${what} must be 1-200 letters, digits or . _ : @ / -`);
}

/**
 * The enforcement point. It holds the tool credentials, decides at the moment of execution, writes the decision to
 * disk before the tool runs, and signs everything. State is rebuilt from the ledger, so a restart forgets nothing.
 */
export class Gate {
  readonly ledger: Ledger;
  readonly name: string;
  private policy?: { doc: AssurancePolicy; sha256: string };
  private permits = new Map<string, Held>();
  private runs = new Map<string, RunState>();
  private operations = new Set<string>();
  private open = new Map<string, { operation: string; tool: string }>();
  private stopped = false;
  private auth = { seq: 0, prev: GENESIS, at: 0, freshAt: -1, hashes: [] as string[] };

  constructor(private o: GateOptions) {
    if (o.signer.role !== "gate") throw new TypeError("a gate needs a gate key");
    if (!o.trust.keys.some((k) => k.role === "gate" && k.keyid === o.signer.keyid)) throw new Error("the trust file does not list this gate's key");
    this.name = o.signer.name;
    this.ledger = new Ledger(o.signer, { path: o.ledgerPath, now: o.now });
    for (const { entry, hash } of this.ledger.entries) this.replay(entry, hash);
  }

  private replay(entry: Entry, hash: string) {
    const b = entry.body;
    if (entry.type === "authority") this.applyAuthority(this.openAuthority(b.envelope as unknown as Envelope), entry.at);
    else if (entry.type === "context") this.applyContext(b.run as string, b.revision as string, b.change as unknown as ContextChange);
    else if (entry.type === "decision") {
      this.operations.add(b.operation as string);
      if (b.verdict === "allow") {
        const held = b.permit ? this.permits.get(b.permit as string) : undefined;
        if (held) held.used++;
        this.open.set(hash, { operation: b.operation as string, tool: b.tool as string });
      }
    } else if (entry.type === "outcome") this.open.delete(b.decision as string);
  }

  private openAuthority(env: Envelope) {
    const { payload, hash } = unseal<AuthorityEvent>(env, AUTHORITY_TYPE, "authority", this.o.trust);
    return { e: payload, hash };
  }

  private applyAuthority({ e, hash }: { e: AuthorityEvent; hash: string }, receivedAt: number) {
    if (e.type === "policy") this.policy = { doc: e.policy, sha256: digestOf(e.policy) };
    else if (e.type === "permit") this.permits.set(e.permit.id, { permit: e.permit, issued: e.at, revoked: false, used: 0 });
    else if (e.type === "revoke") { const h = this.permits.get(e.permit); if (h) h.revoked = true; }
    else if (e.type === "halt") this.stopped = true;
    else if (e.type === "resume") this.stopped = false;
    this.auth.seq = e.seq + 1;
    this.auth.prev = hash;
    this.auth.at = e.at;
    this.auth.hashes.push(hash);
    // An event dated in the future must not buy extra freshness.
    this.auth.freshAt = Math.max(this.auth.freshAt, Math.min(e.at, receivedAt));
  }

  /** Take in signed authority events. Already-seen events are ignored; a gap or a rewritten past throws. */
  sync(feed: Envelope[]): number {
    let added = 0;
    for (const env of feed) {
      const opened = this.openAuthority(env);
      const { e, hash } = opened;
      if (e.seq < this.auth.seq) {
        if (this.auth.hashes[e.seq] !== hash) throw new Error(`the authority feed was rewritten at event ${e.seq}`);
        continue;
      }
      if (e.seq !== this.auth.seq || e.prev !== this.auth.prev || e.at < this.auth.at) throw new Error(`the authority feed has a gap before event ${e.seq}`);
      if (e.type === "policy") checkPolicy(e.policy);
      if (e.type === "permit" && (this.permits.has(e.permit.id) || digestOf(e.permit.args) !== e.permit.args_sha256)) throw new Error("the authority feed holds an invalid permit");
      const { entry } = this.ledger.append("authority", { envelope: env as unknown as Json });
      this.applyAuthority(opened, entry.at);
      added++;
    }
    return added;
  }

  private applyContext(run: string, revision: string, change: ContextChange) {
    this.runs.set(run, { revision, model: change.kind === "model" ? change.model : this.runs.get(run)?.model ?? null });
  }

  /** Record what the agent has taken in. Each change gives the run a new revision. */
  context(run: string, change: ContextChange): string {
    needId(run, "run");
    const clean = { ...change } as Record<string, Json>;
    if (!["source", "model", "instructions"].includes(change.kind)) throw new TypeError("unknown context change");
    const revision = digestOf({ parent: this.runs.get(run)?.revision ?? GENESIS, change: clean });
    this.ledger.append("context", { run, revision, change: clean });
    this.applyContext(run, revision, change);
    return revision;
  }
  revision = (run: string): string | null => this.runs.get(run)?.revision ?? null;

  /** Record something reported by an adapter (CI job, agent hook, SBOM). Signed as received, not as true. */
  event(source: string, kind: string, data: Json, run: string | null = null) {
    return this.ledger.append("event", { source, kind, run, data });
  }

  private judge(q: { tool: string; args: string | null; run: string; operation: string; permit: string | null; observed: Record<string, Json> | null }, now: number): Reason[] {
    const out: Reason[] = [];
    const no = (r: Reason, when: boolean) => { if (when) out.push(r); };
    no("malformed_request", q.args === null);
    no("duplicate_operation", this.operations.has(q.operation));
    no("halted", this.stopped);
    if (!this.policy) return [...out, "no_policy"];
    const { doc, sha256 } = this.policy;
    const rule = Object.hasOwn(doc.tools, q.tool) ? doc.tools[q.tool] : undefined;
    if (!rule || !Object.hasOwn(this.o.tools, q.tool)) return [...out, "unknown_tool"];
    const run = this.runs.get(q.run);
    no("missing_model", !!rule.require_model && !run?.model);
    if (!rule.permit) return out;
    no("authority_stale", now - this.auth.freshAt > doc.max_authority_age_ms);
    if (q.permit === null) return [...out, "missing_permit"];
    const held = this.permits.get(q.permit);
    if (!held) return [...out, "unknown_permit"];
    const { permit: p, issued } = held;
    no("wrong_audience", p.audience !== this.name);
    no("not_yet_valid", now < p.not_before);
    no("expired", now >= p.expires_at);
    no("ttl_exceeds_policy", p.expires_at - issued > rule.max_ttl_ms!);
    no("revoked", held.revoked);
    no("permit_used", held.used >= p.max_uses);
    no("tool_mismatch", p.tool !== q.tool);
    no("args_mismatch", q.args !== null && p.args_sha256 !== q.args);
    no("policy_changed", p.policy_sha256 !== sha256);
    no("context_unbound", !!rule.bind_context && !p.context);
    no("context_changed", !!p.context && (p.context.run !== q.run || p.context.revision !== run?.revision));
    const required = rule.conditions ?? [];
    no("condition_missing", required.some((c) => !Object.hasOwn(p.conditions, c)));
    const names = Object.keys(p.conditions);
    no("condition_unobservable", names.length > 0 && names.some((c) => !q.observed || !Object.hasOwn(q.observed, c)));
    no("condition_changed", !!q.observed && names.some((c) => Object.hasOwn(q.observed!, c) && canon(q.observed![c]) !== canon(p.conditions[c])));
    return out;
  }

  /** The permit that covers this request, or failing that the one that comes closest, so the refusal says why. */
  private choose(q: Omit<Parameters<Gate["judge"]>[0], "permit">, now: number): string | null {
    let best: { id: string; n: number } | undefined;
    for (const [id, h] of this.permits) {
      if (h.permit.tool !== q.tool) continue;
      const n = this.judge({ ...q, permit: id }, now).length;
      if (!best || n <= best.n) best = { id, n };
    }
    return best?.id ?? null;
  }

  async execute(req: ActionRequest): Promise<ActionResult> {
    needId(req.run, "run"); needId(req.agent, "agent"); needId(req.tool, "tool");
    if (req.operation !== undefined) needId(req.operation, "operation");
    if (req.permit !== undefined) needId(req.permit, "permit");
    const operation = req.operation ?? randomUUID();
    const lineage = (req.lineage ?? ["agent"]).slice(0, 16).map((x) => String(x).slice(0, 100));
    const tool = Object.hasOwn(this.o.tools, req.tool) ? this.o.tools[req.tool] : undefined;
    // Freeze the arguments now: what is judged is what runs, whatever the caller does to its object meanwhile.
    let text: string | null = null;
    try { text = canon(req.args); } catch { /* recorded as malformed */ }
    if (text !== null && !text.startsWith("{")) text = null;
    const copy = () => JSON.parse(text!) as Record<string, Json>;
    const args = text === null ? null : digestOf(copy());

    let observed: Record<string, Json> | null = null;
    if (tool?.observe && text !== null) {
      try { observed = JSON.parse(canon(await tool.observe(copy()))) as Record<string, Json>; } catch { observed = null; }
    }
    // No awaits from here until the decision is on disk, so nothing can change between judging and consuming.
    const now = this.ledger.now();
    const q = { tool: req.tool, args, run: req.run, operation, observed };
    const rule = this.policy && Object.hasOwn(this.policy.doc.tools, req.tool) ? this.policy.doc.tools[req.tool] : undefined;
    const permit = rule?.permit ? req.permit ?? this.choose(q, now) : null;
    const reasons = this.judge({ ...q, permit }, now);
    const run = this.runs.get(req.run);
    const allowed = reasons.length === 0;
    const { hash } = this.ledger.append("decision", {
      operation, run: req.run, agent: req.agent, lineage, tool: req.tool, tool_version: tool?.version ?? null,
      args_sha256: args, args_view: text === null ? null : (JSON.parse(JSON.stringify(redactValue(copy()))) as Json),
      permit, verdict: allowed ? "allow" : "deny", reasons, policy_sha256: this.policy?.sha256 ?? null,
      context: run?.revision ?? null, model: run?.model ?? null, observed,
    }, now);
    this.operations.add(operation);
    const base = { operation, permit, reasons, reauthorize: !allowed && reasons.every((r) => REAPPROVE.has(r)) };
    if (!allowed) return { allowed: false, ...base };

    const held = permit ? this.permits.get(permit) : undefined;
    if (held) held.used++; // spent now, and stays spent if the tool fails or the gate dies
    this.open.set(hash, { operation, tool: req.tool });
    let outcome: Outcome, output: unknown, error: string | undefined;
    try {
      output = await tool!.run(copy(), { operation, conditions: held ? structuredClone(held.permit.conditions) : {} });
      outcome = "completed";
      if (tool!.confirm) {
        try { outcome = (await tool!.confirm(copy(), output, operation)) === true ? "confirmed" : "unconfirmed"; }
        catch { outcome = "unconfirmed"; }
      }
    } catch (e) {
      outcome = "error";
      error = e instanceof Error ? e.message : String(e);
    }
    let output_sha256: string | null = null;
    try { output_sha256 = output === undefined ? null : digestOf(output); } catch { /* not JSON: left out rather than hashed wrongly */ }
    this.ledger.append("outcome", { operation, decision: hash, status: outcome, input_sha256: args, output_sha256 });
    this.open.delete(hash);
    if (tool!.source && output_sha256) this.context(req.run, { kind: "source", uri: tool!.source(copy()), sha256: output_sha256, via: req.tool });
    return { allowed: true, ...base, outcome, ...(output === undefined ? {} : { output }), ...(error === undefined ? {} : { error }) };
  }

  /** Outstanding permits and, for each, why it could no longer be used. Finds stale approvals before the agent does. */
  permitStatus(): { id: string; tool: string; expires_in_ms: number; usable: boolean; reasons: Reason[] }[] {
    const now = this.ledger.now();
    return [...this.permits].map(([id, h]) => {
      const run = h.permit.context?.run ?? "";
      // Facts are read only at execution, so assume they hold here.
      const reasons = this.judge({ tool: h.permit.tool, args: h.permit.args_sha256, run, operation: "", permit: id, observed: h.permit.conditions }, now)
        .filter((r) => r !== "missing_model" || !!h.permit.context);
      return { id, tool: h.permit.tool, expires_in_ms: Math.max(0, h.permit.expires_at - now), usable: reasons.length === 0, reasons };
    });
  }

  /** Allowed operations with no recorded outcome: in flight, or cut off by a crash. Check the destination by hand. */
  unresolved = (): { operation: string; tool: string }[] => [...this.open.values()];
  get halted(): boolean { return this.stopped; }
  get authorityAgeMs(): number { return this.ledger.now() - this.auth.freshAt; }
}
