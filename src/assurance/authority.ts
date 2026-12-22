import { randomUUID } from "node:crypto";
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { canon, digestOf, GENESIS, type Json } from "./canon.ts";
import { AUTHORITY_TYPE, type Envelope, makeTrust, seal, type Signer, unseal } from "./dsse.ts";

export interface ToolRule {
  /** True: needs a signed permit for these exact arguments. False: may run without one, but is still recorded. */
  permit: boolean;
  /** Longest life a permit for this tool may have. Required when permit is true. */
  max_ttl_ms?: number;
  /** Facts the permit must state, and that the gate reads again at execution. */
  conditions?: string[];
  /** Permits must name the context revision they were approved under; new input then voids them. */
  bind_context?: boolean;
  /** The run must have recorded which model is acting. */
  require_model?: boolean;
}
export interface AssurancePolicy {
  id: string;
  version: string;
  /** Refuse permit-bound actions when the last signed word from the authority is older than this. */
  max_authority_age_ms: number;
  tools: Record<string, ToolRule>;
}
export interface Permit {
  id: string;
  audience: string;
  tool: string;
  args: { [key: string]: Json };
  args_sha256: string;
  not_before: number;
  expires_at: number;
  max_uses: number;
  policy_sha256: string;
  context: { run: string; revision: string } | null;
  conditions: { [name: string]: Json };
}
export type AuthorityBody =
  | { type: "policy"; policy: AssurancePolicy }
  | { type: "permit"; permit: Permit }
  | { type: "revoke"; permit: string; reason: string }
  | { type: "halt"; reason: string }
  | { type: "resume"; reason: string }
  | { type: "heartbeat" };
export type AuthorityEvent = AuthorityBody & { seq: number; prev: string; at: number };

export interface PermitInput {
  audience: string;
  tool: string;
  args: { [key: string]: Json };
  ttlMs: number;
  notBefore?: number;
  maxUses?: number;
  context?: { run: string; revision: string } | null;
  conditions?: { [name: string]: Json };
}

const positive = (n: unknown): n is number => Number.isSafeInteger(n) && (n as number) > 0;

export function checkPolicy(p: AssurancePolicy): void {
  canon(p);
  if (!p.id || !p.version || !positive(p.max_authority_age_ms) || !p.tools || typeof p.tools !== "object") throw new TypeError("policy needs id, version, max_authority_age_ms and tools");
  for (const [tool, r] of Object.entries(p.tools)) {
    if (typeof r?.permit !== "boolean") throw new TypeError(`policy for ${tool} must say whether a permit is needed`);
    if (r.permit && !positive(r.max_ttl_ms)) throw new TypeError(`policy for ${tool} needs max_ttl_ms: approvals must expire`);
    if (r.conditions && !(Array.isArray(r.conditions) && r.conditions.every((c) => typeof c === "string"))) throw new TypeError(`conditions for ${tool} must be a list of names`);
  }
}

/**
 * The human side. Holds the only key that can approve. Every event is numbered and chained, so a gate that is
 * handed a feed with a revocation removed sees the gap, and a gate that is handed nothing goes stale.
 */
export class Authority {
  private events: Envelope[] = [];
  private seq = 0;
  private prev = GENESIS;
  private lastAt = 0;
  private policy?: AssurancePolicy;
  private permits = new Set<string>();

  constructor(private signer: Signer, private opts: { path?: string; now?: () => number } = {}) {
    if (signer.role !== "authority") throw new TypeError("an authority needs an authority key");
    if (opts.path && existsSync(opts.path)) {
      const trust = makeTrust([signer]);
      for (const line of readFileSync(opts.path, "utf8").split("\n").filter(Boolean)) {
        const env = JSON.parse(line) as Envelope;
        const { payload, hash } = unseal<AuthorityEvent>(env, AUTHORITY_TYPE, "authority", trust);
        if (payload.seq !== this.seq || payload.prev !== this.prev) throw new Error("authority log is broken");
        this.track(env, payload, hash);
      }
    }
  }

  private track(env: Envelope, e: AuthorityEvent, hash: string) {
    this.events.push(env);
    this.seq = e.seq + 1;
    this.prev = hash;
    this.lastAt = e.at;
    if (e.type === "policy") this.policy = e.policy;
    if (e.type === "permit") this.permits.add(e.permit.id);
  }

  private now = () => Math.max(this.lastAt, Math.floor((this.opts.now ?? Date.now)()));

  private emit(body: AuthorityBody): Envelope {
    const event = { ...body, seq: this.seq, prev: this.prev, at: this.now() } as AuthorityEvent;
    const env = seal(AUTHORITY_TYPE, event, this.signer);
    if (this.opts.path) appendFileSync(this.opts.path, JSON.stringify(env) + "\n", { mode: 0o600 });
    const { hash } = unseal(env, AUTHORITY_TYPE, "authority", makeTrust([this.signer]));
    this.track(env, structuredClone(event), hash);
    return env;
  }

  setPolicy(policy: AssurancePolicy): Envelope {
    checkPolicy(policy);
    return this.emit({ type: "policy", policy });
  }

  approve(p: PermitInput): { id: string; envelope: Envelope } {
    if (!this.policy) throw new Error("set a policy before approving anything");
    const rule = Object.hasOwn(this.policy.tools, p.tool) ? this.policy.tools[p.tool] : undefined;
    if (!rule?.permit) throw new Error(`the policy does not take permits for ${p.tool}`);
    if (!positive(p.ttlMs) || p.ttlMs > rule.max_ttl_ms!) throw new RangeError(`ttl must be between 1 and ${rule.max_ttl_ms} ms for ${p.tool}`);
    if (p.maxUses !== undefined && !positive(p.maxUses)) throw new RangeError("maxUses must be a positive integer");
    const missing = (rule.conditions ?? []).filter((c) => !Object.hasOwn(p.conditions ?? {}, c));
    if (missing.length) throw new Error(`the approval must state: ${missing.join(", ")}`);
    if (rule.bind_context && !p.context) throw new Error(`approvals for ${p.tool} must name the context revision they were made under`);
    const at = this.now();
    const start = p.notBefore ?? at;
    // max_ttl_ms runs from issue, so a post-dated permit cannot outlive the policy limit.
    if (!Number.isSafeInteger(start) || start < at || start >= at + p.ttlMs) throw new RangeError("notBefore must fall inside the permit's life");
    const id = randomUUID();
    const envelope = this.emit({
      type: "permit",
      permit: {
        id, audience: p.audience, tool: p.tool, args: p.args, args_sha256: digestOf(p.args), not_before: start, expires_at: at + p.ttlMs,
        max_uses: p.maxUses ?? 1, policy_sha256: digestOf(this.policy), context: p.context ?? null, conditions: p.conditions ?? {},
      },
    });
    return { id, envelope };
  }

  revoke(permit: string, reason: string): Envelope {
    if (!this.permits.has(permit)) throw new Error(`no permit ${permit}`);
    return this.emit({ type: "revoke", permit, reason });
  }
  halt = (reason: string): Envelope => this.emit({ type: "halt", reason });
  resume = (reason: string): Envelope => this.emit({ type: "resume", reason });
  heartbeat = (): Envelope => this.emit({ type: "heartbeat" });
  /** Everything signed so far, oldest first. */
  feed = (from = 0): Envelope[] => this.events.slice(from);
}
