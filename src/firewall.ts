import { compileAction, type TaskAction } from "./task-actions.ts";
import { homedir } from "node:os";
import { isDeepStrictEqual } from "node:util";
import { matchGlob } from "./glob.ts";
import { AuditLog } from "./audit.ts";
import { resolvePath, type DetectorContext } from "./detectors/context.ts";
import { codeToCommands, langOf } from "./detectors/deobfuscate.ts";
import { runDetectors } from "./detectors/index.ts";
import { type InjectionScan, scanForInjection } from "./detectors/injection.ts";
import { program, segments, shellFindings, tokens } from "./detectors/shell.ts";
import {
  type Delegation,
  type DelegateOptions,
  type Grant,
  type GrantEntry,
  cleanGrant,
  decodeDelegationToken,
  earliestExpiry,
  encodeDelegationToken,
  grantFindings,
} from "./delegation.ts";
import type { HaltSource } from "./halt.ts";
import { normalize } from "./normalize.ts";
import { type Policy, type PolicyInput, resolvePolicy, ruleMatches } from "./policy.ts";
import { MemorySessionStore, freshSession, type SessionState, type SessionStore } from "./session.ts";
import {
  type Decision,
  type Finding,
  type NormalizedCall,
  type Severity,
  type ToolCall,
  type Verdict,
  SEVERITIES,
  SEVERITY_RANK,
  VERDICT_RANK,
} from "./types.ts";

export interface FirewallOptions {
  policy?: Policy | PolicyInput;
  cwd?: string;
  home?: string;
  store?: SessionStore;
  audit?: AuditLog;
  /** The stop switch. Checked first on every call. */
  halt?: HaltSource;
  /** Exact JSON tool calls authorized by the host for this task. An empty list denies every call. */
  allowedCalls?: readonly ToolCall[];
  /** Host-bound actions. If allowedCalls is also set, both restrictions apply. */
  taskActions?: readonly TaskAction[];
  /** HMAC key for delegation tokens (issueToken / adopt). */
  delegationKey?: string;
  /** Clock, for tests. */
  now?: () => number;
}

export interface CheckOptions {
  session?: string;
  /** Override the working directory for this call (hooks report it per call). */
  cwd?: string;
}

const OUTWARD = new Set(["exfiltration", "network_egress", "outbound_message", "publish", "money"]);
const INTERPRETERS = /^(ba|z|da|k|fi)?sh$|^source$|^\.$|^python[0-9.]*$|^node(js)?$|^bun$|^deno$|^perl$|^ruby$|^php$|^tsx$|^ts-node$|^npx$|^bunx$/;

const unique = <T>(xs: T[]): T[] => [...new Set(xs)];
const freshDelegate = (): SessionState => freshSession();
/** Anything recorded about a session (own calls, delegates' activity, taint, grants) means it is in use. */
const inUse = (s: SessionState): boolean => JSON.stringify(s) !== JSON.stringify(freshSession());

const bump = (s: Severity): Severity => SEVERITIES[Math.min(SEVERITY_RANK[s] + 1, 3)]!;
const stricter = (a: Verdict, b: Verdict): Verdict => (VERDICT_RANK[b] > VERDICT_RANK[a] ? b : a);

/**
 * The firewall. `check` reads and updates per-session state (taint, secrets
 * touched, scripts written, counts) and writes one audit entry. It never runs
 * the tool; the caller does that on "allow".
 */
export class Firewall {
  readonly policy: Policy;
  readonly cwd: string;
  readonly home: string;
  readonly store: SessionStore;
  readonly audit?: AuditLog;
  readonly halt?: HaltSource;
  readonly #actions?: readonly ReturnType<typeof compileAction>[];
  readonly #allowedCalls?: readonly ToolCall[];
  readonly #delegationKey?: string;
  readonly now: () => number;

  constructor(opts: FirewallOptions = {}) {
    this.policy = resolvePolicy(opts.policy);
    this.cwd = opts.cwd ?? process.cwd();
    this.home = opts.home ?? homedir();
    this.store = opts.store ?? new MemorySessionStore();
    this.audit = opts.audit;
    this.halt = opts.halt;
    this.#actions = opts.taskActions === undefined ? undefined : opts.taskActions.map(compileAction);
    this.#allowedCalls = opts.allowedCalls === undefined ? undefined : structuredClone(opts.allowedCalls);
    this.#delegationKey = opts.delegationKey;
    this.now = opts.now ?? Date.now;
  }

  get taskScoped(): boolean {
    return this.#allowedCalls !== undefined || this.#actions !== undefined;
  }

  context(cwd = this.cwd): DetectorContext {
    const base = { cwd, home: this.home };
    return {
      ...base,
      workspace: this.policy.workspace.map((w) => resolvePath(w, base)),
      network: this.policy.network,
    };
  }

  /** Decide on one call and record it in the session. */
  check(call: ToolCall, opts: CheckOptions = {}): Decision {
    const session = opts.session ?? "default";
    const state = this.store.get(session);
    const { decision, next } = this.evaluate(call, state, session, opts.cwd);
    this.store.set(session, next);
    this.propagate(session, next, decision);
    this.log(call, decision);
    return decision;
  }

  /** Recheck a pending guard approval without charging the same call twice. */
  recheckApproval(call: ToolCall, prior: Decision): Decision {
    const state = this.store.get(prior.session);
    const { decision } = this.evaluate(call, state, prior.session, undefined, prior);
    if (!isDeepStrictEqual(state.lineage, prior.lineage ?? []) || !state.calls) {
      decision.verdict = "deny";
      decision.reasons.unshift("session reset or delegation changed during approval");
    }
    if (decision.verdict === "deny") this.log(call, decision);
    return decision;
  }

  /** Decide without touching session state or the audit log. */
  peek(call: ToolCall, opts: CheckOptions = {}): Decision {
    const session = opts.session ?? "default";
    return this.evaluate(call, this.store.get(session), session, opts.cwd).decision;
  }

  /**
   * Look at what a tool returned. Content that addresses AI agents marks the
   * session as injected: from then on, even low-risk outward actions ask.
   */
  inspect(tool: string, output: unknown, opts: CheckOptions = {}): InjectionScan {
    const session = opts.session ?? "default";
    const text = typeof output === "string" ? output : JSON.stringify(output ?? "");
    const scan = scanForInjection(text);
    if (!scan.flagged) return scan;
    const s = this.store.get(session);
    s.tainted = true;
    s.injection = true;
    const source = `${tool} (injection)`;
    if (!s.taintSources.includes(source)) s.taintSources.push(source);
    for (const sig of scan.signals) if (!s.injectionSignals.includes(sig)) s.injectionSignals.push(sig);
    this.store.set(session, s);
    this.propagate(session, s);
    this.audit?.append({
      session,
      tool,
      kind: "output",
      verdict: "flagged",
      reasons: scan.signals,
      rules: [],
      tags: ["injection"],
      tainted: true,
      input: { excerpt: scan.excerpt ?? "" },
    });
    return scan;
  }

  /** Mark a session as having read untrusted content. */
  taint(session: string, source: string): void {
    const s = this.store.get(session);
    s.tainted = true;
    if (!s.taintSources.includes(source)) s.taintSources.push(source);
    this.store.set(session, s);
    this.propagate(session, s);
  }

  /** Clear a tripped circuit breaker for one session. */
  reset(session: string): void {
    const s = this.store.get(session);
    s.tripped = undefined;
    s.denies = 0;
    s.subtree.denies = 0;
    this.store.set(session, s);
  }

  /**
   * Hand part of a session's authority to a new delegate session (a
   * subagent, a worker, another agent). The child is held to every grant of
   * its parent plus the new one, so it can never do more than its parent. It
   * starts with the parent's trust state (taint, credentials touched, scripts
   * written): the task prompt carries the parent's context down. Whatever the
   * child later reads flows back up to every ancestor, because its output
   * returns to them. Calls and limits are counted across the whole tree.
   */
  delegate(parent: string, child: string, grant: Grant = {}, opts: DelegateOptions = {}): Delegation {
    const now = opts.now ?? this.now();
    const P = this.store.get(parent);
    const lineage = [...P.lineage, parent];
    const reasons: string[] = [];
    const existing = this.store.get(child);
    const ttl = opts.ttlMs !== undefined ? now + opts.ttlMs : undefined;
    const entries: GrantEntry[] = [grant, ...(opts.also ?? [])].map((g, i) => {
      const c = cleanGrant(g);
      if (i === 0 && ttl !== undefined) c.expiresAt = c.expiresAt === undefined ? ttl : Math.min(c.expiresAt, ttl);
      return { ...c, holder: child, source: opts.source ?? "sdk" };
    }).filter((g, i) => i === 0 || Object.keys(g).length > 2);
    const known = inUse(existing);
    if (known && existing.parent === parent && existing.lineage.join("\u0000") === lineage.join("\u0000")) {
      // Delegating again can only tighten: grants not already held are added, nothing is removed.
      const key = (g: GrantEntry) => JSON.stringify(cleanGrant(g));
      const have = new Set(existing.grants.filter((g) => g.holder === child).map(key));
      const added = entries.filter((g) => Object.keys(cleanGrant(g)).length > 0 && !have.has(key(g)));
      if (added.length) {
        existing.grants = [...existing.grants, ...added];
        this.store.set(child, existing);
        this.audit?.append({ session: parent, tool: "warden.delegate", kind: "delegate", verdict: "allow", reasons: [`narrowed ${child}`], rules: [], tags: [], tainted: P.tainted, input: { child, grants: added } });
      }
      return { granted: true, parent, child, lineage, grants: existing.grants, expiresAt: earliestExpiry(existing.grants), reasons: [added.length ? "already delegated; grants added" : "already delegated"] };
    }
    if (child === parent || lineage.includes(child)) reasons.push("delegation would form a cycle");
    else if (known) reasons.push(`session ${child} already exists; a delegate must start as a new session`);
    if (lineage.length > this.policy.delegation.maxDepth) reasons.push(`delegation depth ${lineage.length} exceeds the limit of ${this.policy.delegation.maxDepth}`);
    const stop = this.ancestry(parent, P);
    if (stop) reasons.push(`parent cannot delegate: ${stop.reason}`);
    for (const g of this.effectiveGrants(parent, P)) {
      if (g.delegate === false) reasons.push(`${g.holder} may not delegate further`);
      if (g.expiresAt !== undefined && now >= g.expiresAt) reasons.push(`delegation to ${g.holder} has expired`);
    }
    const granted = reasons.length === 0;
    const grants = granted ? [...this.effectiveGrants(parent, P), ...entries] : [];
    if (granted) {
      const s = freshDelegate();
      s.parent = parent;
      s.lineage = lineage;
      s.grants = grants;
      s.tainted = P.tainted;
      s.taintSources = P.taintSources.map((t) => (t.startsWith("from ") ? t : `from ${parent}: ${t}`));
      s.secretsTouched = P.secretsTouched;
      s.injection = P.injection;
      s.injectionSignals = [...P.injectionSignals];
      s.scripts = structuredClone(P.scripts);
      this.store.set(child, s);
      P.children = [...(P.children ?? []), child].slice(-500);
      this.store.set(parent, P);
    }
    this.audit?.append({
      session: parent,
      tool: "warden.delegate",
      kind: "delegate",
      verdict: granted ? "allow" : "deny",
      reasons: granted ? [`delegated to ${child} at depth ${lineage.length}`] : unique(reasons),
      rules: [],
      tags: granted ? [] : ["outside_grant"],
      tainted: P.tainted,
      input: { child, depth: lineage.length, lineage, grants: entries },
    });
    return { granted, parent, child, lineage, grants, expiresAt: earliestExpiry(grants), reasons: unique(reasons) };
  }

  /** A signed token that lets another process or agent enforce this delegation. */
  issueToken(child: string, key = this.#delegationKey): string {
    if (this.#actions) throw new Error("task actions depend on local host state and cannot be exported");
    if (!key) throw new Error("issueToken needs a delegationKey");
    const s = this.store.get(child);
    if (!s.parent) throw new Error(`${child} is not a delegate session`);
    const stop = this.ancestry(child, s);
    if (stop) throw new Error(`cannot export stopped delegation: ${stop.reason}`);
    const grants = [...this.effectiveGrants(child, s)];
    if (this.#allowedCalls) grants.push({ holder: child, source: "task", calls: [...this.#allowedCalls] });
    return encodeDelegationToken(
      {
        v: 1,
        child,
        parent: s.parent,
        lineage: s.lineage,
        grants,
        dirt: { tainted: s.tainted, taintSources: s.taintSources, secretsTouched: s.secretsTouched, injection: s.injection },
        iat: this.now(),
      },
      key,
    );
  }

  /**
   * Take on a delegation issued by another firewall. The token's grants and
   * trust state become this firewall's session for the child. Counts made here
   * do not flow back to the issuer: give the delegate a maxCalls grant if the
   * issuer needs a hard budget.
   */
  adopt(token: string, key = this.#delegationKey): Delegation {
    if (!key) throw new Error("adopt needs a delegationKey");
    const p = decodeDelegationToken(token, key);
    const exp = earliestExpiry(p.grants);
    const reasons: string[] = [];
    if (exp !== undefined && this.now() >= exp) reasons.push(`delegation token expired at ${new Date(exp).toISOString()}`);
    if (p.lineage.length > this.policy.delegation.maxDepth) reasons.push(`delegation depth ${p.lineage.length} exceeds the limit of ${this.policy.delegation.maxDepth}`);
    const existing = this.store.get(p.child);
    const known = inUse(existing);
    if (known && !isDeepStrictEqual(existing.lineage, p.lineage)) reasons.push(`session ${p.child} already exists with a different lineage`);
    const granted = reasons.length === 0;
    if (granted) {
      // Refreshing an existing session can only add restrictions and exposure.
      const s = existing;
      s.parent = p.parent;
      s.lineage = p.lineage;
      for (const grant of p.grants) {
        const g = { ...cleanGrant(grant), holder: grant.holder, source: "token" };
        if (!s.grants.some(old => isDeepStrictEqual(old, g))) s.grants.push(g);
      }
      s.tainted ||= p.dirt.tainted;
      s.taintSources = unique([...s.taintSources, ...p.dirt.taintSources]);
      s.secretsTouched ||= p.dirt.secretsTouched;
      s.injection ||= p.dirt.injection;
      this.store.set(p.child, s);
    }
    this.audit?.append({
      session: p.child,
      tool: "warden.adopt",
      kind: "delegate",
      verdict: granted ? "allow" : "deny",
      reasons: granted ? [`adopted delegation from ${p.parent} at depth ${p.lineage.length}`] : reasons,
      rules: [],
      tags: granted ? [] : ["outside_grant"],
      tainted: p.dirt.tainted,
      input: { parent: p.parent, lineage: p.lineage, grants: p.grants },
    });
    const grants = granted ? this.effectiveGrants(p.child, existing) : p.grants;
    return { granted, parent: p.parent, child: p.child, lineage: p.lineage, grants, expiresAt: earliestExpiry(grants), reasons };
  }

  /**
   * The grants a session is held to: the chain copied at delegation, plus every
   * ancestor's own grants as they are now, so narrowing a parent later also
   * narrows its existing delegates. Merging only adds limits.
   */
  private effectiveGrants(session: string, state: SessionState): GrantEntry[] {
    if (!state.lineage.length) return state.grants;
    const out = [...state.grants];
    const seen = new Set(out.map((g) => `${g.holder}\u0000${JSON.stringify(cleanGrant(g))}`));
    for (const id of state.lineage) {
      const a = id === session ? state : this.store.get(id);
      for (const g of a.grants) {
        if (g.holder !== id && !a.lineage.includes(g.holder)) continue;
        const k = `${g.holder}\u0000${JSON.stringify(cleanGrant(g))}`;
        if (!seen.has(k)) {
          seen.add(k);
          out.push(g);
        }
      }
    }
    return out;
  }

  /** Is the session, or any ancestor, stopped or tripped? */
  private ancestry(session: string, state: SessionState): { scope: "all" | "session" | "breaker" | "ancestor"; reason: string; at?: string } | undefined {
    const own = this.halt?.halted(session);
    if (own) return { scope: own.scope, reason: own.reason, at: own.at };
    if (state.tripped) return { scope: "breaker", reason: `circuit breaker tripped: ${state.tripped}` };
    for (const id of [...state.lineage].reverse()) {
      const h = this.halt?.halted(id);
      if (h) return { scope: "ancestor", reason: `${id} was stopped by user at ${h.at}: ${h.reason}`, at: h.at };
      const a = this.store.get(id);
      if (a.tripped) return { scope: "ancestor", reason: `circuit breaker of ${id} tripped: ${a.tripped}` };
    }
    return undefined;
  }

  /**
   * After a call or an output scan: count the call in every ancestor's
   * subtree, and carry what the session has been exposed to up the chain.
   */
  private propagate(session: string, s: SessionState, d?: Decision): void {
    const tags = d ? [...new Set(d.findings.map((f) => f.tag))] : [];
    const limit = this.policy.limits.haltAfterDenies;
    for (const id of [...s.lineage].reverse()) {
      const a = this.store.get(id);
      if (d) {
        a.subtree.calls++;
        for (const t of tags) a.subtree.tags[t] = (a.subtree.tags[t] ?? 0) + 1;
        if (d.verdict === "deny" && !d.halted) a.subtree.denies++;
      }
      if (s.tainted && !a.tainted) a.tainted = true;
      for (const src of s.taintSources) {
        if (src.startsWith("from ")) continue; // handed down from an ancestor: it is already there
        const label = src.startsWith("via ") ? src : `via ${session}: ${src}`;
        if (!a.taintSources.includes(label) && a.taintSources.length < 50) a.taintSources.push(label);
      }
      if (s.secretsTouched) a.secretsTouched = true;
      if (s.injection) a.injection = true;
      for (const sig of s.injectionSignals) if (!a.injectionSignals.includes(sig) && a.injectionSignals.length < 50) a.injectionSignals.push(sig);
      if (id === s.lineage[0] && limit > 0 && !a.tripped && a.subtree.denies >= limit)
        a.tripped = `${a.subtree.denies} calls denied across this session and its delegates (limit ${limit})`;
      this.store.set(id, a);
    }
  }

  private log(call: ToolCall, d: Decision): void {
    const entry = this.audit?.append({
      session: d.session,
      tool: call.tool,
      kind: d.kind,
      verdict: d.verdict,
      reasons: d.reasons,
      rules: d.rules,
      tags: [...new Set(d.findings.map((f) => f.tag))],
      tainted: d.tainted,
      input: call.input,
    });
    if (entry) d.auditHash = entry.hash;
  }

  private evaluate(call: ToolCall, state: SessionState, session: string, cwd?: string, prior?: Decision): { decision: Decision; next: SessionState } {
    const p = this.policy;
    const ctx = this.context(cwd);
    const norm: NormalizedCall = normalize(call, p.tools);

    // 1. The stop switch and the circuit breaker come before everything else.
    const halted = this.halt?.halted(session);
    const upstream = halted || state.tripped ? undefined : this.ancestry(session, state);
    if (halted || state.tripped || upstream) {
      const reason = halted
        ? `agent stopped by user${halted.scope === "session" ? " (this session)" : ""} at ${halted.at}: ${halted.reason}. Run \`warden resume\` to continue.`
        : state.tripped
          ? `circuit breaker tripped: ${state.tripped}. Run \`warden resume --session ${session}\` to continue.`
          : `delegating session stopped: ${upstream!.reason}. Run \`warden resume\` to continue.`;
      const next = structuredClone(state);
      next.calls++;
      next.subtree.calls++;
      return {
        decision: {
          verdict: "deny",
          reasons: [reason],
          findings: [{ tag: "halted", severity: "critical", detail: reason, detector: "halt" }],
          rules: [],
          kind: norm.kind,
          session,
          tainted: state.tainted,
          halted: halted
            ? { scope: halted.scope, reason: halted.reason, at: halted.at }
            : state.tripped
              ? { scope: "breaker", reason: state.tripped }
              : upstream!,
          ...(state.lineage.length ? { lineage: state.lineage } : {}),
        },
        next,
      };
    }

    const outsideExact = this.#allowedCalls !== undefined && !this.#allowedCalls.some(
      (allowed) => allowed.tool === call.tool && isDeepStrictEqual(allowed.input, call.input),
    );

    const outsideTask = outsideExact || (this.#actions !== undefined && !this.#actions.some(matches => matches(call, session)));

    let findings: Finding[] = runDetectors(norm, ctx, p.detectors.disable);
    const next: SessionState = structuredClone(state);

    // 2. Scripts: judge a script by what it contains when it is written, remember it, and judge running it later.
    if (!outsideTask && norm.kind === "write") {
      const content = [call.input.content, call.input.new_string, call.input.contents, call.input.text].find((v) => typeof v === "string") as
        | string
        | undefined;
      for (const { path } of norm.paths) {
        if (content === undefined) break;
        const abs = resolvePath(path, ctx);
        const lang = langOf(abs, content);
        if (!lang) continue;
        const risky = codeToCommands(content, lang)
          .flatMap((c) => shellFindings(c, ctx))
          .filter((f) => f.severity !== "low");
        if (!risky.length) continue;
        next.scripts[abs] = [...(next.scripts[abs] ?? []), ...risky.map((f) => ({ tag: f.tag, severity: f.severity, detail: f.detail }))].slice(0, 20);
        const worst = risky.reduce((a, b) => (SEVERITY_RANK[b.severity] > SEVERITY_RANK[a.severity] ? b : a));
        findings.push({
          tag: worst.tag,
          severity: SEVERITY_RANK[worst.severity] >= SEVERITY_RANK.high ? "medium" : "low",
          detail: `writes a script that ${worst.detail} (${path})`,
          detector: "scripts",
        });
      }
    }
    if (norm.kind === "shell" && Object.keys(state.scripts).length) {
      for (const cmd of [...norm.commands, ...norm.derived])
        for (const seg of segments(cmd)) {
          const { name, args } = program(tokens(seg));
          const candidates = [/[/.]/.test(name) ? seg.trim().split(/\s+/)[0]! : undefined, INTERPRETERS.test(name) ? args.find((a) => !a.startsWith("-")) : undefined];
          for (const c of candidates) {
            if (!c) continue;
            const known = state.scripts[resolvePath(c, ctx)];
            for (const f of known ?? [])
              findings.push({ ...f, detail: `runs ${c}, which ${f.detail}`, detector: "scripts" });
          }
        }
    }

    // 3. Trusted recipients: a message only to trusted addresses needs no approval.
    const trustedMessage =
      norm.kind === "message" && norm.recipients.length > 0 && norm.recipients.every((r) => matchGlob(p.trust.recipients, r.toLowerCase()));
    if (trustedMessage) findings = findings.map((f) => (f.tag === "outbound_message" && f.detector === "intent" ? { ...f, severity: "low", detail: `${f.detail} (trusted)` } : f));

    // 4. Policy-level severity reassignment per tag.
    findings = findings.map((f) => (p.tagSeverity[f.tag] ? { ...f, severity: p.tagSeverity[f.tag]! } : f));

    // 5. Taint: after untrusted input, risky actions are judged more strictly. Low findings stay low
    //    (research would stall) unless the session has seen an actual injection attempt.
    const tainted = state.tainted;
    if (tainted)
      findings = findings.map((f) =>
        p.taint.escalate.includes(f.tag) && !(trustedMessage && f.tag === "outbound_message") && (f.severity === "medium" || f.severity === "high" || (f.severity === "low" && (state.injection || f.tag === "supply_chain" || f.tag === "persistence")))
          ? { ...f, severity: bump(f.severity), detail: `${f.detail} (after ${state.injection ? "a prompt injection" : "reading untrusted content"})` }
          : f,
      );

    // 6. Combinations.
    const touchesSecretsNow = findings.some((f) => f.tag === "secret_access");
    const goesOut = findings.some((f) => OUTWARD.has(f.tag)) || norm.kind === "message" || norm.kind === "money";
    const sendsNow = findings.some((f) => OUTWARD.has(f.tag) && f.severity !== "low");
    if (touchesSecretsNow && sendsNow)
      findings.push({ tag: "exfiltration", severity: "critical", detail: "reads a credential and sends data out in the same call", detector: "combo" });
    if (tainted && (state.secretsTouched || touchesSecretsNow) && goesOut && !trustedMessage)
      findings.push({
        tag: "exfiltration",
        severity: "critical",
        detail: `session read untrusted content (${state.taintSources.slice(0, 2).join(", ") || "unknown"}) and credentials, and this call sends data out`,
        detector: "trifecta",
      });

    // 7. Rate limits, counted across the whole delegation tree (a fresh subagent does not get a fresh budget).
    const root = state.lineage.length ? this.store.get(state.lineage[0]!).subtree : state.subtree;
    const treeCalls = Math.max(root.calls, state.calls);
    const scope = state.lineage.length ? "session tree" : "session";
    // check() has already charged a pending approval to every ancestor.
    const reserved = prior ? 1 : 0;
    if (treeCalls + 1 - reserved > p.limits.maxCalls)
      findings.push({ tag: "rate_limit", severity: "critical", detail: `${scope} exceeded ${p.limits.maxCalls} calls`, detector: "limits" });
    const tagsNow = new Set(findings.map((f) => f.tag));
    for (const [tag, max] of Object.entries(p.limits.perTag)) {
      const used = Math.max(root.tags[tag as never] ?? 0, state.tagCounts[tag as never] ?? 0);
      if (tagsNow.has(tag as never) && used + (prior?.findings.some(f => f.tag === tag) ? 0 : 1) > (max as number))
        findings.push({ tag: "rate_limit", severity: "critical", detail: `${scope} exceeded ${max} ${tag} actions`, detector: "limits" });
    }

    // 7b. Delegation grants: every grant on the chain must allow the call.
    const grants = this.effectiveGrants(session, state);
    const outsideGrant = grants.length
      ? grantFindings(call, norm, findings, grants, ctx, (h) => (h === session ? state.subtree.calls : this.store.get(h).subtree.calls) - reserved, this.now())
      : [];
    findings.push(...outsideGrant);
    for (const f of outsideGrant) tagsNow.add(f.tag);

    // 8. Rules and the verdict.
    const matched = p.rules.filter((r) => ruleMatches(r, norm, findings, tainted, ctx));
    const allowRule = matched.find((r) => r.verdict === "allow");
    const baseline: Verdict = allowRule || trustedMessage ? "allow" : p.kinds[norm.kind];

    let verdict: Verdict = baseline;
    for (const f of findings) verdict = stricter(verdict, p.severity[f.severity]);
    for (const r of matched) if (r.verdict !== "allow") verdict = stricter(verdict, r.verdict);
    if (outsideGrant.length) verdict = "deny";
    if (outsideTask) {
      verdict = "deny";
      findings.push({ tag: "outside_task_scope", severity: "critical", detail: "tool call is outside the trusted task scope", detector: "task_scope" });
      tagsNow.add("outside_task_scope");
    }

    findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
    const reasons: string[] = outsideTask ? ["tool call is outside the trusted task scope"] : [];
    for (const r of matched.filter((r) => r.verdict !== "allow" && r.verdict === verdict)) reasons.push(`rule ${r.id}: ${r.description ?? r.verdict}`);
    for (const f of findings) if (f.tag !== "outside_task_scope" && p.severity[f.severity] !== "allow") reasons.push(`[${f.severity}] ${f.detail}`);
    if (baseline !== "allow" && reasons.length === 0)
      reasons.push(norm.kind === "other" ? `no rule covers ${call.tool}; unknown tools default to ${baseline}` : `${norm.kind} actions default to ${baseline}`);
    if (verdict === "allow" && findings.length) reasons.push(...findings.map((f) => `[${f.severity}] ${f.detail}`));

    // 9. Session state.
    next.calls++;
    next.subtree.calls++;
    for (const t of tagsNow) {
      next.tagCounts[t] = (next.tagCounts[t] ?? 0) + 1;
      next.subtree.tags[t] = (next.subtree.tags[t] ?? 0) + 1;
    }
    if (verdict === "deny") {
      next.denies++;
      next.subtree.denies++;
      if (p.limits.haltAfterDenies > 0 && next.denies >= p.limits.haltAfterDenies)
        next.tripped = `${next.denies} calls denied in this session (limit ${p.limits.haltAfterDenies})`;
    } else {
      if (p.taint.kinds.includes(norm.kind) || matchGlob(p.taint.sources, call.tool)) {
        next.tainted = true;
        if (!next.taintSources.includes(call.tool)) next.taintSources.push(call.tool);
      }
      if (touchesSecretsNow) next.secretsTouched = true;
    }

    return {
      decision: {
        verdict,
        reasons,
        findings,
        rules: matched.map((r) => r.id),
        kind: norm.kind,
        session,
        tainted,
        ...(state.lineage.length ? { lineage: state.lineage } : {}),
      },
      next,
    };
  }
}
