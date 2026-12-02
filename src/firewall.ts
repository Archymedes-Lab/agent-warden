import { homedir } from "node:os";
import { isDeepStrictEqual } from "node:util";
import { matchGlob } from "./glob.ts";
import { AuditLog } from "./audit.ts";
import { resolvePath, type DetectorContext } from "./detectors/context.ts";
import { codeToCommands, langOf } from "./detectors/deobfuscate.ts";
import { runDetectors } from "./detectors/index.ts";
import { type InjectionScan, scanForInjection } from "./detectors/injection.ts";
import { program, segments, shellFindings, tokens } from "./detectors/shell.ts";
import type { HaltSource } from "./halt.ts";
import { normalize } from "./normalize.ts";
import { type Policy, type PolicyInput, resolvePolicy, ruleMatches } from "./policy.ts";
import { MemorySessionStore, type SessionState, type SessionStore } from "./session.ts";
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
}

export interface CheckOptions {
  session?: string;
  /** Override the working directory for this call (hooks report it per call). */
  cwd?: string;
}

const OUTWARD = new Set(["exfiltration", "network_egress", "outbound_message", "publish", "money"]);
const INTERPRETERS = /^(ba|z|da|k|fi)?sh$|^source$|^\.$|^python[0-9.]*$|^node(js)?$|^bun$|^deno$|^perl$|^ruby$|^php$|^tsx$|^ts-node$|^npx$|^bunx$/;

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
  readonly #allowedCalls?: readonly ToolCall[];

  constructor(opts: FirewallOptions = {}) {
    this.policy = resolvePolicy(opts.policy);
    this.cwd = opts.cwd ?? process.cwd();
    this.home = opts.home ?? homedir();
    this.store = opts.store ?? new MemorySessionStore();
    this.audit = opts.audit;
    this.halt = opts.halt;
    this.#allowedCalls = opts.allowedCalls === undefined ? undefined : structuredClone(opts.allowedCalls);
  }

  get taskScoped(): boolean {
    return this.#allowedCalls !== undefined;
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
    this.log(call, decision);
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
  }

  /** Clear a tripped circuit breaker for one session. */
  reset(session: string): void {
    const s = this.store.get(session);
    s.tripped = undefined;
    s.denies = 0;
    this.store.set(session, s);
  }

  private log(call: ToolCall, d: Decision): void {
    this.audit?.append({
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
  }

  private evaluate(call: ToolCall, state: SessionState, session: string, cwd?: string): { decision: Decision; next: SessionState } {
    const p = this.policy;
    const ctx = this.context(cwd);
    const norm: NormalizedCall = normalize(call, p.tools);

    // 1. The stop switch and the circuit breaker come before everything else.
    const halted = this.halt?.halted(session);
    if (halted || state.tripped) {
      const reason = halted
        ? `agent stopped by user${halted.scope === "session" ? " (this session)" : ""} at ${halted.at}: ${halted.reason}. Run \`warden resume\` to continue.`
        : `circuit breaker tripped: ${state.tripped}. Run \`warden resume --session ${session}\` to continue.`;
      const next = structuredClone(state);
      next.calls++;
      return {
        decision: {
          verdict: "deny",
          reasons: [reason],
          findings: [{ tag: "halted", severity: "critical", detail: reason, detector: "halt" }],
          rules: [],
          kind: norm.kind,
          session,
          tainted: state.tainted,
          halted: halted ? { scope: halted.scope, reason: halted.reason, at: halted.at } : { scope: "breaker", reason: state.tripped! },
        },
        next,
      };
    }

    const outsideTask = this.#allowedCalls !== undefined && !this.#allowedCalls.some(
      (allowed) => allowed.tool === call.tool && isDeepStrictEqual(allowed.input, call.input),
    );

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

    // 7. Rate limits.
    if (state.calls + 1 > p.limits.maxCalls)
      findings.push({ tag: "rate_limit", severity: "critical", detail: `session exceeded ${p.limits.maxCalls} calls`, detector: "limits" });
    const tagsNow = new Set(findings.map((f) => f.tag));
    for (const [tag, max] of Object.entries(p.limits.perTag)) {
      if (tagsNow.has(tag as never) && (state.tagCounts[tag as never] ?? 0) + 1 > (max as number))
        findings.push({ tag: "rate_limit", severity: "critical", detail: `session exceeded ${max} ${tag} actions`, detector: "limits" });
    }

    // 8. Rules and the verdict.
    const matched = p.rules.filter((r) => ruleMatches(r, norm, findings, tainted, ctx));
    const allowRule = matched.find((r) => r.verdict === "allow");
    const baseline: Verdict = allowRule || trustedMessage ? "allow" : p.kinds[norm.kind];

    let verdict: Verdict = baseline;
    for (const f of findings) verdict = stricter(verdict, p.severity[f.severity]);
    for (const r of matched) if (r.verdict !== "allow") verdict = stricter(verdict, r.verdict);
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
    for (const t of tagsNow) next.tagCounts[t] = (next.tagCounts[t] ?? 0) + 1;
    if (verdict === "deny") {
      next.denies++;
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
      decision: { verdict, reasons, findings, rules: matched.map((r) => r.id), kind: norm.kind, session, tainted },
      next,
    };
  }
}
