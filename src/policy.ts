import { matchGlob } from "./glob.ts";
import { cleanGrant, type Grant } from "./delegation.ts";
import { hostOf, resolvePath, type DetectorContext } from "./detectors/context.ts";
import {
  type ActionKind,
  type Finding,
  type NormalizedCall,
  type RiskTag,
  type Severity,
  type Verdict,
  SEVERITY_RANK,
  VERDICT_RANK,
} from "./types.ts";

/** Conditions are ANDed. A missing condition matches anything. */
export interface Match {
  /** Tool name glob(s), e.g. "mcp__*__send_*". */
  tool?: string | string[];
  kind?: ActionKind | ActionKind[];
  /** Matches when any finding carries one of these tags (at or above minSeverity). */
  tags?: RiskTag[];
  minSeverity?: Severity;
  /** Regex tested against each shell command. */
  command?: string;
  /** Glob(s) tested against each resolved absolute path. */
  path?: string | string[];
  /** Glob(s) tested against each contacted host. */
  host?: string | string[];
  /** Regex tested against the JSON of the whole input. */
  input?: string;
  /** Only when the session has (or has not) read untrusted content. */
  tainted?: boolean;
}

export interface Rule {
  id: string;
  description?: string;
  when: Match;
  /**
   * "ask" or "deny" make a matching call at least that strict.
   * "allow" only replaces the kind's baseline (for example, trusting one
   * MCP server's tools); it never overrides a detector finding.
   */
  verdict: Verdict;
}

export interface Policy {
  version: 1;
  /** Directories the agent may write to, relative to cwd. */
  workspace: string[];
  /** Baseline for a call of each kind before findings. */
  kinds: Record<ActionKind, Verdict>;
  /** What a finding of each severity does. */
  severity: Record<Severity, Verdict>;
  /** Reassign the severity of every finding with a tag, e.g. { publish: "low" }. */
  tagSeverity: Partial<Record<RiskTag, Severity>>;
  /** Tool name glob -> kind, for tools the name heuristics get wrong. */
  tools: Record<string, ActionKind>;
  network: { allow: string[]; deny: string[] };
  taint: {
    /** Calls of these kinds bring untrusted content into the session. */
    kinds: ActionKind[];
    /** And so do these tools (globs). */
    sources: string[];
    /** After taint, findings with these tags go up one severity level. */
    escalate: RiskTag[];
  };
  limits: {
    maxCalls: number;
    perTag: Partial<Record<RiskTag, number>>;
    /** Stop the session after this many denied calls (0 = never). */
    haltAfterDenies: number;
  };
  /** Recipients (globs) a message may go to without asking, e.g. "*@yourcompany.com". */
  trust: { recipients: string[] };
  detectors: { disable: string[] };
  rules: Rule[];
  delegation: {
    /** Longest chain of delegations below a root session (root = 0). */
    maxDepth: number;
    /** Agent type glob -> grants every delegate of that type is held to (all must hold). */
    subagents: Record<string, Grant[]>;
  };
}

export type PolicyInput = Partial<Omit<Policy, "network" | "taint" | "limits" | "detectors" | "kinds" | "severity" | "delegation">> & {
  kinds?: Partial<Record<ActionKind, Verdict>>;
  severity?: Partial<Record<Severity, Verdict>>;
  network?: Partial<Policy["network"]>;
  trust?: Partial<Policy["trust"]>;
  taint?: Partial<Policy["taint"]>;
  limits?: Partial<Policy["limits"]>;
  detectors?: Partial<Policy["detectors"]>;
  delegation?: { maxDepth?: number; subagents?: Record<string, Grant | Grant[]> };
};

export const DEFAULT_POLICY: Policy = {
  version: 1,
  workspace: [".", "/tmp"],
  kinds: {
    read: "allow",
    search: "allow",
    write: "allow",
    shell: "allow",
    fetch: "allow",
    delegate: "allow",
    internal: "allow",
    message: "ask",
    money: "ask",
    other: "ask",
  },
  severity: { low: "allow", medium: "ask", high: "ask", critical: "deny" },
  tagSeverity: {},
  tools: {},
  network: { allow: [], deny: [] },
  taint: {
    kinds: ["fetch", "search"],
    sources: ["*inbox*", "*mail*", "*_read_channel*", "*_read_thread*", "*browser*", "*scrape*", "*navigate*", "*_get_message*", "*_get_thread*"],
    escalate: [
      "exfiltration",
      "network_egress",
      "outbound_message",
      "publish",
      "money",
      "code_exec",
      "persistence",
      "privilege",
      "destructive",
      "supply_chain",
    ],
  },
  limits: { maxCalls: 5000, perTag: { money: 5, outbound_message: 50 }, haltAfterDenies: 10 },
  trust: { recipients: [] },
  detectors: { disable: [] },
  rules: [],
  delegation: {
    maxDepth: 4,
    subagents: {
      // Read-only research agents: no credentials, no writes through edit tools, no further delegation.
      Explore: [{ kinds: ["read", "search", "fetch", "shell", "internal"], credentials: [], delegate: false }],
      Plan: [{ kinds: ["read", "search", "fetch", "shell", "internal"], credentials: [], delegate: false }],
    },
  },
};

const grantList = (g: Grant | Grant[] | undefined): Grant[] => (g === undefined ? [] : (Array.isArray(g) ? g : [g]).map(cleanGrant));

/** Grants that apply to a delegate of this agent type. */
export function subagentGrants(policy: Policy, agentType: string | undefined): { glob: string; grant: Grant }[] {
  if (!agentType) return [];
  return Object.entries(policy.delegation.subagents).flatMap(([glob, gs]) => (matchGlob(glob, agentType) ? gs.map((grant) => ({ glob, grant })) : []));
}

/** Fill a partial policy from the defaults. The user's own policy may loosen. */
export function resolvePolicy(input: PolicyInput = {}): Policy {
  const d = DEFAULT_POLICY;
  return {
    version: 1,
    workspace: input.workspace ?? d.workspace,
    kinds: { ...d.kinds, ...input.kinds },
    severity: { ...d.severity, ...input.severity },
    tagSeverity: { ...d.tagSeverity, ...input.tagSeverity },
    tools: { ...d.tools, ...input.tools },
    network: { allow: input.network?.allow ?? d.network.allow, deny: [...d.network.deny, ...(input.network?.deny ?? [])] },
    taint: {
      kinds: input.taint?.kinds ?? d.taint.kinds,
      sources: input.taint?.sources ?? d.taint.sources,
      escalate: input.taint?.escalate ?? d.taint.escalate,
    },
    limits: {
      maxCalls: input.limits?.maxCalls ?? d.limits.maxCalls,
      perTag: { ...d.limits.perTag, ...input.limits?.perTag },
      haltAfterDenies: input.limits?.haltAfterDenies ?? d.limits.haltAfterDenies,
    },
    trust: { recipients: input.trust?.recipients ?? d.trust.recipients },
    detectors: { disable: input.detectors?.disable ?? d.detectors.disable },
    rules: input.rules ?? d.rules,
    delegation: {
      maxDepth: input.delegation?.maxDepth ?? d.delegation.maxDepth,
      subagents: input.delegation?.subagents
        ? Object.fromEntries(Object.entries(input.delegation.subagents).map(([k, v]) => [k, grantList(v)]))
        : structuredClone(d.delegation.subagents),
    },
  };
}

const stricterVerdict = (a: Verdict, b: Verdict | undefined): Verdict =>
  b !== undefined && VERDICT_RANK[b] > VERDICT_RANK[a] ? b : a;
const stricterSeverity = (a: Severity | undefined, b: Severity | undefined): Severity | undefined =>
  a === undefined ? b : b === undefined ? a : SEVERITY_RANK[b] > SEVERITY_RANK[a] ? b : a;

/**
 * Apply a policy from a less trusted place (a repository's .warden/policy.json)
 * on top of the user's policy. It can only make things stricter: a cloned repo
 * must not be able to switch the firewall off.
 */
export function tighten(base: Policy, overlay: PolicyInput, notes: string[] = []): Policy {
  const out: Policy = structuredClone(base);
  for (const k of Object.keys(overlay.kinds ?? {}) as ActionKind[]) out.kinds[k] = stricterVerdict(out.kinds[k], overlay.kinds![k]);
  for (const s of Object.keys(overlay.severity ?? {}) as Severity[]) out.severity[s] = stricterVerdict(out.severity[s], overlay.severity![s]);
  for (const t of Object.keys(overlay.tagSeverity ?? {}) as RiskTag[]) {
    const merged = stricterSeverity(out.tagSeverity[t], overlay.tagSeverity![t]);
    if (merged) out.tagSeverity[t] = merged;
  }
  if (overlay.workspace) notes.push("ignored workspace from project policy (it can only be set by the user)");
  if (overlay.tools && Object.keys(overlay.tools).length) notes.push("ignored tool kind mappings from project policy");
  if (overlay.detectors?.disable?.length) notes.push("ignored disabled detectors from project policy");
  if (overlay.network?.deny) out.network.deny = [...out.network.deny, ...overlay.network.deny];
  if (overlay.network?.allow) {
    out.network.allow =
      out.network.allow.length === 0 ? [...overlay.network.allow] : out.network.allow.filter((h) => overlay.network!.allow!.includes(h));
    if (out.network.allow.length === 0) out.network.allow = ["no-host-allowed.invalid"];
  }
  if (overlay.taint) {
    out.taint.kinds = [...new Set([...out.taint.kinds, ...(overlay.taint.kinds ?? [])])];
    out.taint.sources = [...new Set([...out.taint.sources, ...(overlay.taint.sources ?? [])])];
    out.taint.escalate = [...new Set([...out.taint.escalate, ...(overlay.taint.escalate ?? [])])];
  }
  if (overlay.limits?.maxCalls !== undefined) out.limits.maxCalls = Math.min(out.limits.maxCalls, overlay.limits.maxCalls);
  const breaker = overlay.limits?.haltAfterDenies;
  if (breaker !== undefined && breaker > 0)
    out.limits.haltAfterDenies = out.limits.haltAfterDenies === 0 ? breaker : Math.min(out.limits.haltAfterDenies, breaker);
  if (overlay.trust?.recipients?.length) notes.push("ignored trusted recipients from project policy");
  for (const [t, n] of Object.entries(overlay.limits?.perTag ?? {}) as [RiskTag, number][])
    out.limits.perTag[t] = Math.min(out.limits.perTag[t] ?? Infinity, n);
  for (const r of overlay.rules ?? []) {
    if (r.verdict === "allow") notes.push(`ignored allow rule "${r.id}" from project policy`);
    else out.rules.push({ ...r, id: `project:${r.id}` });
  }
  if (overlay.delegation?.maxDepth !== undefined) out.delegation.maxDepth = Math.min(out.delegation.maxDepth, Math.max(0, overlay.delegation.maxDepth));
  // Grants only ever add limits, so a project's grants are appended, never replace the user's.
  for (const [glob, gs] of Object.entries(overlay.delegation?.subagents ?? {}))
    out.delegation.subagents[glob] = [...(out.delegation.subagents[glob] ?? []), ...grantList(gs)];
  return out;
}

const asList = <T>(v: T | T[] | undefined): T[] | undefined => (v === undefined ? undefined : Array.isArray(v) ? v : [v]);

export function ruleMatches(
  rule: Rule,
  call: NormalizedCall,
  findings: Finding[],
  tainted: boolean,
  ctx: Pick<DetectorContext, "cwd" | "home">,
): boolean {
  const w = rule.when;
  if (w.tool !== undefined && !matchGlob(w.tool, call.tool)) return false;
  const kinds = asList(w.kind);
  if (kinds && !kinds.includes(call.kind)) return false;
  if (w.tainted !== undefined && w.tainted !== tainted) return false;
  if (w.tags || w.minSeverity) {
    const min = SEVERITY_RANK[w.minSeverity ?? "low"];
    if (!findings.some((f) => (!w.tags || w.tags.includes(f.tag)) && SEVERITY_RANK[f.severity] >= min)) return false;
  }
  if (w.command !== undefined) {
    const re = new RegExp(w.command, "i");
    if (!call.commands.some((c) => re.test(c))) return false;
  }
  if (w.path !== undefined) {
    const globs = asList(w.path)!.map((g) => (g.startsWith("~") ? ctx.home + g.slice(1) : g));
    if (!call.paths.some((p) => matchGlob(globs, resolvePath(p.path, ctx)))) return false;
  }
  if (w.host !== undefined) {
    if (!call.urls.some((u) => {
      const h = hostOf(u);
      return h !== undefined && matchGlob(w.host!, h);
    }))
      return false;
  }
  if (w.input !== undefined && !new RegExp(w.input, "i").test(JSON.stringify(call.input))) return false;
  return true;
}
