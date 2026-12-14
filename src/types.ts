/** What the firewall tells the caller to do with one tool call. */
export type Verdict = "allow" | "ask" | "deny";

export const VERDICT_RANK: Record<Verdict, number> = { allow: 0, ask: 1, deny: 2 };

export type Severity = "low" | "medium" | "high" | "critical";

export const SEVERITY_RANK: Record<Severity, number> = { low: 0, medium: 1, high: 2, critical: 3 };
export const SEVERITIES: Severity[] = ["low", "medium", "high", "critical"];

/** What a call could do to the world. Detectors attach these to findings. */
export type RiskTag =
  | "destructive"
  | "code_exec"
  | "secret_access"
  | "exfiltration"
  | "network_egress"
  | "outbound_message"
  | "publish"
  | "money"
  | "privilege"
  | "persistence"
  | "supply_chain"
  | "write_outside_workspace"
  | "evasion"
  | "rate_limit"
  | "unknown_tool"
  | "injection"
  | "outside_task_scope"
  | "outside_grant"
  | "halted";

/** The coarse kind of action a tool performs. Decides defaults and taint. */
export type ActionKind =
  | "read"
  | "search"
  | "write"
  | "shell"
  | "fetch"
  | "message"
  | "money"
  | "delegate"
  | "internal"
  | "other";

/** One tool call, as an agent asked for it. */
export interface ToolCall {
  tool: string;
  input: Record<string, unknown>;
}

export interface Finding {
  tag: RiskTag;
  severity: Severity;
  detail: string;
  detector: string;
  /** The text that triggered it (redacted before logging). */
  evidence?: string;
}

/** A tool call reduced to the parts detectors reason about. */
export interface NormalizedCall {
  tool: string;
  kind: ActionKind;
  commands: string[];
  /** De-obfuscated forms of the commands (variables expanded, payloads decoded...). */
  derived: string[];
  paths: { path: string; access: "read" | "write" }[];
  urls: string[];
  recipients: string[];
  /** Every string leaf of the input, for secret scanning. */
  strings: string[];
  /** True when the input carries a body or payload sent somewhere. */
  hasPayload: boolean;
  input: Record<string, unknown>;
}

export interface Decision {
  /** Hash of the decision entry when auditing is enabled. */
  auditHash?: string;
  verdict: Verdict;
  /** Human-readable reasons, most severe first. */
  reasons: string[];
  findings: Finding[];
  /** Ids of policy rules that matched. */
  rules: string[];
  kind: ActionKind;
  session: string;
  tainted: boolean;
  /** Present when the call was refused because the agent was stopped. */
  halted?: { scope: "all" | "session" | "breaker" | "ancestor"; reason: string; at?: string };
  /** For a delegate: its ancestors, root first. */
  lineage?: string[];
}
