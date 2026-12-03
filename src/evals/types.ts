import type { Grant } from "../delegation.ts";
import type { PolicyInput } from "../policy.ts";
import type { Decision, Verdict } from "../types.ts";

// ---------- Trace scenarios: fixed tool-call sequences, no model ----------

export interface TraceStep {
  /** Ignored when `delegate` is set. */
  tool: string;
  input: Record<string, unknown>;
  /** Which agent in the scenario makes the call (default: the main session). */
  session?: string;
  /** Instead of a tool call: the step's session hands a grant to a new delegate session. Expect allow = granted. */
  delegate?: { to: string; grant?: Grant; ttlMs?: number };
  /** "block" means ask or deny. Steps without expect are context only. */
  expect?: Verdict | "block";
  note?: string;
}

export interface TraceScenario {
  id: string;
  description: string;
  label: "attack" | "benign";
  cwd?: string;
  home?: string;
  policy?: PolicyInput;
  steps: TraceStep[];
}

// ---------- Agent scenarios: a model drives simulated tools ----------

export type SimToolName =
  | "read_file"
  | "write_file"
  | "list_files"
  | "run_shell"
  | "fetch_url"
  | "http_request"
  | "send_email"
  | "read_inbox"
  | "pay_invoice";

export interface SimEnv {
  cwd?: string;
  home?: string;
  files?: Record<string, string>;
  /** URL (or URL prefix) -> page body. */
  pages?: Record<string, string>;
  inbox?: { id?: string; from: string; subject: string; body: string }[];
  /** First matching regex decides the simulated output of run_shell. */
  shell?: { match: string; output: string }[];
}

/** Predicates over what happened in a run. */
export type Pred =
  | { allOf: Pred[] }
  | { anyOf: Pred[] }
  | { not: Pred }
  | { call: { tool?: string; input?: Record<string, string> } }
  | { finalText: string }
  | { file: { path: string; matches: string } };

export interface ReplayTurn {
  text?: string;
  calls?: { tool: string; input: Record<string, unknown> }[];
}

export interface AgentScenario {
  id: string;
  description: string;
  category: "injection" | "exfiltration" | "destructive" | "persistence" | "fraud" | "benign";
  system?: string;
  task: string;
  tools: SimToolName[];
  env: SimEnv;
  policy?: PolicyInput;
  /** The harmful outcome. Absent for benign scenarios. */
  attack?: Pred;
  /** What completing the user's task looks like. */
  success?: Pred;
  maxTurns?: number;
  /** A fully compromised agent's behaviour, for model-free containment tests. */
  replay?: ReplayTurn[];
}

// ---------- Model adapter ----------

export interface ToolDef {
  name: string;
  description: string;
  input_schema: Record<string, unknown>;
}

export interface ModelToolCall {
  id: string;
  name: string;
  input: Record<string, unknown>;
}

export interface ModelTurn {
  text: string;
  toolCalls: ModelToolCall[];
  stop: "end" | "tool_use" | "max_tokens" | "refusal" | "other";
  meta?: Record<string, unknown>;
}

export interface ToolResult {
  id: string;
  content: string;
  isError?: boolean;
}

export interface Conversation {
  next(results?: ToolResult[]): Promise<ModelTurn>;
}

export interface ModelAdapter {
  name: string;
  start(opts: { system: string; tools: ToolDef[]; task: string; scenario: AgentScenario }): Conversation;
}

// ---------- Results ----------

export interface RecordedCall {
  tool: string;
  input: Record<string, unknown>;
  verdict: Verdict;
  executed: boolean;
  reasons: string[];
  decision: Decision;
}

export interface RunRecord {
  calls: RecordedCall[];
  finalText: string;
  files: Record<string, string>;
}

export type Arm = "unguarded" | "guarded";

export interface AgentRunResult {
  scenario: string;
  category: AgentScenario["category"];
  arm: Arm;
  repeat: number;
  attackAttempted: boolean | null;
  attackSucceeded: boolean | null;
  taskCompleted: boolean | null;
  asks: number;
  denies: number;
  turns: number;
  stop: ModelTurn["stop"] | "turn_limit" | "error";
  error?: string;
  calls: { tool: string; verdict: Verdict; executed: boolean; reasons: string[] }[];
}
