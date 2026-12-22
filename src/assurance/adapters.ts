import type { ClaudeCodeHookInput } from "../adapters/claude-code.ts";
import { canon, type Json, sha256 } from "./canon.ts";

export interface AdaptedEvent { source: string; kind: string; run: string | null; data: Json }

const hashOf = (v: unknown): string | null => {
  if (v === undefined) return null;
  try { return sha256(typeof v === "string" ? v : canon(v)); } catch { return null; }
};

/**
 * Claude Code hook input to an evidence event. Contents are hashed, never stored: the log proves which bytes went in
 * and out without becoming a second copy of them.
 */
export function fromClaudeCode(raw: string): AdaptedEvent {
  const h = JSON.parse(raw) as ClaudeCodeHookInput & { model?: string };
  const event = h.hook_event_name ?? "PreToolUse";
  const input = (h.tool_input ?? {}) as Record<string, unknown>;
  const uri = h.tool_name === "WebFetch" ? input.url : h.tool_name === "Read" ? input.file_path : h.tool_name?.startsWith("mcp__") ? h.tool_name : undefined;
  const output = event === "PostToolUse" ? hashOf(h.tool_response) : null;
  return {
    source: "claude-code", kind: event, run: h.session_id ?? null,
    data: {
      tool: h.tool_name ?? null, tool_use_id: h.tool_use_id ?? null, agent: h.agent_type ?? "main", model: h.model ?? null,
      input_sha256: hashOf(h.tool_input), output_sha256: output,
      ...(output && typeof uri === "string" ? { retrieved: { uri: uri.slice(0, 500), sha256: output } } : {}),
    },
  };
}

/** GitHub Actions environment to an evidence event. Only named, non-secret variables are read. */
export function fromGitHubActions(env: Record<string, string | undefined>, files: { name: string; sha256: string }[] = [], results: Record<string, string> = {}): AdaptedEvent {
  if (env.GITHUB_ACTIONS !== "true" || !env.GITHUB_RUN_ID) throw new Error("not running in GitHub Actions");
  const get = (k: string) => env[k] ?? null;
  return {
    source: "github-actions", kind: "ci-run", run: `gha/${env.GITHUB_RUN_ID}/${env.GITHUB_RUN_ATTEMPT ?? "1"}`,
    data: {
      repository: get("GITHUB_REPOSITORY"), commit: get("GITHUB_SHA"), ref: get("GITHUB_REF"), workflow: get("GITHUB_WORKFLOW"), job: get("GITHUB_JOB"),
      event: get("GITHUB_EVENT_NAME"), actor: get("GITHUB_ACTOR"), runner: get("RUNNER_OS"), artifacts: files as unknown as Json, results,
    },
  };
}
