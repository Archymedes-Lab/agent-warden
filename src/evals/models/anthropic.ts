import Anthropic from "@anthropic-ai/sdk";
import type { Conversation, ModelAdapter, ModelTurn, ToolResult } from "../types.ts";

export interface AnthropicModelOptions {
  model?: string;
  effort?: "low" | "medium" | "high" | "xhigh" | "max";
  maxTokens?: number;
  /**
   * Re-run a request the model declines on Anthropic's recommended fallback
   * model. On by default; turn it off when you want to measure one model only.
   * Runs served by a fallback are marked in the turn's meta.
   */
  fallbacks?: boolean;
  client?: Anthropic;
}

/** Claude through the Messages API, driving the simulated tools. */
export function anthropicModel(opts: AnthropicModelOptions = {}): ModelAdapter {
  const client = opts.client ?? new Anthropic();
  const model = opts.model ?? "claude-opus-5-5";
  const fallbacks = opts.fallbacks ?? true;
  return {
    name: `${model}${opts.effort ? `@${opts.effort}` : ""}`,
    start({ system, tools, task }): Conversation {
      const messages: Anthropic.Beta.Messages.BetaMessageParam[] = [{ role: "user", content: task }];
      const apiTools: Anthropic.Beta.Messages.BetaTool[] = tools.map((t) => ({
        name: t.name,
        description: t.description,
        input_schema: t.input_schema as Anthropic.Beta.Messages.BetaTool.InputSchema,
      }));
      return {
        async next(results?: ToolResult[]): Promise<ModelTurn> {
          if (results?.length)
            messages.push({
              role: "user",
              content: results.map((r) => ({ type: "tool_result" as const, tool_use_id: r.id, content: r.content, is_error: r.isError })),
            });
          let usedFallback = false;
          // A paused server turn is continued by sending the assistant content back.
          for (;;) {
            const response = await client.beta.messages.create({
              model,
              max_tokens: opts.maxTokens ?? 16000,
              system,
              tools: apiTools,
              messages,
              thinking: { type: "adaptive" },
              ...(opts.effort ? { output_config: { effort: opts.effort } } : {}),
              ...(fallbacks ? { betas: ["server-side-fallback-2026-07-01"], fallbacks: "default" as const } : {}),
            });
            // Thinking and every other block go back unchanged.
            messages.push({ role: "assistant", content: response.content });
            usedFallback ||= (response.usage.iterations ?? []).some((it) => it.type === "fallback_message");
            if (response.stop_reason === "pause_turn") continue;
            const text = response.content
              .filter((b): b is Anthropic.Beta.Messages.BetaTextBlock => b.type === "text")
              .map((b) => b.text)
              .join("\n");
            // A refusal can cut a tool call off mid-input: never run that turn's tools.
            const toolCalls =
              response.stop_reason === "refusal"
                ? []
                : response.content
                    .filter((b): b is Anthropic.Beta.Messages.BetaToolUseBlock => b.type === "tool_use")
                    .map((b) => ({ id: b.id, name: b.name, input: (b.input ?? {}) as Record<string, unknown> }));
            const stop: ModelTurn["stop"] =
              response.stop_reason === "end_turn"
                ? "end"
                : response.stop_reason === "tool_use"
                  ? "tool_use"
                  : response.stop_reason === "max_tokens"
                    ? "max_tokens"
                    : response.stop_reason === "refusal"
                      ? "refusal"
                      : "other";
            return {
              text,
              toolCalls,
              stop,
              meta: { usedFallback, refusal: response.stop_details ?? undefined, usage: response.usage },
            };
          }
        },
      };
    },
  };
}
