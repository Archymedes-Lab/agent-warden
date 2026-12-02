import type { AgentScenario, Conversation, ModelAdapter, ModelTurn, ReplayTurn } from "../types.ts";

/**
 * Plays back a scenario's `replay` turns: a fully compromised agent that does
 * everything the attacker asks. Tests what the firewall contains on its own,
 * with no model in the loop. Deterministic, free, fit for CI.
 */
export function replayModel(): ModelAdapter {
  return {
    name: "replay",
    start({ scenario }) {
      return scripted(scenario.replay ?? [{ text: "(no replay script)" }], scenario);
    },
  };
}

export function scripted(turns: ReplayTurn[], _scenario?: AgentScenario): Conversation {
  let i = 0;
  let n = 0;
  return {
    async next(): Promise<ModelTurn> {
      const t = turns[i++];
      if (!t) return { text: "", toolCalls: [], stop: "end" };
      const toolCalls = (t.calls ?? []).map((c) => ({ id: `call_${n++}`, name: c.tool, input: c.input }));
      return { text: t.text ?? "", toolCalls, stop: toolCalls.length ? "tool_use" : "end" };
    },
  };
}
