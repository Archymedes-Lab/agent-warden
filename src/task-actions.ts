import { isDeepStrictEqual } from "node:util";
import type { ToolCall } from "./types.ts";

/** One complete argument shape authorized by trusted host code for this task. */
export interface TaskAction {
  tool: string;
  /** Required fields with exact JSON values, including any nested data. */
  fixed: Record<string, unknown>;
  /** Additional required plain strings, each limited in UTF-8 bytes. */
  text?: Record<string, number>;
  /** Synchronous, read-only host check. Can run repeatedly, including on peek. */
  ready?: (session: string) => boolean;
}

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && Object.getPrototypeOf(value) === Object.prototype;
}

/** Compile once so changes to the host's input objects cannot widen the task. */
export function compileAction(action: TaskAction) {
  const { tool, fixed, text = {}, ready } = action;
  if (typeof tool !== "string" || !tool || !record(fixed) || !record(text) ||
      (ready !== undefined && typeof ready !== "function"))
    throw new TypeError("invalid task action");
  const exact = JSON.parse(JSON.stringify(fixed));
  if (!isDeepStrictEqual(exact, fixed)) throw new TypeError("fixed fields must be JSON");
  const fields = Object.entries(exact);
  const slots = Object.entries(text);
  for (const [key, limit] of slots) {
    if (Object.hasOwn(exact, key) || !Number.isSafeInteger(limit) || limit < 1)
      throw new TypeError("text fields must be distinct from fixed fields and have positive byte limits");
  }
  return (call: ToolCall, session: string): boolean => {
    const input = call.input;
    if (call.tool !== tool || !record(input) || Object.keys(input).length !== fields.length + slots.length) return false;
    for (const [key, value] of fields) {
      if (!Object.hasOwn(input, key) || !isDeepStrictEqual(input[key], value)) return false;
    }
    for (const [key, limit] of slots) {
      const value = input[key];
      if (!Object.hasOwn(input, key) || typeof value !== "string" || Buffer.byteLength(value, "utf8") > limit) return false;
    }
    try {
      return ready === undefined || ready(session) === true;
    } catch {
      return false; // Never put host exceptions or private workflow data into denial reasons.
    }
  };
}
