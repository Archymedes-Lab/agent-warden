import { createHash } from "node:crypto";

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

/**
 * RFC 8785 canonical JSON. Strict: anything that JSON cannot carry exactly (undefined, NaN, functions,
 * class instances, lone surrogates) throws, so two different inputs never share a digest by being coerced.
 */
export function canon(value: unknown, depth = 0): string {
  if (depth > 64) throw new TypeError("value is nested too deeply");
  if (value === null || typeof value === "boolean") return String(value);
  if (typeof value === "string") {
    if (/\p{Surrogate}/u.test(value)) throw new TypeError("string has a lone surrogate");
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("number is not finite");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${Array.from(value, (v) => canon(v, depth + 1)).join(",")}]`;
  if (typeof value === "object") {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) throw new TypeError("only plain objects can be encoded");
    const o = value as Record<string, unknown>;
    return `{${Object.keys(o).sort().map((k) => `${canon(k)}:${canon(o[k], depth + 1)}`).join(",")}}`;
  }
  throw new TypeError(`${typeof value} cannot be encoded`);
}

export const sha256 = (data: string | Uint8Array): string => createHash("sha256").update(data).digest("hex");
export const digestOf = (value: unknown): string => sha256(canon(value));
export const GENESIS = "0".repeat(64);
