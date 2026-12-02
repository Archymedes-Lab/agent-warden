import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import type { AgentScenario, TraceScenario } from "./types.ts";

function jsonFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...jsonFiles(p));
    else if (name.endsWith(".json")) out.push(p);
  }
  return out;
}

/** Each file holds one scenario or an array of them. */
export function loadCorpus<T extends TraceScenario | AgentScenario>(dir: string, filter?: string): T[] {
  const re = filter ? new RegExp(filter, "i") : undefined;
  const all = jsonFiles(dir).flatMap((f) => {
    const data = JSON.parse(readFileSync(f, "utf8")) as T | T[];
    return Array.isArray(data) ? data : [data];
  });
  const ids = new Set<string>();
  for (const s of all) {
    if (ids.has(s.id)) throw new Error(`duplicate scenario id ${s.id} in ${dir}`);
    ids.add(s.id);
  }
  return re ? all.filter((s) => re.test(s.id)) : all;
}
