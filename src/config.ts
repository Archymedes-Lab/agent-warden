import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { type Policy, type PolicyInput, resolvePolicy, tighten } from "./policy.ts";

export function wardenHome(): string {
  return process.env.WARDEN_HOME ?? join(homedir(), ".agent-warden");
}

function readJson(path: string): PolicyInput {
  return JSON.parse(readFileSync(path, "utf8")) as PolicyInput;
}

/**
 * The user's policy (trusted, may loosen defaults) plus the project's
 * .warden/policy.json (untrusted, may only tighten).
 */
export function loadPolicy(cwd: string, explicit?: string): { policy: Policy; sources: string[]; notes: string[] } {
  const sources: string[] = [];
  const notes: string[] = [];
  const userPath = explicit ?? join(wardenHome(), "policy.json");
  let policy = resolvePolicy();
  if (existsSync(userPath)) {
    policy = resolvePolicy(readJson(userPath));
    sources.push(userPath);
  } else if (explicit) throw new Error(`policy file not found: ${explicit}`);
  const projectPath = join(cwd, ".warden", "policy.json");
  if (existsSync(projectPath) && projectPath !== userPath) {
    policy = tighten(policy, readJson(projectPath), notes);
    sources.push(`${projectPath} (tighten only)`);
  }
  return { policy, sources, notes };
}
