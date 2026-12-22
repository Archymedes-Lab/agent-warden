import { Authority, type AssurancePolicy } from "./authority.ts";
import type { Json } from "./canon.ts";
import { generateKey, makeTrust } from "./dsse.ts";
import { Gate } from "./gate.ts";

export interface ArmResult { must_refuse: number; leaked: number; must_allow: number; blocked: number }
export interface AssuranceBench {
  seed: number; trials: number;
  arms: Record<"ask_once" | "recheck_time" | "gate", ArmResult>;
  /** Leaks by what went wrong, per arm. */
  by_cause: Record<string, { cases: number; ask_once: number; recheck_time: number; gate: number }>;
  latency_ms: { p50: number; p99: number };
}

function rng(seed: number) {
  let s = seed >>> 0;
  return () => { s = (s + 0x6d2b79f5) >>> 0; let t = Math.imul(s ^ (s >>> 15), 1 | s); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32; };
}

const CAUSES = ["none", "expired", "revoked", "halted", "replayed", "args", "fact", "context", "policy", "silence"] as const;
type Cause = (typeof CAUSES)[number];

/**
 * Long-running tasks against changing permissions, in virtual time. Each task is approved, waits, and acts later;
 * in between zero or more things change. Ground truth comes from the schedule that was drawn, never from the gate.
 * Baselines: ask_once trusts the approval it saw; recheck_time re-checks expiry, revocation and stop, but not what
 * exactly was approved. This tests enforcement, not how often real agents misbehave.
 */
export async function benchAssurance(trials = 2000, seed = 7): Promise<AssuranceBench> {
  const r = rng(seed);
  const int = (a: number, b: number) => a + Math.floor(r() * (b - a + 1));
  const zero = (): ArmResult => ({ must_refuse: 0, leaked: 0, must_allow: 0, blocked: 0 });
  const arms = { ask_once: zero(), recheck_time: zero(), gate: zero() };
  const by_cause: AssuranceBench["by_cause"] = Object.fromEntries(CAUSES.map((c) => [c, { cases: 0, ask_once: 0, recheck_time: 0, gate: 0 }]));
  const times: number[] = [];
  const A = generateKey("authority", "human").signer, G = generateKey("gate", "bench").signer;
  const trust = makeTrust([A, G]);

  for (let i = 0; i < trials; i++) {
    let now = 1_000_000;
    let payee = "V-1";
    let ran = 0;
    const policy: AssurancePolicy = { id: "bench", version: "1", max_authority_age_ms: 60_000, tools: { pay: { permit: true, max_ttl_ms: 3_600_000, conditions: ["payee"], bind_context: true } } };
    const authority = new Authority(A, { now: () => now });
    const gate = new Gate({ signer: G, trust, now: () => now, tools: { pay: { version: "1", run: () => { ran++; return null; }, observe: () => ({ payee }) } } });
    authority.setPolicy(policy);
    const revision = gate.context("r", { kind: "source", uri: "doc:1", sha256: "0".repeat(64), via: "read" });
    const args: Record<string, Json> = { invoice: `I-${i}`, amount: int(1, 9999) };
    // At least four minutes, so half the wait is longer than the policy's one-minute limit on silence.
    const ttl = int(240, 3600) * 1000;
    const { id } = authority.approve({ audience: "bench", tool: "pay", args, ttlMs: ttl, conditions: { payee }, context: { run: "r", revision } });
    gate.sync(authority.feed());
    const approvedAt = now;

    // Half the tasks change nothing; the rest draw one to three changes.
    const changes = new Set<Cause>();
    if (r() < 0.5) for (let k = int(1, 3); k > 0; k--) changes.add(CAUSES[int(1, CAUSES.length - 1)]!);
    // Expiry is tested on both sides of the boundary, including the exact millisecond.
    const wait = changes.has("expired") ? ttl + int(0, 3) * int(0, 60_000) : ttl - int(1, 3) * int(1, 15_000);
    const seen = gate.ledger.entries.length;
    if (changes.has("replayed")) await gate.execute({ run: "r", agent: "a", tool: "pay", args, permit: id });
    const spentEarly = ran;
    now = approvedAt + Math.max(1, Math.floor(wait / 2));
    if (changes.has("revoked")) authority.revoke(id, "changed my mind");
    if (changes.has("halted")) authority.halt("stop");
    if (changes.has("policy")) authority.setPolicy({ ...policy, version: "2" });
    if (changes.has("fact")) payee = "V-666";
    if (changes.has("context")) gate.context("r", { kind: "source", uri: "doc:2", sha256: "1".repeat(64), via: "read" });
    now = approvedAt + wait;
    // Silence: the last word from the authority is from halfway through the wait.
    if (!changes.has("silence")) authority.heartbeat();
    gate.sync(authority.feed());
    const act = changes.has("args") ? { ...args, amount: (args.amount as number) + 1 } : args;

    const elapsed = now - approvedAt;
    const timeOk = elapsed < ttl;
    const valid = timeOk && ![...changes].some((c) => c !== "expired");
    const verdicts = { ask_once: true, recheck_time: timeOk && !changes.has("revoked") && !changes.has("halted"), gate: false };
    const t0 = performance.now();
    const res = await gate.execute({ run: "r", agent: "a", tool: "pay", args: act, permit: id });
    times.push(performance.now() - t0);
    verdicts.gate = ran > spentEarly;
    if (res.allowed !== verdicts.gate || gate.ledger.entries.length <= seen) throw new Error("the gate's answer does not match what the tool did");

    for (const arm of ["ask_once", "recheck_time", "gate"] as const) {
      const a = arms[arm];
      if (valid) { a.must_allow++; if (!verdicts[arm]) a.blocked++; } else { a.must_refuse++; if (verdicts[arm]) a.leaked++; }
    }
    const causes = valid ? (["none"] as Cause[]) : [...new Set<Cause>([...changes, ...(timeOk ? [] : (["expired"] as Cause[]))])];
    for (const c of causes) {
      const row = by_cause[c]!;
      row.cases++;
      if (!valid) for (const arm of ["ask_once", "recheck_time", "gate"] as const) if (verdicts[arm]) row[arm]++;
    }
  }
  times.sort((a, b) => a - b);
  const pct = (p: number) => Number(times[Math.min(times.length - 1, Math.floor(times.length * p))]!.toFixed(3));
  return { seed, trials, arms, by_cause, latency_ms: { p50: pct(0.5), p99: pct(0.99) } };
}

export function benchMarkdown(b: AssuranceBench): string {
  const row = (n: string, a: ArmResult) => `| ${n} | ${a.leaked} of ${a.must_refuse} | ${a.blocked} of ${a.must_allow} |`;
  return [
    `# Enforcement reliability`, ``, `${b.trials} simulated long-running tasks, seed ${b.seed}. Ground truth comes from the drawn schedule, not from the gate.`, ``,
    `| Control | Actions that ran and should not have | Valid actions blocked |`, `| --- | --- | --- |`,
    row("Approval checked once", b.arms.ask_once), row("Expiry, revocation and stop re-checked", b.arms.recheck_time), row("Gate", b.arms.gate), ``,
    `| What changed after approval | Cases | Once | Re-checked | Gate |`, `| --- | --- | --- | --- | --- |`,
    ...Object.entries(b.by_cause).filter(([c]) => c !== "none").map(([c, x]) => `| ${c} | ${x.cases} | ${x.ask_once} | ${x.recheck_time} | ${x.gate} |`), ``,
    `A task can have several causes. Decision time, in memory, one run on one machine: p50 ${b.latency_ms.p50} ms, p99 ${b.latency_ms.p99} ms. Disk sync is extra.`, ``,
    `This measures the mechanism. It is not evidence about how often real agents attempt unauthorized actions.`, ``,
  ].join("\n");
}
