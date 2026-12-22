import { afterAll, describe, expect, test } from "bun:test";
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  type AssurancePolicy, Authority, benchAssurance, type Bundle, canon, digestOf, type Effect, exportBundle, fromClaudeCode, fromGitHubActions, Gate, type GatedTool, gateServer, generateKey, type Json,
  Ledger, makeTrust, readSbom, reconstruct, recordSbom, reportHtml, reportMarkdown, sbomFromLockfile, seal, sha256, unseal, verifierServer, verifyBundle,
} from "../src/assurance/index.ts";
import { AUTHORITY_TYPE, LEDGER_TYPE, MANIFEST_TYPE } from "../src/assurance/dsse.ts";
import type { Entry } from "../src/assurance/ledger.ts";
import type { ToolRule } from "../src/assurance/authority.ts";

const dir = mkdtempSync(join(tmpdir(), "assurance-test-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
let n = 0;
const tmp = () => join(dir, `l${n++}.jsonl`);

const H = generateKey("authority", "human").signer, G = generateKey("gate", "g1").signer;
const trust = makeTrust([H, G]);
const rule: ToolRule = { permit: true, max_ttl_ms: 600_000, conditions: ["payee"], bind_context: true, require_model: true };

function world(o: { path?: string; rule?: ToolRule; tool?: Partial<GatedTool> } = {}) {
  const s = { now: 1_000_000, payee: "V1", ran: [] as { operation: string; args: Record<string, Json> }[] };
  const policy: AssurancePolicy = { id: "p", version: "1", max_authority_age_ms: 60_000, tools: { pay: o.rule ?? rule, look: { permit: false } } };
  const authority = new Authority(H, { now: () => s.now });
  const tools: Record<string, GatedTool> = {
    pay: { version: "1", observe: () => ({ payee: s.payee }), run: (args, c) => { s.ran.push({ operation: c.operation, args }); return { ok: true }; }, ...o.tool },
    look: { version: "1", run: () => "text", source: () => "doc:1" },
  };
  const open = () => new Gate({ signer: G, trust, tools, ledgerPath: o.path, now: () => s.now });
  const gate = open();
  authority.setPolicy(policy);
  gate.sync(authority.feed());
  gate.context("r", { kind: "model", model: "m" });
  const approve = (args: Record<string, Json> = { amount: 5 }, more: Partial<Parameters<Authority["approve"]>[0]> = {}) => {
    const { id } = authority.approve({ audience: "g1", tool: "pay", args, ttlMs: 60_000, conditions: { payee: "V1" }, context: { run: "r", revision: gate.revision("r")! }, ...more });
    gate.sync(authority.feed());
    return id;
  };
  const pay = (args: Record<string, Json> = { amount: 5 }, more = {}) => gate.execute({ run: "r", agent: "a", tool: "pay", args, ...more });
  const effects = (): Effect[] => s.ran.map((x) => ({ operation: x.operation, tool: "pay", args_sha256: digestOf(x.args) }));
  const bundle = (extra = {}) => exportBundle(gate, G, trust, extra);
  return { s, policy, authority, gate, open, approve, pay, effects, bundle };
}

/** A gate that lies: change its records, then re-sign and re-chain everything with its real key. */
function rewrite(b: Bundle, fn: (entries: Entry<any>[]) => Entry<any>[] | void, unlink?: (e: Entry<any>) => void, signer = () => G): Bundle {
  const old = b.files["ledger.jsonl"]!.trim().split("\n").map((l) => unseal<Entry<any>>(JSON.parse(l), LEDGER_TYPE, "gate", trust));
  const entries = old.map((x) => x.payload);
  const changed = fn(entries) ?? entries;
  let prev = "0".repeat(64);
  const map = new Map<string, string>(); // decision hashes move, so outcomes follow them
  const lines = changed.map((e, seq) => {
    const was = old.find((x) => x.payload === e)?.hash;
    if (e.type === "outcome" && map.has(e.body.decision)) e.body.decision = map.get(e.body.decision);
    Object.assign(e, { seq, prev });
    unlink?.(e);
    const env = seal(LEDGER_TYPE, e, seq === changed.length - 1 ? signer() : G);
    prev = sha256(Buffer.from(env.payload, "base64"));
    if (was) map.set(was, prev);
    return JSON.stringify(env) + "\n";
  });
  return resign({ ...b, files: { ...b.files, "ledger.jsonl": lines.join("") } }, { entries: changed.length, hash: prev });
}
function resign(b: Bundle, ledger?: Json): Bundle {
  const st = unseal<any>(b.manifest, MANIFEST_TYPE, "gate", trust).payload;
  st.subject = Object.keys(b.files).sort().map((name) => ({ name, digest: { sha256: sha256(b.files[name]!) } }));
  if (ledger) st.predicate.ledger = ledger;
  return { ...b, manifest: seal(MANIFEST_TYPE, st, G) };
}
const codes = async (b: unknown, o = {}) => (await verifyBundle(b, { trust, ...o })).findings.map((f) => f.code);

describe("proof-carrying actions", () => {
  test("an approved action runs once, exactly as approved, and the evidence verifies", async () => {
    const w = world();
    w.approve();
    const r = await w.pay();
    expect(r).toMatchObject({ allowed: true, outcome: "completed", reasons: [] });
    expect(w.s.ran).toEqual([{ operation: r.operation, args: { amount: 5 } }]);
    const v = await verifyBundle(w.bundle(), { trust, effects: w.effects() });
    expect(v.findings).toEqual([]);
    expect(v.verdict).toBe("verified");
    expect(v.operations[0]).toMatchObject({ approved_by: "human", model: "m", outcome: "completed" });
  });

  const cases: [string, (w: ReturnType<typeof world>) => Promise<{ reasons: string[]; allowed: boolean; reauthorize: boolean }>, string[], boolean][] = [
    ["no approval", (w) => w.pay(), ["missing_permit"], true],
    ["unknown approval", (w) => w.pay({ amount: 5 }, { permit: "nope" }), ["unknown_permit"], true],
    ["changed argument", async (w) => { w.approve(); return w.pay({ amount: 6 }); }, ["args_mismatch"], true],
    ["added argument", async (w) => { w.approve(); return w.pay({ amount: 5, memo: "x" }); }, ["args_mismatch"], true],
    ["type-changed argument", async (w) => { w.approve(); return w.pay({ amount: "5" }); }, ["args_mismatch"], true],
    ["replayed approval", async (w) => { w.approve(); await w.pay(); return w.pay(); }, ["permit_used"], true],
    ["reused operation id", async (w) => { w.approve({ amount: 5 }, { maxUses: 2 }); await w.pay({ amount: 5 }, { operation: "o1" }); return w.pay({ amount: 5 }, { operation: "o1" }); }, ["duplicate_operation"], false],
    ["other gate's approval", async (w) => { w.approve({ amount: 5 }, { audience: "g2" }); return w.pay(); }, ["wrong_audience"], true],
    ["approval for another tool", async (w) => { const id = w.approve(); w.authority.setPolicy({ ...w.policy, tools: { ...w.policy.tools, look: { permit: true, max_ttl_ms: 600_000 } } }); w.gate.sync(w.authority.feed()); return w.gate.execute({ run: "r", agent: "a", tool: "look", args: { amount: 5 }, permit: id }); }, ["tool_mismatch", "policy_changed", "condition_unobservable"], false],
    ["revoked", async (w) => { const id = w.approve(); w.authority.revoke(id, "x"); w.gate.sync(w.authority.feed()); return w.pay(); }, ["revoked"], true],
    ["halted", async (w) => { w.approve(); w.authority.halt("x"); w.gate.sync(w.authority.feed()); return w.pay(); }, ["halted"], false],
    ["post-dated", async (w) => { w.approve({ amount: 5 }, { notBefore: w.s.now + 10 }); w.s.now += 9; return w.pay(); }, ["not_yet_valid"], false],
    ["expired to the millisecond", async (w) => { w.approve({ amount: 5 }, { ttlMs: 1000 }); w.s.now += 1000; return w.pay(); }, ["expired"], true],
    ["policy changed", async (w) => { w.approve(); w.authority.setPolicy({ ...w.policy, version: "2" }); w.gate.sync(w.authority.feed()); return w.pay(); }, ["policy_changed"], true],
    ["new information", async (w) => { w.approve(); w.gate.context("r", { kind: "source", uri: "u", sha256: "0", via: "v" }); return w.pay(); }, ["context_changed"], true],
    ["approved for another run", async (w) => { w.gate.context("r2", { kind: "model", model: "m" }); w.approve(); return w.pay({ amount: 5 }, { run: "r2" }); }, ["context_changed"], true],
    ["fact changed", async (w) => { w.approve(); w.s.payee = "V2"; return w.pay(); }, ["condition_changed"], true],
    ["authority silent", async (w) => { w.approve({ amount: 5 }, { ttlMs: 600_000 }); w.s.now += 60_001; return w.pay(); }, ["authority_stale"], false],
    ["model not recorded", async (w) => { w.gate.context("r3", { kind: "source", uri: "u", sha256: "0", via: "v" }); w.approve({ amount: 5 }, { context: { run: "r3", revision: w.gate.revision("r3")! } }); return w.pay({ amount: 5 }, { run: "r3" }); }, ["missing_model"], false],
    ["tool not in the policy", (w) => w.gate.execute({ run: "r", agent: "a", tool: "rm", args: {} }), ["unknown_tool"], false],
    ["inherited property as tool", (w) => w.gate.execute({ run: "r", agent: "a", tool: "constructor", args: {} }), ["unknown_tool"], false],
    ["arguments that cannot be recorded", (w) => { w.approve(); return w.pay({ amount: NaN }); }, ["malformed_request", "condition_unobservable"], false],
  ];
  for (const [name, go, want, again] of cases)
    test(`refuses: ${name}`, async () => {
      const w = world();
      const before = () => w.s.ran.length;
      const r = await go(w);
      expect(r.reasons).toEqual(want as never);
      expect(r.allowed).toBe(false);
      expect(r.reauthorize).toBe(again);
      expect(before()).toBe(["replayed approval", "reused operation id"].includes(name) ? 1 : 0);
      // Refusals are evidence too, and both the reason and the absence of an effect must check out.
      expect((await verifyBundle(w.bundle(), { trust, effects: w.effects() })).findings).toEqual([]);
    });

  test("boundaries: the last valid millisecond and the exact freshness limit are allowed", async () => {
    const w = world();
    w.approve({ amount: 5 }, { ttlMs: 60_001 });
    w.s.now += 60_000;
    expect((await w.pay()).allowed).toBe(true);
    expect(await codes(w.bundle())).toEqual([]);
  });

  test("a run without a permit rule is recorded, and a halt still stops it", async () => {
    const w = world();
    const look = () => w.gate.execute({ run: "r", agent: "a", tool: "look", args: {} });
    const before = w.gate.revision("r");
    expect((await look()).allowed).toBe(true);
    expect(w.gate.revision("r")).not.toBe(before); // the gate itself recorded what was read
    w.authority.halt("x"); w.gate.sync(w.authority.feed());
    expect((await look()).reasons).toEqual(["halted"]);
    w.authority.resume("ok"); w.gate.sync(w.authority.feed());
    expect((await look()).allowed).toBe(true);
    expect(await codes(w.bundle())).toEqual([]);
  });

  test("changing the arguments while the gate is reading facts changes nothing", async () => {
    const args = { amount: 5 };
    const w = world({ tool: { observe: async () => { args.amount = 999; await Bun.sleep(1); return { payee: "V1" }; } } });
    w.approve();
    expect((await w.pay(args)).allowed).toBe(true);
    expect(w.s.ran[0]!.args).toEqual({ amount: 5 });
  });

  test("a stop that lands while facts are being read is honoured", async () => {
    let w!: ReturnType<typeof world>;
    w = world({ tool: { observe: async () => { await Bun.sleep(1); w.authority.halt("now"); w.gate.sync(w.authority.feed()); return { payee: "V1" }; } } });
    w.approve();
    expect((await w.pay()).reasons).toEqual(["halted"]);
    expect(w.s.ran).toEqual([]);
  });

  test("50 parallel requests on one approval: one runs", async () => {
    const w = world({ tool: { observe: async () => { await Bun.sleep(Math.random() * 3); return { payee: "V1" }; } } });
    w.approve();
    const rs = await Promise.all(Array.from({ length: 50 }, () => w.pay()));
    expect(rs.filter((r) => r.allowed)).toHaveLength(1);
    expect(w.s.ran).toHaveLength(1);
    expect(await codes(w.bundle(), { effects: w.effects() })).toEqual([]);
  });

  test("facts that cannot be read, or an unreadable tool reply, never become a pass or a false claim", async () => {
    const w = world({ tool: { observe: () => { throw new Error("down"); } } });
    w.approve();
    expect((await w.pay()).reasons).toEqual(["condition_unobservable"]);
    const u = world({ tool: { run: () => { throw new Error("timeout"); } } });
    u.approve();
    expect(await u.pay()).toMatchObject({ allowed: true, outcome: "error", error: "timeout" });
    expect((await u.pay()).reasons).toEqual(["permit_used"]); // it may have happened: a human decides
    for (const [confirm, want] of [[() => true, "confirmed"], [() => false, "unconfirmed"], [() => { throw new Error("x"); }, "unconfirmed"]] as const) {
      const c = world({ tool: { confirm } });
      c.approve();
      expect((await c.pay()).outcome).toBe(want);
    }
  });

  test("the authority refuses approvals the policy would not honour", () => {
    const w = world();
    const base = { audience: "g1", tool: "pay", args: {}, ttlMs: 1000, conditions: { payee: "V1" }, context: { run: "r", revision: "x" } };
    for (const bad of [{ ttlMs: 600_001 }, { ttlMs: 0 }, { ttlMs: 1.5 }, { conditions: {} }, { context: null }, { tool: "look" }, { tool: "toString" }, { maxUses: 0 }, { notBefore: 0 }, { notBefore: w.s.now + 1000 }])
      expect(() => w.authority.approve({ ...base, ...bad })).toThrow();
    expect(() => w.authority.revoke("none", "x")).toThrow();
    expect(() => new Authority(G)).toThrow();
    expect(() => w.authority.setPolicy({ ...w.policy, tools: { pay: { permit: true } } })).toThrow("must expire");
  });

  test("permitStatus finds stale approvals before anyone uses them", async () => {
    const w = world();
    const id = w.approve();
    expect(w.gate.permitStatus()).toEqual([{ id, tool: "pay", expires_in_ms: 60_000, usable: true, reasons: [] }]);
    w.gate.context("r", { kind: "source", uri: "u", sha256: "0", via: "v" });
    w.s.now += 60_001;
    expect(w.gate.permitStatus()[0]).toMatchObject({ usable: false, expires_in_ms: 0, reasons: ["authority_stale", "expired", "context_changed"] });
  });
});

describe("authority feed", () => {
  test("a withheld, reordered, forged or rewritten event is refused", () => {
    const w = world();
    const id = w.approve();
    w.authority.revoke(id, "x"); w.authority.heartbeat();
    const feed = w.authority.feed();
    expect(() => w.gate.sync([feed.at(-1)!])).toThrow("gap");
    const other = new Authority(H, { now: () => w.s.now });
    other.setPolicy({ ...w.policy, version: "evil" });
    expect(() => w.gate.sync(other.feed())).toThrow("rewritten");
    expect(() => w.gate.sync([seal(AUTHORITY_TYPE, { type: "heartbeat", seq: 2, prev: "x", at: 1 }, { ...G, role: "authority" })])).toThrow("gate key where a authority key");
    expect(() => w.gate.sync([{ ...feed[2]!, payloadType: LEDGER_TYPE }])).toThrow();
    expect(w.gate.sync(feed)).toBe(2);
    expect(w.gate.sync(feed)).toBe(0);
  });
  test("one key cannot hold both roles", () => expect(() => makeTrust([H, { ...H, role: "gate" }])).toThrow("one role"));
  test("an event dated in the future buys no extra freshness", async () => {
    const w = world();
    const t = w.s.now;
    w.s.now = t + 1_000_000; w.authority.heartbeat(); w.s.now = t;
    w.gate.sync(w.authority.feed());
    expect(w.gate.authorityAgeMs).toBe(0);
    w.s.now += 60_001; expect(w.gate.authorityAgeMs).toBe(60_001);
    expect((await w.pay()).reasons).toEqual(["authority_stale", "missing_permit"]);
    expect(await codes(w.bundle())).toEqual([]);
  });
  test("the authority log survives a restart and notices edits", () => {
    const path = tmp();
    const a = new Authority(H, { path });
    a.setPolicy(world().policy);
    const { id } = a.approve({ audience: "g1", tool: "pay", args: {}, ttlMs: 1000, conditions: { payee: "V1" }, context: { run: "r", revision: "x" } });
    const b = new Authority(H, { path });
    b.revoke(id, "x");
    expect(b.feed()).toHaveLength(3);
    writeFileSync(path, readFileSync(path, "utf8").split("\n").slice(1).join("\n"));
    expect(() => new Authority(H, { path })).toThrow("broken");
  });
});

describe("history on disk", () => {
  test("a restart forgets nothing: spent approvals, stops, context and operation ids", async () => {
    const path = tmp(), w = world({ path });
    w.approve({ amount: 5 }, { maxUses: 2 });
    await w.pay({ amount: 5 }, { operation: "o1" });
    const g2 = w.open();
    expect(g2.revision("r")).toBe(w.gate.revision("r"));
    expect((await g2.execute({ run: "r", agent: "a", tool: "pay", args: { amount: 5 }, operation: "o1" })).reasons).toEqual(["duplicate_operation"]);
    expect((await g2.execute({ run: "r", agent: "a", tool: "pay", args: { amount: 5 } })).allowed).toBe(true);
    expect((await g2.execute({ run: "r", agent: "a", tool: "pay", args: { amount: 5 } })).reasons).toEqual(["permit_used"]);
    w.authority.halt("x"); g2.sync(w.authority.feed());
    expect(w.open().halted).toBe(true);
  });
  test("crash between decision and outcome: the approval stays spent and the operation is flagged", async () => {
    const path = tmp();
    const w = world({ path, tool: { run: () => new Promise(() => {}) } });
    w.approve();
    void w.pay({ amount: 5 }, { operation: "o1" });
    await Bun.sleep(5);
    const g2 = w.open();
    expect(g2.unresolved()).toEqual([{ operation: "o1", tool: "pay" }]);
    expect((await g2.execute({ run: "r", agent: "a", tool: "pay", args: { amount: 5 } })).reasons).toEqual(["permit_used"]);
    const v = await verifyBundle(exportBundle(g2, G, trust), { trust });
    expect(v.verdict).toBe("verified");
    expect(v.notes.join()).toContain("o1 (pay) was allowed but has no outcome");
  });
  test("a line cut at any byte is discarded and recorded, never fatal", async () => {
    const path = tmp(), w = world({ path });
    const whole = readFileSync(path);
    w.gate.event("t", "x", { a: 1 });
    const longer = readFileSync(path);
    for (let cut = whole.length + 1; cut < longer.length; cut += 37) {
      writeFileSync(path, longer.subarray(0, cut));
      const g = w.open();
      expect(g.ledger.entries.at(-1)!.entry).toMatchObject({ type: "recovery", body: { torn_bytes: cut - whole.length } });
      expect(await codes(exportBundle(g, G, trust))).toEqual([]);
    }
  });
  test("two gates on one ledger: the second write fails closed and its tool does not run", async () => {
    const path = tmp(), w = world({ path });
    w.approve();
    const g2 = w.open();
    expect((await w.pay()).allowed).toBe(true);
    expect(g2.execute({ run: "r", agent: "a", tool: "pay", args: { amount: 5 } })).rejects.toThrow("another process");
    await Bun.sleep(5);
    expect(w.s.ran).toHaveLength(1);
  });
  test("if the decision cannot be written, the tool does not run", async () => {
    const path = tmp(), w = world({ path });
    w.approve();
    appendFileSync(path, "junk\n");
    expect(w.pay()).rejects.toThrow();
    await Bun.sleep(5);
    expect(w.s.ran).toEqual([]);
    expect(() => w.open()).toThrow();
  });
  test("setting the clock back does not revive an expired approval", async () => {
    const w = world();
    w.approve({ amount: 5 }, { ttlMs: 1000 });
    w.s.now += 2000; await w.pay();
    w.s.now -= 1900;
    expect((await w.pay()).reasons).toEqual(["expired"]);
  });
  test("a ledger needs a gate key", () => expect(() => new Ledger(H)).toThrow());
});

/** A dishonest gate holding its real key: each edit keeps signatures and chain valid. */
const LIES: [string, (w: ReturnType<typeof world>) => Promise<unknown>, (e: Entry<any>[]) => Entry<any>[] | void, string][] = [
  ["claims a refused action was allowed", async (w) => w.pay(), (e) => { Object.assign(e.find((x) => x.type === "decision")!.body, { verdict: "allow", reasons: [] }); }, "unauthorized"],
  ["hides why it refused", async (w) => w.pay(), (e) => { e.find((x) => x.type === "decision")!.body.reasons = ["halted"]; }, "decision"],
  ["refuses valid work", async (w) => { w.approve(); await w.pay(); }, (e) => { Object.assign(e.find((x) => x.type === "decision")!.body, { verdict: "deny", reasons: ["expired"] }); return e.filter((x) => x.type !== "outcome"); }, "decision"],
  ["drops a revocation", async (w) => { const id = w.approve(); w.authority.revoke(id, "x"); w.authority.heartbeat(); w.gate.sync(w.authority.feed()); }, (e) => e.filter((x) => x.type !== "authority" || !Buffer.from(x.body.envelope.payload, "base64").toString().includes('"revoke"')), "authority"],
  ["backdates past an expiry", async (w) => { w.approve({ amount: 5 }, { ttlMs: 1000 }); w.s.now += 5000; await w.pay(); }, (e) => { const d = e.find((x) => x.type === "decision")!; d.at = 999_999; Object.assign(d.body, { verdict: "allow", reasons: [] }); }, "clock"],
  ["changes what the approval covered", async (w) => { w.approve(); await w.pay(); }, (e) => { e.find((x) => x.type === "decision")!.body.args_sha256 = digestOf({ amount: 500 }); }, "unauthorized"],
  ["invents a context revision", async (w) => { w.gate.context("r", { kind: "source", uri: "u", sha256: "0", via: "v" }); }, (e) => { e.at(-1)!.body.revision = "f".repeat(64); }, "context"],
  ["names a model that was not acting", async (w) => { w.approve(); await w.pay(); }, (e) => { e.find((x) => x.type === "decision")!.body.model = "better-model"; }, "decision"],
  ["records an outcome twice", async (w) => { w.approve(); await w.pay(); }, (e) => [...e, structuredClone(e.at(-1)!)], "outcome"],
  ["adds an unknown record", async () => {}, (e) => [...e, { v: 1, seq: 0, prev: "", at: 2e6, type: "note", body: {} }], "entry"],
];

/** An authority that signs whatever it is told, to test what the gate and verifier do without Authority's own checks. */
function raw(w: ReturnType<typeof world>) {
  const envs = w.authority.feed();
  const add = (body: Record<string, unknown>, over: Record<string, unknown> = {}, signer = H) => {
    const last = unseal<any>(envs.at(-1)!, AUTHORITY_TYPE, "authority", trust);
    const env = seal(AUTHORITY_TYPE, { ...body, seq: last.payload.seq + 1, prev: last.hash, at: w.s.now, ...over }, signer);
    envs.push(env);
    return env;
  };
  const permit = (o: Record<string, unknown> = {}) => ({
    id: "p1", audience: "g1", tool: "pay", args: { amount: 5 }, args_sha256: digestOf({ amount: 5 }), not_before: w.s.now, expires_at: w.s.now + 60_000, max_uses: 1,
    policy_sha256: digestOf(w.policy), context: { run: "r", revision: w.gate.revision("r") }, conditions: { payee: "V1" }, ...o,
  });
  return { envs, add, permit };
}

describe("signed but wrong: neither side leans on the authority behaving", () => {
  for (const [name, over, want] of [
    ["lasts too long", { expires_at: 1_000_000 + 600_001 }, "ttl_exceeds_policy"],
    ["names no context", { context: null }, "context_unbound"],
    ["leaves out a required fact", { conditions: {} }, "condition_missing"],
  ] as const)
    test(`a permit that ${name} is refused, and the verifier agrees`, async () => {
      const w = world(), a = raw(w);
      a.add({ type: "permit", permit: a.permit(over) });
      w.gate.sync(a.envs);
      expect((await w.pay()).reasons).toEqual([want]);
      expect(await codes(w.bundle())).toEqual([]);
    });

  test("the gate refuses a wrong number, a wrong link, a wrong digest and a reissued id, each alone", () => {
    for (const over of [{ seq: 7 }, { prev: "0".repeat(64) }, { at: 1 }]) {
      const w = world(), a = raw(w);
      a.add({ type: "heartbeat" }, over);
      expect(() => w.gate.sync(a.envs)).toThrow("gap");
    }
    const w = world(), a = raw(w);
    a.add({ type: "permit", permit: a.permit({ args_sha256: digestOf({ amount: 6 }) }) });
    expect(() => w.gate.sync(a.envs)).toThrow("invalid permit");
    const x = world(), b = raw(x);
    b.add({ type: "permit", permit: b.permit() }); b.add({ type: "permit", permit: b.permit() });
    expect(() => x.gate.sync(b.envs)).toThrow("invalid permit");
  });

  test("the verifier refuses the same, plus a gate that approves for itself", async () => {
    const inject = async (body: (a: ReturnType<typeof raw>) => Record<string, unknown>, over = {}, signer = H, twice = false) => {
      const w = world(), a = raw(w);
      const envs = [a.add(body(a), over, signer), ...(twice ? [a.add(body(a))] : [])];
      return codes(rewrite(w.bundle(), (e) => [...e, ...envs.map((envelope) => ({ v: 1 as const, seq: 0, prev: "", at: w.s.now, type: "authority", body: { envelope } }))]));
    };
    const beat = () => ({ type: "heartbeat" });
    expect(await inject(beat)).toEqual([]);
    for (const over of [{ seq: 7 }, { prev: "0".repeat(64) }, { at: 1 }]) expect(await inject(beat, over)).toEqual(["authority"]);
    expect(await inject((a) => ({ type: "permit", permit: a.permit() }))).toEqual([]);
    expect(await inject((a) => ({ type: "permit", permit: a.permit() }), {}, H, true)).toEqual(["authority"]);
    expect(await inject((a) => ({ type: "permit", permit: a.permit({ args_sha256: "0" }) }))).toEqual(["authority"]);
    expect(await inject((a) => ({ type: "permit", permit: a.permit() }), {}, G)).toEqual(["authority"]);
  });

  test("each link in the history is checked on its own", async () => {
    const w = world();
    w.approve(); await w.pay();
    const b = w.bundle(), at = (n: number, o: object) => (e: Entry<any>) => { if (e.seq === n) Object.assign(e, o); };
    expect(await codes(rewrite(b, () => {}, at(2, { seq: 9 })))).toEqual(["chain"]);
    expect(await codes(rewrite(b, () => {}, at(2, { prev: "0".repeat(64) })))).toEqual(["chain"]);
    expect(await codes(rewrite(b, () => {}, at(2, { v: 2 })))).toEqual(["chain"]);
    const { entries, hash } = w.gate.ledger.head;
    expect(await codes(resign(b, { entries: entries + 1, hash }))).toEqual(["head"]);
    expect(await codes(resign(b, { entries, hash: "0".repeat(64) }))).toEqual(["head"]);
    expect(await codes(rewrite(b, (e) => { e.at(-1)!.body.input_sha256 = "0"; }))).toEqual(["outcome"]);
    expect(await codes(rewrite(b, (e) => { e.at(-2)!.body.context = "0"; }))).toEqual(["decision"]);
    expect(await codes(rewrite(b, (e) => { e.at(-2)!.body.policy_sha256 = "0"; }))).toEqual(["decision"]);
    const G2 = generateKey("gate", "g2").signer, two = makeTrust([H, G, G2]);
    expect(await codes(rewrite(b, () => {}, undefined, () => G2), { trust: two })).toContain("entry");
  });

  test("a signature over a loose encoding, a loose signature and a wrong key id are refused by both readers", async () => {
    const w = world(), b = w.bundle();
    const text = Buffer.from(b.manifest.payload, "base64").toString().replace("{", "{ "), type = MANIFEST_TYPE;
    const loose = { payloadType: type, payload: Buffer.from(text).toString("base64"), signatures: [{ keyid: G.keyid, sig: G.sign(Buffer.from(`DSSEv1 ${type.length} ${type} ${Buffer.byteLength(text)} ${text}`)).toString("base64") }] };
    expect(() => unseal(loose, type, "gate", trust)).toThrow("canonical");
    expect(await codes({ ...b, manifest: loose })).toEqual(["manifest"]);
    const sig = b.manifest.signatures[0]!.sig, A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const bent = sig.slice(0, 85) + A[A.indexOf(sig[85]!) + 1] + "=="; // decodes to the same 64 bytes
    expect(Buffer.from(bent, "base64")).toEqual(Buffer.from(sig, "base64"));
    expect(await codes({ ...b, manifest: { ...b.manifest, signatures: [{ keyid: G.keyid, sig: bent }] } })).toEqual(["manifest"]);
    const wrong = { version: 1 as const, keys: [H, { ...G, keyid: "0".repeat(64) }] };
    expect(() => makeTrust(wrong.keys)).toThrow("does not match");
    expect(await codes(b, { trust: wrong })).toEqual(["trust"]);
  });

  test("a ledger file with one wrong link does not open", () => {
    const path = tmp(), w = world({ path });
    const last = seal(LEDGER_TYPE, { v: 1, seq: w.gate.ledger.head.entries, prev: "0".repeat(64), at: w.s.now, type: "event", body: {} }, G);
    appendFileSync(path, JSON.stringify(last) + "\n");
    expect(() => w.open()).toThrow("chain is broken");
  });

  test("with several approvals outstanding, the one that fits is found", async () => {
    const w = world();
    const a = w.approve({ amount: 5 }), b = w.approve({ amount: 6 });
    expect(await w.pay({ amount: 5 })).toMatchObject({ allowed: true, permit: a });
    expect(await w.pay({ amount: 6 })).toMatchObject({ allowed: true, permit: b });
  });
});

describe("independent verification", () => {
  for (const [name, setup, lie, want] of LIES)
    test(`catches a gate that ${name}`, async () => {
      const w = world();
      await setup(w);
      const honest = w.bundle();
      expect(await codes(honest)).toEqual([]);
      expect(await codes(rewrite(honest, () => {}))).toEqual([]); // the rewriting itself is not what gets caught
      expect(await codes(rewrite(honest, lie))).toContain(want);
    });

  test("a gate that rewrites or cuts its history is caught by a head noted earlier", async () => {
    const w = world();
    await w.pay();
    const expectHead = w.gate.ledger.head;
    await w.pay();
    expect(await codes(w.bundle(), { expectHead })).toEqual([]);
    expect(await codes(rewrite(w.bundle(), (e) => e.slice(0, -2)))).toEqual([]); // invisible without the head
    expect(await codes(rewrite(w.bundle(), (e) => e.slice(0, -2)), { expectHead })).toEqual(["head"]);
    expect(await codes(rewrite(w.bundle(), (e) => { e[2]!.body.agent = "b"; }), { expectHead })).toEqual(["head"]);
  });

  test("destination records expose actions that went round the gate, doubled, changed or never happened", async () => {
    const w = world({ tool: { confirm: () => true } });
    w.approve();
    await w.pay();
    const b = w.bundle(), [e] = w.effects() as [Effect];
    expect(await codes(b, { effects: [e] })).toEqual([]);
    expect(await codes(b, { effects: [e, { ...e, operation: null }] })).toEqual(["bypass"]);
    expect(await codes(b, { effects: [e, e] })).toEqual(["effect"]);
    expect(await codes(b, { effects: [{ ...e, args_sha256: "0" }] })).toEqual(["effect"]);
    expect(await codes(b, { effects: [{ ...e, operation: "zz" }] })).toEqual(["bypass", "missing_effect"]);
  });

  test("bundle keys alone never give 'verified', and a stranger's bundle fails against pinned keys", async () => {
    const w = world();
    expect((await verifyBundle(w.bundle())).verdict).toBe("unpinned");
    const other = makeTrust([generateKey("authority", "human").signer, generateKey("gate", "g1").signer]);
    expect(await codes(w.bundle(), { trust: other })).toEqual(["manifest"]);
  });

  test("files: missing, extra and unrecorded", async () => {
    const sbom = sbomFromLockfile('{"packages":{"a":["a@1.0.0","",{},"sha512-AAAA"],}}', { name: "x", version: "1" });
    const w = world();
    recordSbom(w.gate, sbom);
    const b = w.bundle({ sbom });
    expect((await verifyBundle(b, { trust })).sbom).toEqual({ format: "CycloneDX 1.6", components: 1 });
    const { "sbom.json": _, ...rest } = b.files;
    expect(await codes({ ...b, files: rest })).toContain("file");
    expect(await codes(resign({ ...b, files: rest }))).toEqual(["sbom"]);
    expect(await codes({ ...b, files: { ...b.files, "x.txt": "" } })).toEqual(["file"]);
    expect(await codes(resign({ ...b, files: { ...b.files, "sbom.json": sbom + " " } }))).toEqual(["sbom"]);
    expect(await codes(world().bundle({ sbom }))).toEqual(["sbom"]);
  });

  test("fuzz: any single-character change to a bundle is rejected, and nothing makes the verifier throw", async () => {
    const w = world();
    w.approve(); await w.pay(); await w.pay();
    const text = JSON.stringify(w.bundle());
    let seed = 11, survived = 0;
    const r = (k: number) => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) % k;
    for (let i = 0; i < 600; i++) {
      const at = r(text.length), c = String.fromCharCode(33 + r(90));
      if (text[at] === c) continue;
      let b: unknown;
      try { b = JSON.parse(text.slice(0, at) + c + text.slice(at + 1)); } catch { continue; }
      survived++;
      const v = await verifyBundle(b, { trust });
      if (v.verdict !== "failed") throw new Error(`accepted a change at ${at}: ${text.slice(at - 20, at + 20)} -> ${c}`);
    }
    expect(survived).toBeGreaterThan(400);
    for (const junk of [null, 1, "", [], {}, { format: "arch-evidence/1" }, { format: "arch-evidence/1", files: {} }, { format: "arch-evidence/1", files: { "ledger.jsonl": "{}" }, manifest: 3 }])
      expect((await verifyBundle(junk, { trust })).verdict).toBe("failed");
  }, 60_000); // hundreds of full verifications: well over the 5 s default on a busy machine
});

describe("differential: gate, TypeScript verifier and Python verifier", () => {
  const uv = Bun.which("uv");
  test.if(!!uv)("same verdict and findings on random honest and dishonest histories", async () => {
    let seed = 5;
    const r = (k: number) => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) % k;
    const files: string[] = [], want: { verdict: string; codes: string[]; allowed: number }[] = [];
    let leaked = 0;
    for (let i = 0; i < 60; i++) {
      const w = world();
      const ids: string[] = [];
      for (let k = 0; k < 14; k++) {
        const args = { amount: r(3), rate: [0.1, 1e-7, 1e21, 123456789.125, -0][r(5)]!, "é\u{1f600}": "\u2028\u007f\t" };
        const op = r(9);
        if (op <= 1) ids.push(w.approve(args, { ttlMs: 1 + r(60_000), maxUses: 1 + r(2) }));
        else if (op === 2) w.s.now += r(40_000);
        else if (op === 3 && ids.length) { w.authority.revoke(ids[r(ids.length)]!, "x"); w.gate.sync(w.authority.feed()); }
        else if (op === 4) { r(2) ? w.authority.halt("x") : w.authority.resume("y"); w.gate.sync(w.authority.feed()); }
        else if (op === 5) w.gate.context("r", { kind: "source", uri: "u", sha256: String(r(99)), via: "v" });
        else if (op === 6) { w.authority.heartbeat(); w.gate.sync(w.authority.feed()); w.s.payee = r(3) ? "V1" : "V2"; }
        else await w.pay(args, r(2) && ids.length ? { permit: ids[r(ids.length)] } : {});
      }
      let b = w.bundle({ effects: w.effects() });
      if (i % 2) b = rewrite(b, (e) => { // flip, drop or re-date one record
        const j = r(e.length), x = e[j]!;
        if (r(3) === 0) return e.filter((_, k) => k !== j);
        if (x.type === "decision") { const d = x.body.verdict === "deny"; x.body.verdict = d ? "allow" : "deny"; x.body.reasons = d ? [] : ["revoked"]; } else x.at += r(2) ? 1 : -1;
      });
      const v = await verifyBundle(b, { trust });
      if (!(i % 2)) { expect(v.findings).toEqual([]); if (v.operations.filter((o) => o.verdict === "allow").length !== w.s.ran.length) leaked++; }
      const f = join(dir, `d${i}.json`);
      writeFileSync(f, JSON.stringify(b));
      files.push(f);
      want.push({ verdict: v.verdict, codes: [...new Set(v.findings.map((x) => x.code))].sort(), allowed: v.operations.filter((o) => o.verdict === "allow").length });
    }
    expect(leaked).toBe(0);
    writeFileSync(join(dir, "trust.json"), JSON.stringify(trust));
    const py = Bun.spawnSync([uv!, "run", "-q", new URL("../verifiers/verify_bundle.py", import.meta.url).pathname, "--json", "--trust", join(dir, "trust.json"), ...files]);
    const got = py.stdout.toString().trim().split("\n").map((l) => JSON.parse(l));
    expect(got.map((g) => ({ verdict: g.verdict, codes: [...new Set(g.findings.map((x: any) => x.code))].sort(), allowed: g.allowed }))).toEqual(want);
    expect(want.filter((x) => x.verdict === "failed").length).toBeGreaterThan(15);
  }, 120_000);

  test("benchmark: no leak and no valid work blocked, and every cause is exercised alone", async () => {
    const b = await benchAssurance(600, 3);
    expect(b.arms.gate).toMatchObject({ leaked: 0, blocked: 0 });
    expect(b.arms.gate.must_allow).toBeGreaterThan(200);
    for (const c of ["replayed", "args", "fact", "context", "policy", "silence"]) expect(b.by_cause[c]!.recheck_time).toBeGreaterThan(0);
  });
});

describe("canonical JSON", () => {
  test("sorted, exact and strict", () => {
    expect(canon({ b: [1, -0, 1e21, 1e-7], a: "é\n" })).toBe('{"a":"é\\n","b":[1,0,1e+21,1e-7]}');
    for (const bad of [undefined, NaN, Infinity, 1n, new Date(), "\ud800", { a: undefined }, [,], () => 1, new Map()]) expect(() => canon(bad)).toThrow();
    let deep: unknown = 1;
    for (let i = 0; i < 100; i++) deep = [deep];
    expect(() => canon(deep)).toThrow("deeply");
  });
});

describe("incidents and reports", () => {
  test("an incident lists sources, approval, decision and other work that saw the same source", async () => {
    const w = world();
    await w.gate.execute({ run: "r", agent: "a", tool: "look", args: {} });
    w.approve();
    const r = await w.pay();
    await w.gate.execute({ run: "r2", agent: "b", tool: "look", args: {} });
    const other = await w.gate.execute({ run: "r2", agent: "b", tool: "look", args: {} });
    const v = await verifyBundle(w.bundle(), { trust });
    const i = reconstruct(v, r.operation);
    expect(i.sources.map((s) => s.uri)).toEqual(["doc:1"]);
    expect(i.steps.map((s) => s.what).join("\n")).toMatch(/policy p v1[^]*driven by m[^]*read doc:1[^]*human approved pay[^]*Allowed pay[^]*Outcome: completed/);
    expect(i.also_exposed.map((x) => x.operation)).toEqual([other.operation]);
    expect(() => reconstruct(v, "none")).toThrow();
    const dup = await w.pay({ amount: 5 }, { operation: r.operation });
    const v2 = await verifyBundle(w.bundle(), { trust });
    expect(dup.allowed).toBe(false);
    expect(reconstruct(v2, r.operation).operation.verdict).toBe("allow");
    expect(reconstruct(v2, v2.operations.at(-1)!.seq).operation).toMatchObject({ operation: r.operation, verdict: "deny" });
  });
  test("text from an agent cannot break out of a report", async () => {
    const w = world();
    await w.pay({ x: "</td><script>alert(1)</script> | [a](javascript:b)\n# hi" });
    const v = await verifyBundle(w.bundle(), { trust });
    expect(reportHtml(v)).not.toContain("<script>");
    expect(reportMarkdown(v)).not.toMatch(/<script>|\n# hi|[^\\]\]\(/);
    expect(reportMarkdown(v)).toContain("Verified.");
    expect(reportMarkdown(await verifyBundle({}, { trust }))).toContain("Do not rely on it");
  });
  test("credentials in refused arguments are not copied into the evidence", async () => {
    const w = world();
    const key = "sk-ant-api03-" + "a1B2".repeat(20);
    await w.pay({ note: key });
    expect(Buffer.from(JSON.parse(w.gate.ledger.text().trim().split("\n").at(-1)!).payload, "base64").toString()).not.toContain(key);
  });
});

test("the web app's verifier is the same file, byte for byte", () => {
  for (const f of ["verify.ts", "reasons.ts", "report.ts"])
    expect(readFileSync(new URL(`../web/lib/assurance/${f}`, import.meta.url), "utf8")).toBe(readFileSync(new URL(`../src/assurance/${f}`, import.meta.url), "utf8"));
});

describe("adapters", () => {
  test("Claude Code: contents are hashed, retrieval is named", () => {
    const e = fromClaudeCode(JSON.stringify({ hook_event_name: "PostToolUse", session_id: "s", tool_name: "WebFetch", tool_input: { url: "https://x.test/" }, tool_response: "secret page" }));
    expect(e).toMatchObject({ source: "claude-code", kind: "PostToolUse", run: "s", data: { retrieved: { uri: "https://x.test/", sha256: sha256("secret page") } } });
    expect(JSON.stringify(e)).not.toContain("secret page");
  });
  test("GitHub Actions: named variables only", () => {
    const e = fromGitHubActions({ GITHUB_ACTIONS: "true", GITHUB_RUN_ID: "9", GITHUB_SHA: "abc", GITHUB_TOKEN: "ghs_secret" }, [{ name: "a", sha256: "0" }], { tests: "pass" });
    expect(e).toMatchObject({ run: "gha/9/1", data: { commit: "abc", results: { tests: "pass" } } });
    expect(JSON.stringify(e)).not.toContain("ghs_secret");
    expect(() => fromGitHubActions({})).toThrow();
  });
  test("SBOM: both lockfile formats, commas inside strings, and rejection of other JSON", () => {
    const bun = sbomFromLockfile('{"packages":{"a":["@s/a@1.0.0","",{"d":",]"},"sha512-AAAA"],"w":["w@workspace:x"],},}', { name: "x", version: "1" });
    expect(JSON.parse(bun).components).toMatchObject([{ name: "@s/a", version: "1.0.0", purl: "pkg:npm/%40s/a@1.0.0", hashes: [{ content: "000000" }] }]);
    const npm = sbomFromLockfile('{"packages":{"":{},"node_modules/a/node_modules/@s/b":{"version":"2.0.0"},"node_modules/l":{"link":true}}}', { name: "x", version: "1" });
    expect(readSbom(npm)).toEqual({ format: "CycloneDX 1.6", components: 1 });
    expect(readSbom('{"spdxVersion":"SPDX-2.3","packages":[1,2]}')).toEqual({ format: "SPDX-2.3", components: 2 });
    expect(() => readSbom("{}")).toThrow();
    const own = sbomFromLockfile(readFileSync(new URL("../bun.lock", import.meta.url), "utf8"), { name: "x", version: "1" });
    expect(readSbom(own).components).toBeGreaterThan(20);
  });
});

describe("services", () => {
  const listen = async (s: ReturnType<typeof gateServer>) => { await new Promise<void>((ok) => s.listen(0, "127.0.0.1", ok)); return `http://127.0.0.1:${(s.address() as { port: number }).port}`; };
  test("gate: tokens are separate, bad input is refused, approvals count only when signed", async () => {
    const w = world();
    const A = "agent-token-000000", B = "audit-token-000000";
    expect(() => gateServer(w.gate, { agentToken: A, auditorToken: A, bundle: () => w.bundle() })).toThrow();
    const s = gateServer(w.gate, { agentToken: A, auditorToken: B, bundle: () => w.bundle() }), url = await listen(s);
    const hit = async (p: string, token?: string, body?: unknown) => { const r = await fetch(url + p, { ...(body === undefined ? {} : { method: "POST", body: typeof body === "string" ? body : JSON.stringify(body) }), headers: token ? { authorization: `Bearer ${token}` } : {} }); return [r.status, await r.json()] as [number, any]; };
    const ask = { run: "r", agent: "a", tool: "pay", args: { amount: 5 } };
    expect((await hit("/v1/execute", undefined, ask))[0]).toBe(401);
    expect((await hit("/v1/execute", B, ask))[0]).toBe(401);
    expect((await hit("/v1/bundle", A))[0]).toBe(401);
    expect((await hit("/v1/execute", A, "nope"))[0]).toBe(400);
    expect((await hit("/v1/execute", A, { ...ask, run: "" }))[0]).toBe(400);
    expect((await hit("/v1/execute", A, "x".repeat(1_100_000)))[0]).toBe(413);
    expect((await hit("/nope"))[0]).toBe(404);
    expect((await hit("/v1/authority", undefined, { events: [seal(AUTHORITY_TYPE, { type: "resume" }, generateKey("authority", "human").signer)] }))[0]).toBe(422);
    expect((await hit("/v1/execute", A, ask))[1]).toMatchObject({ allowed: false, reasons: ["missing_permit"] });
    w.approve();
    expect((await hit("/v1/execute", A, ask))[1]).toMatchObject({ allowed: true });
    expect((await hit("/v1/status", B))[1]).toMatchObject({ gate: "g1", halted: false });
    const v = verifierServer(trust), vurl = await listen(v);
    const check = async (b: unknown) => (await (await fetch(`${vurl}/v1/verify`, { method: "POST", body: JSON.stringify(b) })).json()) as any;
    const [, bundle] = await hit("/v1/bundle", B);
    expect((await check({ bundle, effects: w.effects() })).verdict).toBe("verified");
    expect((await check({ bundle, effects: [] })).verdict).toBe("verified"); // nothing confirmed, so nothing promised
    expect((await check({ bundle: {} })).verdict).toBe("failed");
    s.close(); v.close();
  });

  test("CLI: keys, approval, CI evidence, verification exit codes and reports", async () => {
    const d = mkdtempSync(join(dir, "cli-"));
    const run = (args: string[], env = {}, stdin = "") => { const p = Bun.spawnSync(["bun", new URL("../src/cli.ts", import.meta.url).pathname, "assure", ...args], { cwd: d, env: { ...process.env, ...env }, stdin: Buffer.from(stdin) }); return { code: p.exitCode, out: p.stdout.toString(), err: p.stderr.toString() }; };
    expect(run(["keygen", "--role", "authority", "--name", "boss", "--out", "."]).code).toBe(0);
    expect(run(["keygen", "--role", "gate", "--name", "ci", "--out", "."]).code).toBe(0);
    expect(run(["keygen", "--role", "gate", "--name", "ci", "--out", "."]).code).toBe(1); // never overwrites a key
    expect(run(["trust", "boss.pub.json", "ci.pub.json", "--out", "trust.json"]).code).toBe(0);
    writeFileSync(join(d, "policy.json"), JSON.stringify({ id: "p", version: "1", max_authority_age_ms: 1000, tools: { pay: { permit: true, max_ttl_ms: 60_000 } } }));
    writeFileSync(join(d, "args.json"), '{"a":1}');
    const who = ["--key", "boss.key.pem", "--name", "boss", "--log", "authority.jsonl"];
    expect(run(["policy", "policy.json", ...who]).code).toBe(0);
    const id = run(["approve", "pay", "args.json", "--audience", "ci", "--ttl", "30", ...who]).out.trim();
    expect(id).toMatch(/^[0-9a-f-]{36}$/);
    expect(run(["approve", "pay", "args.json", "--audience", "ci", "--ttl", "61", ...who]).code).toBe(1);
    expect(run(["revoke", id, "--reason", "x", ...who]).code).toBe(0);
    const lock = new URL("../bun.lock", import.meta.url).pathname;
    expect(run(["sbom", lock, "--out", "sbom.json"]).code).toBe(0);
    const env = { WARDEN_GATE_KEY: readFileSync(join(d, "ci.key.pem"), "utf8"), WARDEN_GATE_NAME: "ci", GITHUB_ACTIONS: "true", GITHUB_RUN_ID: "1", GITHUB_SHA: "abc" };
    expect(run(["ci", "--out", "b.json", "--trust", "trust.json", "--sbom", "sbom.json", "--artifact", "args.json", "--result", "tests=pass"], env)).toMatchObject({ code: 0 });
    expect(run(["verify", "b.json", "--trust", "trust.json"]).code).toBe(0);
    expect(run(["verify", "b.json"]).code).toBe(2);
    writeFileSync(join(d, "bad.json"), readFileSync(join(d, "b.json"), "utf8").replace("CycloneDX", "CycloneDY"));
    expect(run(["verify", "bad.json", "--trust", "trust.json"]).code).toBe(1);
    expect(run(["report", "b.json", "--trust", "trust.json", "--format", "html"]).out).toContain("<h1>Assurance report</h1>");
    expect(run(["verify"]).code).toBe(2);
    expect(run(["nope"]).code).toBe(2);
    const hook = ["hook", "--ledger", "h.jsonl", "--key", "ci.key.pem", "--name", "ci"];
    for (const ev of ["PreToolUse", "PostToolUse"]) expect(run(hook, {}, JSON.stringify({ hook_event_name: ev, session_id: "s", tool_name: "Read", tool_input: { file_path: "/x" }, tool_response: "y" }))).toMatchObject({ code: 0, out: "" });
    expect(run(["export", "--ledger", "h.jsonl", "--key", "ci.key.pem", "--name", "ci", "--trust", "trust.json", "--out", "h.json"]).code).toBe(0);
    expect(run(["verify", "h.json", "--trust", "trust.json"]).out).toContain("2 entries");
  }, 60_000);
});
