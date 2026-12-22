/**
 * Independent verifier for ARCH evidence bundles.
 *
 * This file imports nothing, on purpose: not the gate, not its encoder, not its signing code. It re-derives every
 * decision from the signed records and reports where the gate's own account does not follow from them. It uses only
 * WebCrypto, so the same file runs in Node, Bun and a browser. The rules are in docs/ASSURANCE.md.
 */

interface Env { payloadType?: unknown; payload?: unknown; signatures?: unknown }
export interface VerifierKey { keyid: string; role: string; name: string; public_key: string }
export interface VerifierTrust { keys: VerifierKey[] }
type Obj = Record<string, any>;

export interface Finding { code: string; detail: string; seq?: number; operation?: string }
export interface Check { id: string; label: string; ok: boolean; detail: string }
export interface Operation {
  operation: string; seq: number; at: number; run: string; agent: string; tool: string; args: unknown; verdict: "allow" | "deny"; reasons: string[];
  permit: string | null; approved_by: string | null; permit_age_ms: number | null; permit_ttl_ms: number | null; model: string | null; outcome: string | null; output_sha256: string | null;
}
export interface HistoryItem { seq: number; at: number; type: string; hash: string; body: Obj; authority?: Obj & { by: string } }
export interface Verification {
  /** verified: all checks pass against keys you supplied. unpinned: consistent, but only against the bundle's own keys. */
  verdict: "verified" | "unpinned" | "failed";
  gate: string | null;
  created_at: number | null;
  head: { entries: number; hash: string } | null;
  checks: Check[];
  findings: Finding[];
  notes: string[];
  operations: Operation[];
  history: HistoryItem[];
  sbom: { format: string; components: number } | null;
}
export interface VerifyOptions {
  /** Public keys obtained from somewhere other than the bundle. Without them the result is at best "unpinned". */
  trust?: VerifierTrust;
  /** A ledger head you saw earlier. The history must still contain it: this is what catches a gate that rewrote itself. */
  expectHead?: { entries: number; hash: string };
  /** Effects you exported from the destination yourself. Overrides effects.json in the bundle. */
  effects?: { operation: string | null; tool: string; args_sha256: string }[];
}

const ZERO = "0".repeat(64);
const utf8 = new TextEncoder();
const own = (o: Obj | null | undefined, k: string) => !!o && Object.prototype.hasOwnProperty.call(o, k);
const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);

function encode(v: any): string {
  if (Array.isArray(v)) return "[" + v.map(encode).join(",") + "]";
  if (isObj(v)) return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + encode(v[k])).join(",") + "}";
  return JSON.stringify(v);
}
async function hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === "string" ? utf8.encode(data) : data;
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as Uint8Array<ArrayBuffer>));
  return Array.from(d, (b) => b.toString(16).padStart(2, "0")).join("");
}
function unbase64(s: unknown): Uint8Array {
  if (typeof s !== "string") throw new Error("expected base64 text");
  const bin = atob(s);
  if (btoa(bin) !== s) throw new Error("base64 is not in its standard form");
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

async function openEnvelope(env: Env, type: string, role: string, keys: Map<string, VerifierKey & { raw: Uint8Array }>) {
  if (!isObj(env) || env.payloadType !== type) throw new Error("wrong envelope type");
  const sigs = env.signatures as { keyid: string; sig: string }[];
  if (!Array.isArray(sigs) || sigs.length !== 1) throw new Error("expected exactly one signature");
  const key = keys.get(sigs[0]!.keyid);
  if (!key) throw new Error("signed by a key that is not trusted");
  if (key.role !== role) throw new Error(`signed by a ${key.role} key, needs a ${role} key`);
  const body = unbase64(env.payload);
  const head = utf8.encode(`DSSEv1 ${utf8.encode(type).length} ${type} ${body.length} `);
  const msg = new Uint8Array(head.length + body.length);
  msg.set(head); msg.set(body, head.length);
  const pub = await crypto.subtle.importKey("raw", key.raw as Uint8Array<ArrayBuffer>, "Ed25519", false, ["verify"]);
  if (!(await crypto.subtle.verify("Ed25519", pub, unbase64(sigs[0]!.sig) as Uint8Array<ArrayBuffer>, msg))) throw new Error("signature does not verify");
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body);
  const payload = JSON.parse(text) as Obj;
  if (!isObj(payload) || encode(payload) !== text) throw new Error("payload is not canonical JSON");
  return { payload, hash: await hex(body), key };
}

/** Authority state as it stood at one point in the history. */
interface World {
  policy: Obj | null; policyHash: string | null; stopped: boolean; heard: number;
  permits: Map<string, { p: Obj; issued: number; by: string; revoked: boolean; uses: number }>;
  runs: Map<string, { revision: string; model: string | null }>;
  decided: Set<string>;
}

/** Why this decision should have been refused, from first principles. Empty means it was authorized. */
function grounds(w: World, d: Obj, at: number, gate: string): Set<string> {
  const r = new Set<string>();
  if (d.args_sha256 === null) r.add("malformed_request");
  if (w.decided.has(d.operation)) r.add("duplicate_operation");
  if (w.stopped) r.add("halted");
  if (!w.policy) return r.add("no_policy");
  const rule: Obj | null = own(w.policy.tools, d.tool) ? w.policy.tools[d.tool] : null;
  if (!rule || d.tool_version === null) return r.add("unknown_tool");
  const run = w.runs.get(d.run);
  if (rule.require_model && !run?.model) r.add("missing_model");
  if (rule.permit === false) return r;
  if (at - w.heard > w.policy.max_authority_age_ms) r.add("authority_stale");
  if (d.permit === null) return r.add("missing_permit");
  const g = w.permits.get(d.permit);
  if (!g) return r.add("unknown_permit");
  const { p } = g;
  if (p.audience !== gate) r.add("wrong_audience");
  if (!(p.not_before <= at)) r.add("not_yet_valid");
  if (!(at < p.expires_at)) r.add("expired");
  if (!(p.expires_at - g.issued <= rule.max_ttl_ms)) r.add("ttl_exceeds_policy");
  if (g.revoked) r.add("revoked");
  if (!(g.uses < p.max_uses)) r.add("permit_used");
  if (p.tool !== d.tool) r.add("tool_mismatch");
  if (d.args_sha256 !== null && d.args_sha256 !== p.args_sha256) r.add("args_mismatch");
  if (p.policy_sha256 !== w.policyHash) r.add("policy_changed");
  if (rule.bind_context && !p.context) r.add("context_unbound");
  if (p.context && !(p.context.run === d.run && run && run.revision === p.context.revision)) r.add("context_changed");
  for (const c of rule.conditions ?? []) if (!own(p.conditions, c)) r.add("condition_missing");
  for (const c of Object.keys(p.conditions)) {
    if (!own(d.observed, c)) r.add("condition_unobservable");
    else if (encode(d.observed[c]) !== encode(p.conditions[c])) r.add("condition_changed");
  }
  return r;
}

export async function verifyBundle(bundle: unknown, opts: VerifyOptions = {}): Promise<Verification> {
  const findings: Finding[] = [], notes: string[] = [], operations: Operation[] = [], history: HistoryItem[] = [];
  const out: Verification = { verdict: "failed", gate: null, created_at: null, head: null, checks: [], findings, notes, operations, history, sbom: null };
  const GROUPS: [string, string, string[]][] = [
    ["manifest", "Manifest is signed and every file matches it", ["format", "trust", "manifest", "file"]],
    ["chain", "History is complete, in order and signed", ["entry", "chain", "clock", "head"]],
    ["authority", "Approvals and stops come from the authority key", ["authority", "context"]],
    ["decisions", "Every decision follows from the approvals in force", ["decision", "unauthorized"]],
    ["outcomes", "Every outcome belongs to one allowed action", ["outcome"]],
    ["effects", "Destination records match the allowed actions", ["effect", "bypass", "missing_effect"]],
    ["sbom", "Software bill of materials matches its record", ["sbom"]],
  ];
  const skipped = new Map<string, string>();
  const bad = (code: string, detail: string, extra: Partial<Finding> = {}) => { findings.push({ code, detail, ...extra }); };
  const finish = (): Verification => {
    const crashed = findings.some((f) => ["format", "trust", "manifest"].includes(f.code)) && history.length === 0;
    out.checks = GROUPS.map(([id, label, codes]) => {
      const mine = findings.filter((f) => codes.includes(f.code));
      if (mine.length) return { id, label, ok: false, detail: mine[0]!.detail + (mine.length > 1 ? ` (and ${mine.length - 1} more)` : "") };
      return crashed ? { id, label, ok: false, detail: "not checked" } : { id, label, ok: true, detail: skipped.get(id) ?? "" };
    });
    out.verdict = findings.length ? "failed" : opts.trust ? "verified" : "unpinned";
    return out;
  };

  try {
    const b = bundle as Obj;
    if (!isObj(b) || b.format !== "arch-evidence/1" || !isObj(b.files) || !Object.values(b.files).every((f) => typeof f === "string")) { bad("format", "not an arch-evidence/1 bundle"); return finish(); }
    const files = b.files as Record<string, string>;

    // Keys
    const keys = new Map<string, VerifierKey & { raw: Uint8Array }>();
    try {
      const list = (opts.trust ?? JSON.parse(files["trust.json"] ?? "null"))?.keys as VerifierKey[];
      for (const k of list) {
        const raw = unbase64(k.public_key);
        if (raw.length !== 32 || (await hex(raw)) !== k.keyid) throw new Error(`key id does not match key ${k.name}`);
        if (keys.has(k.keyid)) throw new Error("a key is listed twice");
        keys.set(k.keyid, { ...k, raw });
      }
    } catch (e) { bad("trust", `trusted keys are unusable: ${(e as Error).message}`); return finish(); }
    if (!opts.trust) notes.push("Checked against the keys inside the bundle. Anyone can make a consistent bundle with their own keys: supply the keys you already trust.");

    // Manifest
    let gateKey: VerifierKey;
    let claimedHead: Obj;
    try {
      const m = await openEnvelope(b.manifest, "application/vnd.in-toto+json", "gate", keys);
      gateKey = m.key;
      const s = m.payload;
      if (s._type !== "https://in-toto.io/Statement/v1" || s.predicateType !== "https://safety.archymedes.xyz/assurance/evidence/v1") throw new Error("unexpected statement type");
      claimedHead = s.predicate.ledger;
      out.gate = gateKey.name;
      out.created_at = s.predicate.created_at;
      if (s.predicate.gate !== gateKey.name) bad("manifest", "manifest names a different gate from its key");
      const listed = new Map<string, string>((s.subject as Obj[]).map((x) => [x.name, x.digest.sha256]));
      for (const name of Object.keys(files)) if (!listed.has(name)) bad("file", `${name} is not in the signed manifest`);
      for (const [name, want] of listed) {
        if (!own(files, name)) bad("file", `${name} is listed but missing`);
        else if ((await hex(files[name]!)) !== want) bad("file", `${name} was changed after signing`);
      }
      if (!own(files, "ledger.jsonl")) { bad("file", "there is no ledger"); return finish(); }
    } catch (e) { bad("manifest", `manifest rejected: ${(e as Error).message}`); return finish(); }

    // History
    const w: World = { policy: null, policyHash: null, stopped: false, heard: -1, permits: new Map(), runs: new Map(), decided: new Set() };
    const allowed = new Map<string, Operation & { args_sha256: string }>();
    const auth = { seq: 0, prev: ZERO, at: 0 };
    let prev = ZERO, last = 0, n = 0, sbomRecord: Obj | null = null;
    let sawExpected = opts.expectHead?.entries === 0;

    for (const line of files["ledger.jsonl"]!.split("\n")) {
      if (line === "") continue;
      const seq = n;
      let e: Obj, hash: string;
      try {
        const o = await openEnvelope(JSON.parse(line), "application/vnd.archymedes.ledger.v1+json", "gate", keys);
        if (o.key.keyid !== gateKey.keyid) throw new Error("signed by a different gate");
        e = o.payload; hash = o.hash;
      } catch (err) { bad("entry", `entry ${seq}: ${(err as Error).message}`, { seq }); n++; continue; }
      if (e.v !== 1 || e.seq !== seq || e.prev !== prev) bad("chain", `entry ${seq} does not follow the one before it`, { seq });
      if (!Number.isSafeInteger(e.at) || e.at < last) bad("clock", `entry ${seq} is dated before the one before it`, { seq });
      prev = hash; last = e.at; n++;
      if (opts.expectHead && n === opts.expectHead.entries && hash === opts.expectHead.hash) sawExpected = true;
      const body = e.body as Obj;
      const item: HistoryItem = { seq, at: e.at, type: e.type, hash, body };
      history.push(item);

      if (e.type === "authority") {
        try {
          const a = await openEnvelope(body.envelope, "application/vnd.archymedes.authority.v1+json", "authority", keys);
          const ev = a.payload;
          if (ev.seq !== auth.seq || ev.prev !== auth.prev || ev.at < auth.at) throw new Error("authority events are missing or out of order");
          auth.seq++; auth.prev = a.hash; auth.at = ev.at;
          item.authority = { ...ev, by: a.key.name };
          w.heard = Math.max(w.heard, Math.min(ev.at, e.at));
          if (ev.type === "policy") { w.policy = ev.policy; w.policyHash = await hex(encode(ev.policy)); }
          else if (ev.type === "halt") w.stopped = true;
          else if (ev.type === "resume") w.stopped = false;
          else if (ev.type === "revoke") { const g = w.permits.get(ev.permit); if (g) g.revoked = true; }
          else if (ev.type === "permit") {
            if (w.permits.has(ev.permit.id)) throw new Error("a permit id was issued twice");
            if ((await hex(encode(ev.permit.args))) !== ev.permit.args_sha256) throw new Error("permit digest does not match its arguments");
            w.permits.set(ev.permit.id, { p: ev.permit, issued: ev.at, by: a.key.name, revoked: false, uses: 0 });
          } else if (ev.type !== "heartbeat") throw new Error("unknown authority event");
        } catch (err) { bad("authority", `entry ${seq}: ${(err as Error).message}`, { seq }); }
      } else if (e.type === "context") {
        const before = w.runs.get(body.run);
        const want = await hex(encode({ parent: before?.revision ?? ZERO, change: body.change }));
        if (want !== body.revision) bad("context", `entry ${seq}: context revision does not follow from the change`, { seq });
        w.runs.set(body.run, { revision: body.revision, model: body.change.kind === "model" ? body.change.model : before?.model ?? null });
      } else if (e.type === "decision") {
        const why = grounds(w, body, e.at, gateKey.name);
        const op = String(body.operation);
        const said = new Set(body.reasons as string[]);
        if (body.verdict === "allow" && why.size) bad("unauthorized", `${body.tool} ran without authority: ${[...why].join(", ")}`, { seq, operation: op });
        else if (body.verdict !== (why.size ? "deny" : "allow") || said.size !== why.size || [...said].some((x) => !why.has(x)))
          bad("decision", `entry ${seq}: recorded ${body.verdict} (${[...said].join(", ") || "no reason"}), records support ${why.size ? `deny (${[...why].join(", ")})` : "allow"}`, { seq, operation: op });
        const run = w.runs.get(body.run);
        if (body.policy_sha256 !== w.policyHash || body.context !== (run?.revision ?? null) || body.model !== (run?.model ?? null))
          bad("decision", `entry ${seq}: names a policy, context or model that was not in force`, { seq, operation: op });
        const g = body.permit ? w.permits.get(body.permit) : undefined;
        const rec = {
          operation: op, seq, at: e.at, run: body.run, agent: body.agent, tool: body.tool, args: body.args_view, verdict: body.verdict, reasons: body.reasons,
          permit: body.permit, approved_by: g?.by ?? null, permit_age_ms: g ? e.at - g.issued : null, permit_ttl_ms: g ? g.p.expires_at - g.issued : null,
          model: body.model, outcome: null as string | null, output_sha256: null as string | null,
        };
        w.decided.add(op);
        if (body.verdict === "allow") { if (g) g.uses++; const full = Object.assign(rec, { args_sha256: body.args_sha256 as string }); allowed.set(hash, full); operations.push(full); }
        else operations.push(rec);
      } else if (e.type === "outcome") {
        const o = allowed.get(body.decision);
        if (!o || o.operation !== body.operation || o.outcome !== null || o.args_sha256 !== body.input_sha256) bad("outcome", `entry ${seq}: outcome does not belong to one allowed action`, { seq, operation: String(body.operation) });
        else { o.outcome = body.status; o.output_sha256 = body.output_sha256; }
      } else if (e.type === "event") {
        if (body.kind === "sbom") sbomRecord = body.data;
      } else if (e.type === "recovery") notes.push(`Entry ${seq}: the gate restarted after a crash and discarded ${body.torn_bytes} bytes of an unfinished record.`);
      else bad("entry", `entry ${seq}: unknown type ${e.type}`, { seq });
    }
    out.head = { entries: n, hash: prev };
    if (claimedHead?.entries !== n || claimedHead?.hash !== prev) bad("head", `the manifest promises ${claimedHead?.entries} entries ending in ${String(claimedHead?.hash).slice(0, 12)}; found ${n} ending in ${prev.slice(0, 12)}`);
    if (opts.expectHead && !sawExpected) bad("head", "the history no longer contains the head you recorded earlier: it was rewritten or cut");
    for (const o of allowed.values()) if (o.outcome === null) notes.push(`${o.operation} (${o.tool}) was allowed but has no outcome. Check the destination.`);

    // Destination
    const effects = opts.effects ?? (own(files, "effects.json") ? (JSON.parse(files["effects.json"]!) as NonNullable<VerifyOptions["effects"]>) : null);
    if (!effects) skipped.set("effects", "no destination export supplied, so actions that went around the gate would not show");
    else {
      if (!opts.effects) notes.push("The destination export came with the bundle. For full independence, export it from the destination yourself.");
      const byOp = new Map([...allowed.values()].map((o) => [o.operation, o]));
      const seen = new Set<string>();
      for (const x of effects) {
        const o = x.operation === null ? undefined : byOp.get(x.operation);
        if (!o) bad("bypass", `the destination shows ${x.tool} with no allowed action behind it`, { operation: x.operation ?? undefined });
        else if (seen.has(o.operation)) bad("effect", `${o.operation} took effect more than once`, { operation: o.operation });
        else if (o.tool !== x.tool || o.args_sha256 !== x.args_sha256) bad("effect", `${o.operation} took effect with different arguments from those allowed`, { operation: o.operation });
        if (o) seen.add(o.operation);
      }
      const covered = new Set(effects.map((x) => x.tool));
      for (const o of byOp.values()) if (o.outcome === "confirmed" && covered.has(o.tool) && !seen.has(o.operation)) bad("missing_effect", `${o.operation} is recorded as confirmed but the destination does not show it`, { operation: o.operation });
      skipped.set("effects", `${effects.length} effect(s) matched`);
    }

    // SBOM
    if (own(files, "sbom.json") || sbomRecord) {
      if (!own(files, "sbom.json") || !sbomRecord) bad("sbom", own(files, "sbom.json") ? "the SBOM was never recorded in the history" : "the history records an SBOM that is not in the bundle");
      else if ((await hex(files["sbom.json"]!)) !== sbomRecord.sha256) bad("sbom", "the SBOM differs from the one recorded");
      else { out.sbom = { format: sbomRecord.format, components: sbomRecord.components }; skipped.set("sbom", `${sbomRecord.format}, ${sbomRecord.components} components`); }
    } else skipped.set("sbom", "none supplied");
    skipped.set("chain", `${n} entries`);
    skipped.set("decisions", `${operations.length} decisions re-derived: ${allowed.size} allowed, ${operations.length - allowed.size} refused`);
    skipped.set("outcomes", `${[...allowed.values()].filter((o) => o.outcome !== null).length} of ${allowed.size} recorded`);
    skipped.set("authority", `${auth.seq} signed authority events`);
    skipped.set("manifest", `${Object.keys(files).length} files, signed by ${gateKey.name}`);
  } catch (e) {
    // Anything the checks above did not foresee is a rejection, never a pass.
    bad("format", `bundle could not be read: ${(e as Error).message}`);
  }
  return finish();
}
