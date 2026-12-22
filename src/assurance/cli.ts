import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { parseArgs } from "node:util";
import { withLock } from "../audit.ts";
import { fromClaudeCode, fromGitHubActions } from "./adapters.ts";
import { type AssurancePolicy, Authority } from "./authority.ts";
import { benchAssurance, benchMarkdown } from "./bench.ts";
import { exportBundle, recordSbom } from "./bundle.ts";
import { sha256 } from "./canon.ts";
import { generateKey, makeTrust, publicEntry, type Role, signerFromPem, type Trust, type TrustedKey } from "./dsse.ts";
import { Gate } from "./gate.ts";
import { reconstruct, reportHtml, reportMarkdown } from "./report.ts";
import { sbomFromLockfile } from "./sbom.ts";
import { verifierServer } from "./service.ts";
import { verifyBundle, type VerifyOptions } from "./verify.ts";

const HELP = `warden assure: signed approvals and evidence anyone can check

Keys
  keygen --role authority|gate --name NAME --out DIR   Write NAME.key.pem (private) and NAME.pub.json
  trust PUB.json... --out FILE                         Combine public keys into a trust file

Human side (needs the authority key: --key FILE --name NAME --log FILE)
  policy FILE            Put a policy in force
  approve TOOL ARGS.json --audience GATE --ttl SECONDS [--conditions FILE] [--uses N]
  revoke ID --reason TEXT | halt --reason TEXT | resume --reason TEXT | heartbeat

Evidence
  verify BUNDLE [--trust FILE] [--effects FILE] [--head N:HASH] [--json]
  report BUNDLE [--trust FILE] [--format md|html|json] [--out FILE]
  incident BUNDLE --operation ID [--trust FILE]        Rebuild how one action came about
  serve [--port 8791] --trust FILE                     Verification service (public keys only)

Adapters
  ci --out BUNDLE --trust FILE [--sbom FILE] [--artifact FILE]... [--result NAME=STATUS]...
                         Evidence for a GitHub Actions run. Private key PEM in WARDEN_GATE_KEY,
                         its name in WARDEN_GATE_NAME
  hook --ledger FILE --key FILE --name NAME            Claude Code hook: record tool use (stdin)
  export --ledger FILE --key FILE --name NAME --trust FILE --out BUNDLE [--sbom FILE]
  sbom LOCKFILE [--out FILE]                           CycloneDX from bun.lock or package-lock.json

  bench [--trials N] [--seed N] [--json]               Enforcement reliability benchmark

verify exits 0 when verified, 1 when failed, 2 when consistent but no trusted keys were given.
`;

const read = (p: string) => readFileSync(p, "utf8");
const readJson = <T>(p: string): T => JSON.parse(read(p)) as T;
class Usage extends Error {}

export async function assure(argv: string[]): Promise<number> {
  const [cmd = "help", ...rest] = argv;
  const str = { type: "string" } as const, list = { type: "string", multiple: true } as const;
  let parsed;
  try {
    parsed = parseArgs({
      args: rest, allowPositionals: true,
      options: {
        role: str, name: str, out: str, key: str, log: str, audience: str, ttl: str, conditions: str, uses: str, reason: str, trust: str, effects: str, head: str, format: str,
        operation: str, port: str, sbom: str, ledger: str, trials: str, seed: str, artifact: list, result: list, json: { type: "boolean" },
      },
    });
  } catch (e) { process.stderr.write(`${(e as Error).message}\n`); return 2; }
  const { values: f, positionals: pos } = parsed;
  const need = (k: keyof typeof f): string => { const v = f[k]; if (typeof v !== "string" || !v) throw new Usage(`--${k} is needed`); return v; };
  const arg = (i: number, what: string): string => { const v = pos[i]; if (!v) throw new Usage(`${what} is needed`); return v; };
  const say = (s: string) => process.stdout.write(s.endsWith("\n") ? s : `${s}\n`);
  const emit = (s: string) => { if (f.out) { writeFileSync(f.out, s); process.stderr.write(`wrote ${f.out}\n`); } else say(s); };
  const trust = (): Trust => makeTrust(readJson<Trust>(need("trust")).keys);
  const signer = (role: Role) => signerFromPem(read(need("key")), role, need("name"));
  const authority = () => new Authority(signer("authority"), { path: need("log") });
  const check = async () => {
    const opts: VerifyOptions = {};
    if (f.trust) opts.trust = trust();
    if (f.effects) opts.effects = readJson(f.effects);
    if (f.head) {
      const m = /^(\d+):([0-9a-f]{64})$/.exec(f.head);
      if (!m) throw new Usage("--head must look like 12:<64 hex digits>");
      opts.expectHead = { entries: Number(m[1]), hash: m[2]! };
    }
    return verifyBundle(readJson(arg(0, "a bundle file")), opts);
  };
  const code = { verified: 0, failed: 1, unpinned: 2 };

  try {
    switch (cmd) {
      case "keygen": {
        const role = need("role"), name = need("name"), dir = need("out");
        if (role !== "authority" && role !== "gate") throw new Usage("--role must be authority or gate");
        if (!/^[\w.-]+$/.test(name)) throw new Usage("--name may use letters, digits, . _ -");
        const { pem, signer: s } = generateKey(role, name);
        mkdirSync(dir, { recursive: true, mode: 0o700 });
        writeFileSync(join(dir, `${name}.key.pem`), pem, { mode: 0o600, flag: "wx" });
        writeFileSync(join(dir, `${name}.pub.json`), JSON.stringify(publicEntry(s), null, 2) + "\n");
        say(`${role} key ${s.keyid.slice(0, 16)} written to ${dir}. Keep ${name}.key.pem ${role === "authority" ? "away from the gate and the agent" : "away from the agent"}.`);
        return 0;
      }
      case "trust": {
        if (!pos.length) throw new Usage("name at least one .pub.json file");
        emit(JSON.stringify(makeTrust(pos.map((p) => readJson<TrustedKey>(p))), null, 2) + "\n");
        return 0;
      }
      case "policy": authority().setPolicy(readJson<AssurancePolicy>(arg(0, "a policy file"))); say("policy in force"); return 0;
      case "approve": {
        const ttl = Number(need("ttl"));
        const { id } = authority().approve({
          tool: arg(0, "a tool"), args: readJson(arg(1, "a file with the arguments")), audience: need("audience"), ttlMs: ttl * 1000,
          ...(f.uses ? { maxUses: Number(f.uses) } : {}), ...(f.conditions ? { conditions: readJson(f.conditions) } : {}),
        });
        say(id);
        return 0;
      }
      case "revoke": authority().revoke(arg(0, "an approval id"), need("reason")); say("withdrawn"); return 0;
      case "halt": authority().halt(need("reason")); say("all actions stopped"); return 0;
      case "resume": authority().resume(need("reason")); say("stop lifted"); return 0;
      case "heartbeat": authority().heartbeat(); return 0;

      case "verify": {
        const v = await check();
        if (f.json) { const { history: _, ...r } = v; say(JSON.stringify(r, null, 2)); return code[v.verdict]; }
        say(`${v.verdict.toUpperCase()}  gate ${v.gate ?? "?"}, ${v.head?.entries ?? 0} entries`);
        for (const c of v.checks) say(`  ${c.ok ? "ok  " : "FAIL"} ${c.label}${c.detail ? `: ${c.detail}` : ""}`);
        for (const x of v.findings) say(`  ${x.code}: ${x.detail}`);
        for (const n of v.notes) say(`  note: ${n}`);
        if (v.head) say(`  head ${v.head.entries}:${v.head.hash}`);
        return code[v.verdict];
      }
      case "report": {
        const v = await check();
        const format = f.format ?? "md";
        if (format === "json") { const { history: _, ...r } = v; emit(JSON.stringify(r, null, 2) + "\n"); }
        else if (format === "md") emit(reportMarkdown(v));
        else if (format === "html") emit(reportHtml(v));
        else throw new Usage("--format must be md, html or json");
        return code[v.verdict];
      }
      case "incident": {
        const v = await check();
        const i = reconstruct(v, need("operation"));
        say(`Evidence: ${v.verdict}\n${i.operation.tool} ${JSON.stringify(i.operation.args)}: ${i.operation.verdict}, outcome ${i.operation.outcome ?? "none"}\n`);
        for (const s of i.steps) say(`${new Date(s.at).toISOString()}  #${s.seq}  ${s.what}`);
        if (i.also_exposed.length) say(`\nOther allowed actions that followed the same sources:\n${i.also_exposed.map((x) => `  ${x.operation} ${x.tool} (${x.shared})`).join("\n")}`);
        return code[v.verdict];
      }
      case "serve": {
        const port = Number(f.port ?? 8791);
        const server = verifierServer(trust());
        await new Promise<void>((ok, no) => { server.once("error", no); server.listen(port, "127.0.0.1", ok); });
        process.stderr.write(`verification service on http://127.0.0.1:${port}\n`);
        await new Promise<void>((done) => { for (const s of ["SIGINT", "SIGTERM"] as const) process.once(s, () => server.close(() => done())); });
        return 0;
      }

      case "ci": {
        const pem = process.env.WARDEN_GATE_KEY;
        if (!pem) throw new Usage("WARDEN_GATE_KEY is not set");
        const s = signerFromPem(pem, "gate", process.env.WARDEN_GATE_NAME ?? "ci");
        const t = trust();
        const results = Object.fromEntries((f.result ?? []).map((r) => { const i = r.indexOf("="); if (i < 1) throw new Usage("--result must look like tests=pass"); return [r.slice(0, i), r.slice(i + 1)]; }));
        const e = fromGitHubActions(process.env, (f.artifact ?? []).map((p) => ({ name: basename(p), sha256: sha256(readFileSync(p)) })), results);
        const gate = new Gate({ signer: s, trust: t, tools: {} });
        gate.event(e.source, e.kind, e.data, e.run);
        const sbom = f.sbom ? read(f.sbom) : undefined;
        if (sbom) recordSbom(gate, sbom);
        need("out");
        emit(JSON.stringify(exportBundle(gate, s, t, { sbom })) + "\n");
        return 0;
      }
      case "hook": {
        // Records only. It never blocks a call: enforcement is `warden hook`, or a gate that holds the credential.
        try {
          const e = fromClaudeCode(read("/dev/stdin"));
          const s = signer("gate"), path = need("ledger");
          mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
          withLock(path, () => new Gate({ signer: s, trust: makeTrust([s]), tools: {}, ledgerPath: path }).event(e.source, e.kind, e.data, e.run));
        } catch (e) { process.stderr.write(`warden assure hook: not recorded: ${(e as Error).message}\n`); return 1; }
        return 0;
      }
      case "export": {
        const s = signer("gate"), t = trust(), path = need("ledger");
        need("out");
        if (!existsSync(path)) throw new Usage(`no ledger at ${path}`);
        const sbom = f.sbom ? read(f.sbom) : undefined;
        const bundle = withLock(path, () => {
          const gate = new Gate({ signer: s, trust: t, tools: {}, ledgerPath: path });
          if (sbom) recordSbom(gate, sbom);
          return exportBundle(gate, s, t, { sbom });
        });
        emit(JSON.stringify(bundle) + "\n");
        return 0;
      }
      case "sbom": {
        const lock = arg(0, "a lockfile");
        const pkg = join(dirname(lock), "package.json");
        const p = existsSync(pkg) ? readJson<{ name?: string; version?: string }>(pkg) : {};
        emit(sbomFromLockfile(read(lock), { name: p.name ?? "unknown", version: p.version ?? "0.0.0" }));
        return 0;
      }
      case "bench": {
        const n = (v: string | undefined, d: number) => { const x = Number(v ?? d); if (!Number.isSafeInteger(x) || x < 1) throw new Usage("--trials and --seed must be positive integers"); return x; };
        const b = await benchAssurance(n(f.trials, 2000), n(f.seed, 7));
        say(f.json ? JSON.stringify(b, null, 2) : benchMarkdown(b));
        return b.arms.gate.leaked || b.arms.gate.blocked ? 1 : 0;
      }
      case "help": case "--help": case "-h": say(HELP); return 0;
      default: throw new Usage(`unknown command: ${cmd}`);
    }
  } catch (e) {
    process.stderr.write(`${(e as Error).message}\n${e instanceof Usage ? "Run `warden assure help`.\n" : ""}`);
    return e instanceof Usage ? 2 : 1;
  }
}
