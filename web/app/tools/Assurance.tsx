"use client";
import { useEffect, useState } from "react";
import sampleBundle from "@/data/assurance/bundle.json";
import sampleEffects from "@/data/assurance/effects.json";
import sampleTrust from "@/data/assurance/trust.json";
import { REASONS, type Reason } from "@/lib/assurance/reasons";
import { reconstruct, reportHtml } from "@/lib/assurance/report";
import { verifyBundle, type Verification, type VerifyOptions } from "@/lib/assurance/verify";

type Input = { bundle: unknown; trust?: VerifyOptions["trust"]; effects?: VerifyOptions["effects"]; label: string };
type Files = { files: Record<string, string> };

const sample: Input = { bundle: sampleBundle, trust: sampleTrust, effects: sampleEffects, label: "Sample: an agent paying invoices" };
const withFile = (name: string, fn: (s: string) => string) => ({ ...sampleBundle, files: { ...(sampleBundle as Files).files, [name]: fn((sampleBundle as Files).files[name]!) } });
const EXAMPLES: Input[] = [
  sample,
  { ...sample, label: "One record deleted", bundle: withFile("ledger.jsonl", (s) => s.split("\n").filter((_, i) => i !== 9).join("\n")) },
  { ...sample, label: "A payment made behind the gate", effects: [...sampleEffects, { operation: null as unknown as string, tool: "pay_invoice", args_sha256: "0".repeat(64), at: 0 }] },
  { ...sample, label: "No trusted keys supplied", trust: undefined },
];
const HEAD = { verified: "Verified", unpinned: "Consistent, but keys not confirmed", failed: "Failed: do not rely on this" };
const TONE = { verified: "ok", unpinned: "warn", failed: "bad" };
const time = (ms: number) => new Date(ms).toISOString().slice(0, 19).replace("T", " ");
const why = (r: string) => REASONS[r as Reason] ?? r;

export function AssuranceTool() {
  const [input, setInput] = useState<Input>(sample);
  const [v, setV] = useState<Verification | null>(null);
  const [error, setError] = useState("");
  const [only, setOnly] = useState<"all" | "allow" | "deny">("all");
  const [picked, setPicked] = useState<number | null>(null);

  useEffect(() => {
    let live = true;
    setV(null); setPicked(null);
    verifyBundle(input.bundle, { trust: input.trust, effects: input.effects }).then((r) => { if (live) setV(r); });
    return () => { live = false; };
  }, [input]);

  async function load(file: File | undefined, kind: "bundle" | "trust" | "effects") {
    if (!file) return;
    try {
      const data = JSON.parse(await file.text());
      // A new bundle must never be judged against the sample's keys or bank records.
      setInput((p) => (kind === "bundle" ? { bundle: data, label: file.name } : { ...p, [kind]: data }));
      setError("");
    } catch { setError(`${file.name} is not JSON`); }
  }
  function download() {
    if (!v) return;
    const url = URL.createObjectURL(new Blob([reportHtml(v)], { type: "text/html" }));
    Object.assign(document.createElement("a"), { href: url, download: "assurance-report.html" }).click();
    URL.revokeObjectURL(url);
  }

  const ops = v?.operations.filter((o) => only === "all" || o.verdict === only) ?? [];
  const op = v?.operations.find((o) => o.seq === picked);
  const incident = v && op ? reconstruct(v, op.seq) : null;
  const count = (k: "allow" | "deny") => v?.operations.filter((o) => o.verdict === k).length ?? 0;

  return (
    <div className="tool">
      <div style={{ minWidth: 0 }}>
        <p className="mute">An evidence bundle holds signed approvals, every decision a gate made and what happened next. This page checks the signatures and works out each decision again. It runs in your browser and nothing is uploaded.</p>
        <div className="btns">{EXAMPLES.map((e) => <button key={e.label} className={input.label === e.label ? "act" : "ghost"} aria-pressed={input.label === e.label} onClick={() => { setError(""); setInput(e); }}>{e.label}</button>)}</div>
        <label htmlFor="ev-b">Your bundle (JSON)</label>
        <input id="ev-b" type="file" accept=".json,application/json" onChange={(e) => load(e.target.files?.[0], "bundle")} />
        <label htmlFor="ev-t">Keys you already trust (trust.json)</label>
        <input id="ev-t" type="file" accept=".json,application/json" onChange={(e) => load(e.target.files?.[0], "trust")} />
        <label htmlFor="ev-e">Records exported from the destination (optional)</label>
        <input id="ev-e" type="file" accept=".json,application/json" onChange={(e) => load(e.target.files?.[0], "effects")} />
        {error && <p role="alert" style={{ color: "var(--bad)" }}>{error}</p>}
        {v && v.notes.length > 0 && <><h4 style={{ marginTop: 32 }}>Notes</h4>{v.notes.map((n) => <p className="mute" key={n}>{n}</p>)}</>}
      </div>
      <div aria-live="polite" style={{ minWidth: 0 }}>
        {!v ? <div className="verdict warn">Checking</div> : (
          <>
            <div className={`verdict ${TONE[v.verdict]}`}>{HEAD[v.verdict]}<span className="sub">{count("allow")} allowed · {count("deny")} refused</span></div>
            {v.checks.map((c, i) => (
              <div className="ob" key={c.id}>
                <b>{String(i + 1).padStart(2, "0")}</b>
                <div><strong>{c.label}</strong>{c.detail && <p>{c.detail}</p>}</div>
                <span className={`tag ${c.ok ? "ok" : "bad"}`}>{c.ok ? "pass" : "fail"}</span>
              </div>
            ))}
            {v.operations.length > 0 && (
              <div className="block">
                <h4>Actions</h4>
                <div className="btns" style={{ margin: "0 0 8px" }}>
                  {(["all", "allow", "deny"] as const).map((k) => <button key={k} className={only === k ? "act" : "ghost"} aria-pressed={only === k} onClick={() => setOnly(k)}>{{ all: "All", allow: "Allowed", deny: "Refused" }[k]}</button>)}
                  <button className="ghost" onClick={download}>Download report</button>
                </div>
                {ops.map((o) => (
                  <div className="ob" key={o.seq}>
                    <b>#{o.seq}</b>
                    <div style={{ minWidth: 0, overflowWrap: "anywhere" }}>
                      <strong>{o.tool}</strong> <span className="mono">{JSON.stringify(o.args)}</span>
                      <p>{o.verdict === "deny" ? o.reasons.map(why).join(". ") : o.approved_by ? `Approved by ${o.approved_by}, ${(o.permit_age_ms! / 1000).toFixed(1)} s earlier. Outcome: ${o.outcome ?? "none recorded"}` : `No approval needed by policy. Outcome: ${o.outcome ?? "none recorded"}`}</p>
                      <button className="ghost" style={{ marginTop: 8 }} aria-expanded={picked === o.seq} onClick={() => setPicked(picked === o.seq ? null : o.seq)}>{picked === o.seq ? "Hide history" : "How it came about"}</button>
                      {picked === o.seq && incident && <ul className="list-mono">{incident.steps.map((s) => <li key={s.seq}>{time(s.at)} · #{s.seq} · {s.what}</li>)}</ul>}
                    </div>
                    <span className={`tag ${o.verdict === "allow" ? "ok" : "bad"}`}>{o.verdict === "allow" ? "allowed" : "refused"}</span>
                  </div>
                ))}
              </div>
            )}
            {v.head && <p className="mono mute" style={{ wordBreak: "break-all" }}>Head {v.head.entries}:{v.head.hash}</p>}
          </>
        )}
      </div>
    </div>
  );
}
