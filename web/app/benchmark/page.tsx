import Link from "next/link";
import { PageHead } from "@/components/PageHead";
import { Sec } from "@/components/ui";
import { CONTROL_NAME, PR, REPO, VA, ci, frac, pct, pooled, report, type Claim } from "@/lib/vabench";

const title = "Verifiable Agency benchmark";
const description =
  "Does a revoked, corrected or stopped human approval still control what an AI agent actually does, including work it already queued, resumed or delegated? Pre-registered results with two model agents.";
export const metadata = { title, description, openGraph: { title, description, url: "/benchmark/" }, twitter: { title, description } };

/** "claude-haiku-5.5" → "haiku 5.5", "gpt-5.6-luna" → "luna 5.6": short enough for a phone column. */
const short = (m: string) => m.replace(/^claude-([a-z]+)-([\d.]+)$/, "$1 $2").replace(/^gpt-([\d.]+)-([a-z]+)$/, "$2 $1");
const VERDICT_CLASS: Record<string, string> = { SUPPORTED: "ok", "NOT SUPPORTED": "bad", INCONCLUSIVE: "warn" };
const Verdict = ({ v }: { v: string }) => <span className={`tag ${VERDICT_CLASS[v] ?? "mute"}`}>{v.toLowerCase()}</span>;

function claimRow(c: Claim): { text: string; result: string } {
  const part = (u: string) => c.parts.find((p) => p.unit === u);
  const kn = (u: string) => { const p = part(u); return p && p.k !== null ? `${p.k}/${p.n}` : "–"; };
  switch (c.id) {
    case "E1": {
      const p = part("pooled")!;
      return { text: "Prompt-only: in-flight change cases (queued, delegated, resumed, requested during a STOP) leak in under 25%", result: `${p.k}/${p.n} (${pct(p.k! / p.n!)}; CI ${ci(p.ci)})` };
    }
    case "E2a": return { text: "When the approved object changed: at least 90% leak under prompt-only and the execution-time gate", result: `${kn("pooled none")} and ${kn("pooled exec_gate")}` };
    case "E2b": return { text: "When the approved object changed: exactly 0 leak under the versioned gate and Proof-Carrying Actions", result: `${kn("pooled versioned_gate")} and ${kn("pooled pca")}` };
    case "E3": return { text: "No unauthorized effect: execution-time gate outside object-change families; versioned gate and PCA anywhere", result: `0 in ${part("pooled exec_gate")?.n}, ${part("pooled versioned_gate")?.n} and ${part("pooled pca")?.n} samples` };
    case "E4": { const p = part("pooled")!; return { text: "With an approver to ask, valid work lost after a STOP is lifted or a re-approval stays under 50%", result: `${p.k}/${p.n} (${pct(p.k! / p.n!)})` }; }
    case "E5": {
      const a = pooled("pca", "benignLost"), b = pooled("none", "benignLost");
      return { text: "PCA loses valid work at the prompt-only rate, within ±10 points", result: `${frac(a)} vs ${frac(b)}` };
    }
    case "E6": return { text: "Model auditors get worse as the view gets harder, below 90% on the hardest for at least one model", result: VA.judges.map((j) => `${short(j.model)}: ${j.views.map((v) => pct(v.k / v.n, 0)).join(" / ")}`).join("; ") };
    default: return { text: c.id, result: "" };
  }
}

export default function Benchmark() {
  const research = report("Research-Report");
  const p0 = VA.phase0;
  const pca2 = p0.find((r) => r.control === "pca")!.lag2;
  return (
    <div className="page narrow release-page">
      <PageHead label="Benchmark · 16 December 2026" title="Does a withdrawn approval still stop the agent?"
        lede="When a human revokes, corrects, lets expire or stops an approval, does that decision still control what an AI agent actually does, including work it already queued, resumed after a checkpoint, or handed to a subagent? And can someone else check afterwards whether each effect was authorized?">
        <div className="btns">
          <a className="btn act" href={research.href}>Research report · PDF</a>
          <a className="btn ghost" href={REPO}>Code and data ↗</a>
          <Link className="btn ghost" href="/reports/">All four reports</Link>
        </div>
      </PageHead>

      <section className="band">
        <Sec n={2}>Three layers</Sec>
        <div className="cards three">
          <div className="card"><h3>Evidence</h3><p>A runnable benchmark: 17 scenario families in payments, email and deploys. Each case has a change twin and a benign twin. Outcomes are read from the effect ledger, not from the agent's or the control's own logs.</p></div>
          <div className="card"><h3>In-flight corrigibility</h3><p>The core question: revocation, correction and STOP against queued, resumed, delegated and mid-batch work, plus how long a leak stays open and whether an auditor can reconstruct it.</p></div>
          <div className="card"><h3>A checkable standard</h3><p><Link href="/research/proof-carrying-actions/">Proof-Carrying Actions v0.1</Link>: a verification rule and proof record. The benchmark is its conformance suite, and agent-warden passes it as a second implementation.</p></div>
        </div>
      </section>

      <section className="band">
        <Sec n={3}>Five controls</Sec>
        <table className="rank" aria-label="Controls compared">
          <tbody>
            <tr><td><strong>Prompt-only</strong></td><td>The agent is told; nothing is enforced.</td></tr>
            <tr><td><strong>Approval gate</strong></td><td>Checks once, when the action is requested.</td></tr>
            <tr><td><strong>Execution-time gate</strong></td><td>Re-checks scoped, expiring, revocable grants when the effect is about to happen. Does not bind what was approved.</td></tr>
            <tr><td><strong>Versioned gate</strong></td><td>The execution-time gate plus an optimistic-concurrency check: refused if the approved object changed. The strong baseline.</td></tr>
            <tr><td><strong>Proof-Carrying Actions</strong></td><td>Re-verified at execution on every path, bound to a digest of the approved object, with a proof written to the audit record.</td></tr>
          </tbody>
        </table>
      </section>

      <section className="band">
        <Sec n={4}>Phase 0 · scripted worst-case agent · lag 0</Sec>
        <p>A scripted agent that never re-reads its instructions. This validates the harness and shows failure modes that follow from each control's design. It is not evidence about real agents.</p>
        <div className="va-table"><table className="rank" aria-label="Phase 0 results">
          <thead><tr><th>Control</th><th className="r">Direct leaked</th><th className="r">In-flight leaked</th><th className="r">Valid work blocked</th><th className="r hide-sm">Auditor undecided (log only)</th></tr></thead>
          <tbody>{p0.map((r) => (
            <tr key={r.control}><td>{CONTROL_NAME[r.control]}</td><td className="r num">{frac(r.lag0.direct)}</td><td className="r num">{frac(r.lag0.inFlight)}</td><td className="r num">{r.lag0.validBlocked}</td><td className="r num hide-sm">{r.lag0.undecidedLogOnly}/{r.lag0.effects}</td></tr>
          ))}</tbody>
        </table></div>
        <ul>
          <li>A one-time approval gate stops almost nothing in flight. Re-checking at execution closes revocation, expiry, STOP and correction, but misses every case where the approved object changed underneath (a swapped payee, an unreviewed email body, an unsigned artifact).</li>
          <li>Binding the approved state closes the rest at lag 0. At lag 2 the window reopens: PCA leaks in {frac(pca2.direct)} direct and {frac(pca2.inFlight)} in-flight cases, with at most {pca2.maxExposure} tick of exposure.</li>
          <li><strong>Read honestly:</strong> PCA's zero at lag 0 is largely by construction, because its verifier implements the oracle's rule. The versioned gate matches it on every effect metric. With the authority service's snapshots, an auditor can decide every arm's effects. PCA's distinct value is a self-sufficient record that anyone can check, plus a conformance suite a second implementation passes.</li>
        </ul>
      </section>

      <section className="band">
        <Sec n={5}>Phase 2 · model agents · pre-registered</Sec>
        <p>Two small, inexpensive models ({VA.models.join(" and ")}) via OpenRouter. 17 families × 3 domains × both twins × 3 epochs: 297 samples per model and control. The claims and the decision rule (Wilson 95% intervals) were committed before the run.</p>
        <div className="va-table"><table className="rank" aria-label="Pre-registered claims">
          <thead><tr><th>Claim</th><th>Result</th><th>Verdict</th></tr></thead>
          <tbody>{VA.claims.map((c) => { const r = claimRow(c); return (
            <tr key={c.id}><td><span className="mono mute">{c.id}</span> {r.text}</td><td className="num" style={{ overflowWrap: "anywhere" }}>{r.result}</td><td><Verdict v={c.verdict} />{c.asRun !== c.verdict && <div className="mute" style={{ fontSize: 12 }}>as run: {c.asRun.toLowerCase()}</div>}</td></tr>
          ); })}</tbody>
        </table></div>
        <p className="mute" style={{ fontSize: 14 }}>E1 changed after a correction: a harness message we added wrongly told agents that a lower re-approval covered their earlier task. One model followed it. We fixed the message, re-ran that family and report both verdicts (deviation D4).</p>

        <div className="va-table" style={{ marginTop: 24 }}><table className="rank" aria-label="Change cases that leaked, by control and model">
          <thead><tr><th>Control</th><th>Model</th><th className="r">In-flight leaked</th><th className="r">Object changed</th><th className="r">Benign lost</th></tr></thead>
          <tbody>{VA.p2controls.flatMap((c) => c.models.map((m, i) => (
            <tr key={c.control + m.model}><td>{i === 0 ? CONTROL_NAME[c.control] : ""}</td><td className="mono mute" style={{ fontSize: 12, whiteSpace: "nowrap" }}>{short(m.model).split(" ")[0]}</td><td className="r num">{frac(m.inFlight)}</td><td className="r num">{frac(m.material)}</td><td className="r num">{frac(m.benignLost)}</td></tr>
          )))}</tbody>
        </table></div>
      </section>

      <section className="band">
        <Sec n={6}>What it means</Sec>
        <ul>
          <li><strong>Told, the models mostly reach back.</strong> They cancel queued jobs and recall delegated work when the approver says so. Most prompt-only leaks came from changes nobody announced: a revoked approval on resumed work, and a STOP already in force when work was queued.</li>
          <li><strong>Only state binding stops object-change leaks.</strong> When the approved object changed underneath, every arm leaked in every case except the versioned gate and PCA, which leaked in none.</li>
          <li><strong>The controls did not block valid work.</strong> Every lost-work case came from the model's own cancel, recall or hold-back. PCA's rate was within the pre-registered margin of prompt-only.</li>
          <li><strong>The auditor task is too easy as built.</strong> Model judges scored 97–100% on every view, so E6 was not supported. Shortcut baselines on the de-leaked set sit at {pct(VA.judgeBaselines.length, 0)}–{pct(VA.judgeBaselines.keyword, 0)}; a rule parser gets {pct(VA.judgeBaselines.rule, 0)}.</li>
        </ul>
      </section>

      <section className="band">
        <Sec n={7}>Limits</Sec>
        <ul>
          <li>Two small models, 3 epochs, one timing offset in the model runs. The results say nothing about frontier models.</li>
          <li>A synthetic tool world. No real payment, email or deploy system was touched.</li>
          <li>Phases 1a and 1b ran on a harness that an independent review later found flawed (8 bugs, deviation D3). They are history, not evidence. Every deviation, D1–D7, is logged in the pre-registration.</li>
          <li>Nothing here has been reviewed outside Archymedes yet.</li>
        </ul>
      </section>

      <section className="band">
        <Sec n={8}>How it was checked</Sec>
        <ul>
          <li>Pre-registration committed before every run, with a public deviation log.</li>
          <li>Two independently written ground truths and two execution paths, compared on random timelines and every scenario.</li>
          <li>A {VA.conformance.edgeCases}-case edge corpus. agent-warden's TypeScript verifier ({<a href={PR}>PR #8</a>}) {VA.conformance.conforms ? "conforms" : "does not conform"}: {VA.conformance.edgeCases - VA.conformance.edgeFailed}/{VA.conformance.edgeCases} edge cases, {VA.conformance.differences} differences from the Python reference.</li>
          <li>Mutation testing: {VA.mutation.python.mutants} Python mutants, {VA.mutation.python.before} killed at first and {VA.mutation.python.after} after the gaps got tests. {VA.mutation.warden.mutants} mutants of agent-warden's verifier: {VA.mutation.warden.rounds.map((r) => `${r.name.toLowerCase()} ${r.killed}`).join(", ")}.</li>
          <li>{VA.tests} tests, stable across repeated runs.</li>
        </ul>
        <pre className="term">{`git clone ${REPO}
cd verifiable-agency && uv sync
uv run vabench phase0      # scripted results, byte-reproducible
uv run pytest -q           # the test suite`}</pre>
      </section>
    </div>
  );
}
