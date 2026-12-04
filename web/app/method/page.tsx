import Link from "next/link";
import { DECISIONS } from "@/lib/decisions";
import { Sec } from "@/components/ui";
import { PageHead } from "@/components/PageHead";

export const metadata = { title: "How we chose" };

export default function Method() {
  const { research: r, frameworks: f, criteria } = DECISIONS;
  const name = (d: typeof r, id: string) => d.options.find((o) => o.id === id)?.short ?? id;
  return (
    <div className="page narrow">
      <PageHead label="Method" title="How Orion and cdm chose the agenda" lede="Two decision engines took the same candidates and criteria. They share a judgment model, so their agreement is evidence, not proof." />
      <section className="band">
        <Sec n={2}>Candidates</Sec>
        <p>A web search of late-2026 agent-safety evidence found the gaps listed below. We wrote one research direction per gap: {r.options.length} directions and {f.options.length} frameworks in all. Each one had to build on the lab's existing work (agent-warden) and stay defensive. A hard constraint excluded any direction that would publish working attack payloads.</p>
        <ul>
          <li>Agents weakening their own monitoring</li>
          <li>Constraints eroding across delegation hops</li>
          <li>Monitors degrading as benign context grows</li>
          <li>Evaluation awareness undermining evals</li>
          <li>Covert underperformance on safety-framed tasks</li>
          <li>Auditors missing hidden actions in transcripts</li>
          <li>IETF capability-grant drafts</li>
          <li>No standard for agent reliability evaluation</li>
        </ul>
        <Sec n={3}>Criteria</Sec>
        <table className="rank"><tbody>{criteria.map((c) => <tr key={c.id}><td>{c.label}</td><td className="r num">{c.weight.toFixed(2)}</td></tr>)}</tbody></table>
      </section>
      <section className="band">
        <Sec n={4}>Orion</Sec>
        <p>Orion's server asks Jev for a typed score per option and criterion, twice, and averages the two. Its deterministic engine then computes expected utility, sensitivity and a policy verdict. Orion takes at most four options per decision, so we ran a bracket: groups of four or fewer, with the top two from each group advancing to semifinals and then to a final of four.</p>
        <p><strong>Research:</strong> {name(r, r.orion.winner)}: verdict <em>{r.orion.verdict}</em>, both scoring runs agree ({r.orion.runs.join(" / ")}), ranking {r.orion.stable ? "stable" : "not stable"} under weight changes. Final: {r.orion.final.map((x) => `${name(r, x.id).split(":")[0]} ${x.score.toFixed(2)}`).join(" · ")}.</p>
        <p><strong>Frameworks:</strong> {name(f, f.orion.winner)}: verdict <em>{f.orion.verdict}</em>, runs {f.orion.runs.join(" / ")}, {f.orion.stable ? "stable" : "not stable"}. Final: {f.orion.final.map((x) => `${name(f, x.id).split(":")[0]} ${x.score.toFixed(2)}`).join(" · ")}.</p>
      </section>
      <section className="band">
        <Sec n={5}>cdm (Creative Decision Making)</Sec>
        <p>cdm asks Jev for judgments on typed scales and calibrates them on the simplex. It then values each option as an exact finite lottery (expected utility, CVaR, probability of being best) and applies a clear / verify / reject gate against a baseline. The baseline was "keep hardening agent-warden"; it ranked #{r.cdm.baselineRank} for research and #{f.cdm.baselineRank} for frameworks, so the new directions beat the status quo.</p>
        <p><strong>Research:</strong> commit <em>{name(r, r.cdm.commit)}</em>; innovation bet <em>{name(r, r.cdm.innovation)}</em>; EVPI {r.cdm.evpi.toFixed(3)}; escalates {r.cdm.escalate.map((id) => name(r, id).split(":")[0]).join(" vs ")}.</p>
        <p><strong>Frameworks:</strong> commit <em>{name(f, f.cdm.commit)}</em>; innovation bet <em>{name(f, f.cdm.innovation)}</em>; EVPI {f.cdm.evpi.toFixed(3)}; escalates {f.cdm.escalate.map((id) => name(f, id).split(":")[0]).join(" vs ")}.</p>
      </section>
      <section className="band">
        <Sec n={6}>Reading the two together</Sec>
        <ul>
          <li>Research: both engines put <strong>proof-carrying actions</strong> and <strong>provenance forensics</strong> in their top two. Orion picks forensics, cdm commits to proof-carrying actions, and each engine names the other's pick as its runner-up or innovation bet. They are prevention and detection built on the same artefact: the grant chain plus a tamper-evident record. We run them as one agenda, <em>Verifiable Agency</em>.</li>
          <li>cdm's escalation names <strong>constraint half-life</strong> as the close challenger. It is also the cheapest to measure, so it became the third programme and doubles as the metric for the first.</li>
          <li>Frameworks: both engines place <strong>Agent Safety Case</strong> and <strong>Constraint Half-Life</strong> in their top two, in opposite order. We adopted both, plus the three frameworks that reached Orion's final or cdm's top four.</li>
        </ul>
        <div style={{ marginTop: 32 }}><Sec n={7}>Caveats</Sec></div>
        <ul>
          <li>Both engines use Jev's judgments, so their errors are correlated. Agreement between them is weaker evidence than two independent reviews would be.</li>
          <li>Scores are close: the cdm research E[U] values span 0.40–0.59, and Orion's finals were not stable under weight changes. The ranking says where to start, not that the others are wrong.</li>
          <li>cdm marked most research directions <em>verify</em>. Its gate wants evidence before committing, and that is exactly what each programme's first experiment is designed to produce.</li>
        </ul>
        <p className="mute" style={{ fontSize: 14 }}>Scripts and raw outputs: <code>decisions/research/</code> in the agent-warden workspace (orion-research.ts, cdm-research.py, options.json). Run on {new Date(DECISIONS.runAt).toUTCString().slice(0, 16)}. <Link href="/research/">See the full rankings →</Link></p>
      </section>
    </div>
  );
}
