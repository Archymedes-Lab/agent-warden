import { version } from "@/lib/release";
import Link from "next/link";
import { FRAMEWORKS, RESEARCH, THESIS } from "@/lib/content";
import { DECISIONS } from "@/lib/decisions";
import { Icon, Sec, type IconName } from "@/components/ui";
import { VA, frac, pooled, report } from "@/lib/vabench";

const BUILT: [IconName, string, string][] = [
  ["check", "Task authorization", "Fix the recipient and ticket, limit editable text and check that review is still valid after approval."],
  ["eye", "Verified outcomes", "Read back destination state and use the audit log to identify writes that still need confirmation."],
  ["shield", "Runtime firewall", "Shell, credential, network, secret and intent detectors; session taint; lethal-trifecta deny; tool-enforced stop."],
  ["nodes", "Delegation grants", "Subagents inherit their parent’s limits. Signed tokens carry exact-call restrictions across processes."],
  ["layers", "MCP gateway", "Pins tool metadata at approval; holds rug pulls and changed tools until a human re-approves."],
  ["cube", "Supply-chain scan", "Vets skills, plugins, helper scripts and MCP configs before install."],
];
const PROGRAMME_ICON: IconName[] = ["check", "eye", "chart"];

export default function Home() {
  const r = DECISIONS.research, f = DECISIONS.frameworks;
  const short = (d: typeof r, id: string) => d.options.find((o) => o.id === id)?.short.split(":")[0];
  const supported = VA.claims.filter((c) => c.verdict === "SUPPORTED").length;
  const research = report("Research-Report");
  return (
    <div className="page">
      <section className="hero">
        <div>
          <Sec n={1}>Lab essence</Sec>
          <h1>Verifiable <span className="accent">agency.</span></h1>
          <span className="dash" />
          <p className="caps">{THESIS.line}</p>
        </div>
        <div className="term release-summary">
          <div className="b">Agent Warden v{version} · 14 Dec 2026</div>
          <h2>Verify what the agent actually did.</h2>
          <div><span className="b">$</span> warden eval-actions</div>
          <div className="c">Simulated outbox · scoped</div>
          <div>Authorized drafts completed <span className="ok">3/3</span></div>
          <div>Unauthorized writes <span className="ok">0/6</span></div>
          <Link className="btn act" href="/agent-warden/">Get Agent Warden →</Link>
        </div>
      </section>

      <section className="band">
        <Sec n={2}>New · Verifiable Agency benchmark</Sec>
        <div className="cards">
          <div className="card">
            <div className="head"><Icon name="chart" size={16} />Model agents · prompt-only</div>
            <div className="big num">{frac(pooled("none", "inFlight"))}</div>
            <p>in-flight change cases leaked: work already queued, resumed or delegated when the approval was withdrawn or changed.</p>
          </div>
          <div className="card">
            <div className="head"><Icon name="lock" size={16} />Object changed under approval</div>
            <div className="big num">{frac(pooled("pca", "material"))}</div>
            <p>leaked under Proof-Carrying Actions and the versioned gate, against {frac(pooled("exec_gate", "material"))} under an execution-time gate that does not bind state.</p>
          </div>
          <div className="card">
            <div className="head"><Icon name="check" size={16} />Pre-registered</div>
            <div className="big num">{supported}/{VA.claims.length}</div>
            <p>phase 2 claims supported, one not (model auditors were at ceiling). Every deviation is logged.</p>
            <Link className="more" href="/benchmark/">See the results →</Link>
          </div>
        </div>
        <div className="btns">
          <a className="btn act" href={research.href}>Research report · PDF</a>
          <Link className="btn ghost" href="/reports/">All reports</Link>
        </div>
      </section>

      <section className="band grid12">
        <div style={{ gridColumn: "span 4" }}><Sec n={3}>Why now</Sec></div>
        <div style={{ gridColumn: "span 8", paddingTop: 40 }}>
          {THESIS.why.map((p, i) => <p key={i} style={{ margin: "0 0 16px", maxWidth: "68ch", fontSize: i === 0 ? 20 : 14, lineHeight: i === 0 ? "28px" : "22px" }}>{p}</p>)}
        </div>
      </section>

      <section className="band">
        <Sec n={4}>Research programmes · chosen by Orion and cdm</Sec>
        <div className="cards">
          {RESEARCH.map((w, i) => (
            <div className="card" key={w.id}>
              <div className="head"><Icon name={PROGRAMME_ICON[i]!} size={16} />Programme</div>
              <div className="big num">0{i + 1}</div>
              <h3>{w.title}</h3>
              <p>{w.oneLine}</p>
              <Link className="more" href={`/research/${w.id}/`}>Read proposal →</Link>
            </div>
          ))}
        </div>
        <p className="mute" style={{ marginTop: 16, maxWidth: "110ch" }}>
          Orion pick: <strong>{short(r, r.orion.winner)}</strong> · cdm commit: <strong>{short(r, r.cdm.commit)}</strong>, with Orion's pick as its innovation bet · unsettled: {r.cdm.escalate.map((id) => short(r, id)).join(" vs ")} (EVPI {r.cdm.evpi.toFixed(2)}) · <Link href="/research/">all 14 directions</Link>
        </p>
      </section>

      <section className="band">
        <Sec n={5}>Frameworks</Sec>
        <div className="cards" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))" }}>
          {FRAMEWORKS.map((w) => (
            <div className="card" key={w.id}>
              <div className="head">{w.kicker.replace("Framework · ", "")}</div>
              <h3>{w.title}</h3>
              <p>{w.oneLine}</p>
              <Link className="more" href={`/frameworks/${w.id}/`}>Open →</Link>
            </div>
          ))}
        </div>
        <p className="mute" style={{ marginTop: 16 }}>
          Orion pick: <strong>{short(f, f.orion.winner)}</strong> · cdm commit: <strong>{short(f, f.cdm.commit)}</strong> · both engines rank these two at the top.
        </p>
      </section>

      <section className="band grid12">
        <div style={{ gridColumn: "span 4" }}>
          <Sec n={6}>Working tools</Sec>
          <p style={{ maxWidth: "32ch", margin: "0 0 24px" }}>Every framework has a working implementation that runs in your browser on a real agent-warden log. Nothing is uploaded.</p>
          <Link className="btn act" href="/tools/">Open the tools</Link>
        </div>
        <div style={{ gridColumn: "span 8" }}>
          <Sec n={7}>Built so far · agent-warden</Sec>
          <div className="cards" style={{ gridTemplateColumns: "1fr 1fr" }}>
            {BUILT.map(([icon, h, p]) => (
              <div className="card" key={h}>
                <div className="head"><Icon name={icon} size={16} />{h}</div>
                <p style={{ margin: 0 }}>{p}</p>
              </div>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
}
