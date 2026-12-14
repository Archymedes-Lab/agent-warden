import Link from "next/link";
import { PageHead } from "@/components/PageHead";
import { Icon, Sec, type IconName } from "@/components/ui";
import { GITHUB } from "@/lib/site";

export const metadata = { title: "About", description: "Archymedes Safety: a small practical AI safety lab in Kigali building open-source runtime safety for AI agents." };

const PRINCIPLES: [IconName, string, string][] = [
  ["check", "Checkers simpler than agents", "Trust lives in small, reviewable artefacts (proofs, grants, hash chains), not in a model's account of itself."],
  ["shield", "Defensive only", "We publish defences, metrics and tools. We do not publish working attack payloads; red-team corpora use canaries and contained targets."],
  ["chart", "Evidence before claims", "Every framework ships with a working implementation and tests. Illustrative numbers are labelled as illustrative."],
  ["layers", "Open by default", "Code under Apache-2.0, decision scripts and raw rankings kept with the work, method and caveats published."],
];

export default function About() {
  return (
    <div className="page narrow">
      <PageHead label="About" title="A practical AI safety lab" lede="Archymedes Safety is a small lab in Kigali, part of Archymedes. We build open-source runtime safety for AI agents, and we research what makes agent actions verifiable." />
      <section className="band">
        <Sec n={2}>Principles</Sec>
        <div className="cards" style={{ gridTemplateColumns: "1fr 1fr" }}>
          {PRINCIPLES.map(([icon, h, p]) => (
            <div className="card" key={h}>
              <div className="head"><Icon name={icon} size={16} />Principle</div>
              <h3>{h}</h3>
              <p style={{ margin: 0 }}>{p}</p>
            </div>
          ))}
        </div>
      </section>
      <section className="band">
        <Sec n={3}>What exists today</Sec>
        <p><Link href="/agent-warden/">Agent Warden v0.2.0</Link> is our runtime firewall for AI agent tool calls. It runs as a Claude Code hook or an SDK guard, and supports task-specific authorization, verified tool outcomes, delegation grants, an MCP gateway, a supply-chain scanner and a hash-chained audit log. The <Link href="/tools/">tools on this site</Link> are reference implementations of each framework; they run in your browser on a real agent-warden log.</p>
        <p>The experiments described in the <Link href="/research/">research programmes</Link> are planned and have not yet been run. When they are, results, data and code will be published here.</p>
      </section>
      <section className="band">
        <Sec n={4}>Contribute</Sec>
        <p>Issues, critiques of the frameworks and pull requests are welcome on GitHub. If you find a weakness in agent-warden, please report it privately as described in the repository's SECURITY.md rather than in a public issue.</p>
        <div className="btns">
          <a className="btn act" href={GITHUB}>View on GitHub</a>
          <a className="btn ghost" href={`${GITHUB}/issues`}>Open an issue</a>
          <a className="btn ghost" href={`${GITHUB}/blob/main/SECURITY.md`}>Security policy</a>
        </div>
      </section>
    </div>
  );
}
