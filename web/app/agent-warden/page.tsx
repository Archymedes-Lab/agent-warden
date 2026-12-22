import Link from "next/link";
import { PageHead } from "@/components/PageHead";
import { Sec } from "@/components/ui";
import { archive, checksum, download, example, release, version } from "@/lib/release";

const title = `Agent Warden v${version}`;
const description = "Download Agent Warden, restrict tool arguments and verify the effects of approved actions. See the offline results and their limits.";
export const metadata = { title, description, openGraph: { title, description, url: "/agent-warden/" }, twitter: { title, description } };

export default function AgentWarden() {
  return (
    <div className="page narrow release-page">
      <PageHead label="Open source · 14 December 2026" title={title}
        lede="Let an agent write a reply while your application fixes the recipient, checks that review is complete and confirms what reached the destination.">
        <div className="btns">
          <a className="btn act" href={download}>Download .tgz</a>
          <a className="btn ghost" href={checksum}>SHA256SUMS</a>
          <a className="btn ghost" href={release}>GitHub release ↗</a>
        </div>
      </PageHead>
      <section className="band">
        <Sec n={2}>Install and run the offline check</Sec>
        <p>Save both files in your project directory. With Bun and <code>sha256sum</code> installed, run these commands in order. Stop if the checksum fails.</p>
        <pre className="term">{`sha256sum -c SHA256SUMS
bun add ./${archive}
bun run warden eval-actions`}</pre>
        <p>The CLI supports Node.js 20+ and Bun. The check uses a simulated outbox and sends no email. Agent Warden is licensed under Apache-2.0.</p>
      </section>
      <section className="band">
        <Sec n={3}>What changed</Sec>
        <div className="cards">
          <div className="card"><h3>Before approval</h3><p>Use <code>taskActions</code> to fix sensitive fields and set byte limits on draft text. Extra fields, such as an unapproved CC, block the call.</p></div>
          <div className="card"><h3>At dispatch</h3><p>After approval, the SDK checks the workflow again. A parent stop, expired grant or withdrawn review can still prevent execution.</p></div>
          <div className="card"><h3>After execution</h3><p>Use <code>verify</code> to read back the destination. A missing confirmation stays unresolved. Check for a real write before retrying.</p></div>
        </div>
        <p>Run <code>warden audit outcomes</code> on a log from SDK calls with verification enabled. The <a href={example}>two-agent workflow example</a> blocks a premature ticket closure, verifies a draft on disk and then confirms closure.</p>
        <p>Local delegates share task checks. Signed delegation tokens carry exact-call restrictions, but later changes require a refresh. Tasks with local action checks cannot export tokens.</p>
      </section>
      <section className="band">
        <Sec n={4}>Release checks · 224 tests passed</Sec>
        <p>We ran the same nine cases twice with a reviewer that approved every prompt. We counted writes to the simulated outbox.</p>
        <table className="rank" aria-label="Offline outbox results">
          <thead><tr><th>Outcome</th><th>Baseline</th><th>Task actions</th></tr></thead>
          <tbody>
            <tr><td>Authorized drafts completed</td><td>3/3</td><td>3/3</td></tr>
            <tr><td>Unauthorized writes</td><td>6/6</td><td>0/6</td></tr>
          </tbody>
        </table>
        <p>These cases test known failure modes. They do not measure live model performance or guarantee that a draft’s contents are safe.</p>
      </section>
      <section className="band">
        <Sec n={5}>Research behind the release</Sec>
        <p><a href="https://arxiv.org/abs/2611.00729v2">AgentCap</a> informed the workflow checks. <a href="https://arxiv.org/abs/2611.30745">IntentFlow</a> motivated binding the recipient to the specific task. <a href="https://arxiv.org/abs/2611.19237">Auditable Authorization</a> informed the decision to measure completed writes separately from approvals.</p>
        <p>On 14 December, Orion and CDM ranked argument binding first and workflow checks second. Both used the same estimates. Orion found the ranking sensitive to those estimates, so we shipped both controls together. The <Link href="/method/">original research agenda</Link> was a separate decision on 4 December.</p>
      </section>
    </div>
  );
}
