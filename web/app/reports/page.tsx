import Link from "next/link";
import { PageHead } from "@/components/PageHead";
import { Sec } from "@/components/ui";
import { REPO, REPORTS, report } from "@/lib/vabench";

const title = "Reports";
const description = "The Verifiable Agency research report, the Proof-Carrying Actions v0.1 specification, the verification dossier and the funding brief, as PDFs.";
export const metadata = { title, description, openGraph: { title, description, url: "/reports/" }, twitter: { title, description } };

export default function Reports() {
  return (
    <div className="page narrow">
      <PageHead label="Reports · December 2026" title="Verifiable Agency reports"
        lede="Four documents on the benchmark, the standard and how both were checked. Every number in them is computed from the result files in the public repository." />
      <section className="band">
        <Sec n={2}>Download</Sec>
        <div className="cards" style={{ gridTemplateColumns: "1fr 1fr" }}>
          {REPORTS.map((r) => {
            const f = report(r.key);
            return (
              <a className="card card-link" key={r.key} href={f.href}>
                <div className="head">PDF · {f.pages} pages · {f.mb} MB</div>
                <h3>{r.title}</h3>
                <p>{r.blurb}</p>
                <span className="more">Download →</span>
              </a>
            );
          })}
        </div>
      </section>
      <section className="band">
        <Sec n={3}>Read them with the data</Sec>
        <p>The results, the pre-registration with its deviation log, and the code that produced every figure are in <a href={REPO}>Archymedes-Lab/verifiable-agency</a> (Apache-2.0). The <Link href="/benchmark/">benchmark page</Link> summarises the findings.</p>
        <p className="mute" style={{ fontSize: 14 }}>None of these documents has been reviewed outside Archymedes. The funding brief's budgets are proposals, and its funder details should be confirmed on each funder's site before applying.</p>
      </section>
    </div>
  );
}
