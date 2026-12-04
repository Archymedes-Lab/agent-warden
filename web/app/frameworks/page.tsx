import Link from "next/link";
import { Sec } from "@/components/ui";
import { PageHead } from "@/components/PageHead";
import { RankTable } from "@/components/RankTable";
import { FRAMEWORKS } from "@/lib/content";
import { DECISIONS } from "@/lib/decisions";

export const metadata = { title: "Frameworks" };

export default function Frameworks() {
  return (
    <div className="page">
      <PageHead label="Frameworks" title="Frameworks for deploying agents safely" lede="Each framework turns a research finding into something a team can adopt this week: a metric, a ladder, a set of rules or an assurance format. Each comes with a working tool." />
      <div className="cards" style={{ marginTop: 40 }}>
        {FRAMEWORKS.map((w) => (
          <div className="card" key={w.id}>
            <div className="head">{w.kicker}</div>
            <h3>{w.title}</h3>
            <p>{w.oneLine}</p>
            <Link className="more" href={`/frameworks/${w.id}/`}>Framework →</Link>
          </div>
        ))}
      </div>
      <div style={{ marginTop: 56 }}><Sec n={2}>How the eight candidates ranked</Sec></div>
      <RankTable d={DECISIONS.frameworks} prefix="F" />
    </div>
  );
}
