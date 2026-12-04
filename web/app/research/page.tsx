import Link from "next/link";
import { Sec } from "@/components/ui";
import { PageHead } from "@/components/PageHead";
import { RankTable } from "@/components/RankTable";
import { RESEARCH } from "@/lib/content";
import { DECISIONS } from "@/lib/decisions";

export const metadata = { title: "Research" };

export default function Research() {
  return (
    <div className="page">
      <PageHead label="Research" title="Three programmes, fourteen directions ranked" lede="We proposed fourteen directions, each drawn from a gap in late-2026 agent-safety evidence. Two decision engines ranked them on safety impact (0.40), novelty (0.35) and evidence within weeks (0.25)." />
      <div className="cards" style={{ marginTop: 40 }}>
        {RESEARCH.map((w) => (
          <div className="card" key={w.id}>
            <div className="head">{w.kicker}</div>
            <h3>{w.title}</h3>
            <p>{w.oneLine}</p>
            <Link className="more" href={`/research/${w.id}/`}>Proposal →</Link>
          </div>
        ))}
      </div>
      <div style={{ marginTop: 56 }}><Sec n={2}>All directions</Sec></div>
      <p className="mute" style={{ fontSize: 14, maxWidth: "80ch" }}>Order is the mean of the two engines' ranks. Orion ran a bracket of four-option decisions (groups → semifinals → final), so its score is from the furthest round each direction reached. cdm values exact lotteries over calibrated judgments. <em>verify</em> means its gate wants more evidence first. <Link href="/method/">Method and caveats</Link>.</p>
      <RankTable d={DECISIONS.research} />
    </div>
  );
}
