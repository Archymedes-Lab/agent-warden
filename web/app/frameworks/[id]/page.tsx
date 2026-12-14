import { notFound } from "next/navigation";
import { Article } from "@/components/Article";
import { FRAMEWORKS, PAGE_FOR } from "@/lib/content";
import { DECISIONS, combined } from "@/lib/decisions";

export const dynamicParams = false;
export function generateStaticParams() { return FRAMEWORKS.map((w) => ({ id: w.id })); }

export async function generateMetadata({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const w = FRAMEWORKS.find((x) => x.id === id);
  return { title: w?.title, description: w?.oneLine };
}

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const w = FRAMEWORKS.find((x) => x.id === id);
  if (!w) notFound();
  const decisionId = Object.entries(PAGE_FOR).find(([, p]) => p === `/frameworks/${id}/`)?.[0];
  const row = combined(DECISIONS.frameworks).find((r) => r.id === decisionId);
  const rank = row ? (
    <div className="rankbox" style={{ marginTop: 24 }}>
      <div className="kicker">How it ranked</div>
      <p>Orion · {row.orion?.stage} · {row.orion?.score.toFixed(2)}<br />cdm · #{row.cdm?.rank} · E[U] {row.cdm?.mean.toFixed(2)}<br />gate · {row.cdm?.status}</p>
    </div>
  ) : null;
  const i = FRAMEWORKS.findIndex((x) => x.id === id);
  const n = FRAMEWORKS[(i + 1) % FRAMEWORKS.length]!;
  return <Article w={w} rank={rank} next={{ href: `/frameworks/${n.id}/`, title: n.title }} />;
}
