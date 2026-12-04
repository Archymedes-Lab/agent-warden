import Link from "next/link";
import { notFound } from "next/navigation";
import { PageHead } from "@/components/PageHead";
import { FRAMEWORKS, RESEARCH } from "@/lib/content";
import { TOOLS } from "@/lib/site";
import { ToolView } from "../Tools";

export const dynamicParams = false;
export function generateStaticParams() { return TOOLS.map((t) => ({ tool: t.id })); }

export async function generateMetadata({ params }: { params: Promise<{ tool: string }> }) {
  const { tool } = await params;
  const t = TOOLS.find((x) => x.id === tool);
  return { title: t?.title, description: t?.blurb };
}

export default async function ToolPage({ params }: { params: Promise<{ tool: string }> }) {
  const { tool } = await params;
  const t = TOOLS.find((x) => x.id === tool);
  if (!t) notFound();
  const docs = [...RESEARCH.map((w) => ({ w, base: "research" })), ...FRAMEWORKS.map((w) => ({ w, base: "frameworks" }))].filter(({ w }) => w.tool === tool);
  return (
    <div className="page">
      <PageHead label={`Tool · ${t.framework}`} title={t.title} lede={t.blurb}>
        {docs.length > 0 && (
          <p className="mute" style={{ marginTop: 16 }}>Background: {docs.map(({ w, base }, i) => <span key={w.id}>{i > 0 && " · "}<Link href={`/${base}/${w.id}/`}>{w.title}</Link></span>)}</p>
        )}
      </PageHead>
      <ToolView id={tool} />
    </div>
  );
}
