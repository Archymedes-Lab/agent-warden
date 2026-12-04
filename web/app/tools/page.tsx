import Link from "next/link";
import { PageHead } from "@/components/PageHead";
import { Icon, Sec } from "@/components/ui";
import { TOOLS } from "@/lib/site";
import { LegacyToolRedirect } from "./Tools";

export const metadata = { title: "Tools", description: "Working implementations of each framework: proof checker, provenance forensics, runtime safety case, constraint half-life, trust boundaries and OIL." };

export default function ToolsIndex() {
  return (
    <div className="page">
      <LegacyToolRedirect />
      <PageHead label="Tools" title="Working instruments" lede="Each framework runs in your browser on a real agent-warden log. Nothing is uploaded." />
      <Sec n={2}>Instruments</Sec>
      <div className="cards">
        {TOOLS.map((t, i) => (
          <Link className="card card-link" key={t.id} href={t.href}>
            <div className="head"><Icon name={t.icon ?? "tool"} size={16} />{t.framework}</div>
            <div className="big num">0{i + 1}</div>
            <h3>{t.title}</h3>
            <p>{t.blurb}</p>
            <span className="more">Open →</span>
          </Link>
        ))}
      </div>
    </div>
  );
}
