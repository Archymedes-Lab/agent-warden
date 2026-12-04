import Link from "next/link";
import { combined, type Decision } from "@/lib/decisions";
import { DIRECTION_NOTES, PAGE_FOR } from "@/lib/content";

const stageTag = (s?: string) =>
  s === "winner" ? <span className="tag acc">Winner</span> : s === "final" ? <span className="tag ok">Final</span> : s === "semifinal" ? <span className="tag mute">Semifinal</span> : <span className="tag mute">Group</span>;

export function RankTable({ d, prefix = "R" }: { d: Decision; prefix?: string }) {
  const rows = combined(d);
  const maxEU = Math.max(...rows.map((r) => r.cdm?.mean ?? 0));
  return (
    <div className="scroll-x"><table className="rank">
      <thead>
        <tr><th>ID</th><th>Direction</th><th>Orion</th><th className="r hide-sm">Orion score</th><th className="r">cdm rank</th><th className="hide-sm">cdm E[U]</th><th className="hide-sm">cdm gate</th></tr>
      </thead>
      <tbody>
        {rows.map((r, i) => (
          <tr key={r.id}>
            <td className="id">{prefix}-{String(i + 1).padStart(2, "0")}</td>
            <td>
              {PAGE_FOR[r.id] ? <Link href={PAGE_FOR[r.id]!}><strong>{r.short}</strong></Link> : <strong>{r.short}</strong>}
              {r.id === d.cdm.commit && <> <span className="tag ok">cdm commit</span></>}
              {r.id === d.cdm.innovation && <> <span className="tag warn">cdm innovation bet</span></>}
              <div className="mute">{DIRECTION_NOTES[r.id]}</div>
            </td>
            <td>{stageTag(r.orion?.stage)}</td>
            <td className="r num hide-sm">{r.orion?.score.toFixed(2)}</td>
            <td className="r num">{r.cdm?.rank}</td>
            <td className="num hide-sm" style={{ minWidth: 110 }}>{r.cdm?.mean.toFixed(2)}<div className="bar"><i style={{ width: `${((r.cdm?.mean ?? 0) / maxEU) * 100}%` }} /></div></td>
            <td className="hide-sm">{r.cdm && <span className={`tag ${r.cdm.status === "clear" ? "ok" : r.cdm.status === "verify" ? "warn" : "bad"}`}>{r.cdm.status}</span>}</td>
          </tr>
        ))}
      </tbody>
    </table></div>
  );
}
