import data from "@/data/decisions.json";

export interface Ranked {
  id: string; label: string; short: string;
  orion: { score: number; stage: "group" | "semifinal" | "final" | "winner" } | null;
  cdm: { rank: number; mean: number; cvar: number; pBest: number; status: string } | null;
}
export interface Decision {
  orion: { winner: string; verdict: string; stable: boolean; runs: string[]; final: { id: string; score: number }[]; drivers: { label: string; impact: number }[] };
  cdm: { commit: string; innovation: string; evpi: number; escalate: string[]; portfolio: Record<string, number>; baselineRank: number };
  options: Ranked[];
}
export const DECISIONS = data as unknown as { runAt: string; criteria: { id: string; label: string; weight: number }[]; research: Decision; frameworks: Decision };

const STAGE = { winner: 4, final: 3, semifinal: 2, group: 1 } as const;
/** Combined order: mean of the two ranks (Orion by bracket stage then score; cdm by expected utility). */
export function combined(d: Decision): (Ranked & { orionRank: number; combined: number })[] {
  const orionSorted = [...d.options].sort((a, b) => (STAGE[b.orion?.stage ?? "group"] - STAGE[a.orion?.stage ?? "group"]) || ((b.orion?.score ?? -99) - (a.orion?.score ?? -99)));
  const oRank = new Map(orionSorted.map((o, i) => [o.id, i + 1]));
  // cdm ranks include the baseline; re-rank without it so both scales match.
  const cdmSorted = [...d.options].sort((a, b) => (a.cdm?.rank ?? 99) - (b.cdm?.rank ?? 99));
  const cRank = new Map(cdmSorted.map((o, i) => [o.id, i + 1]));
  return d.options
    .map((o) => ({ ...o, orionRank: oRank.get(o.id)!, cdm: o.cdm ? { ...o.cdm, rank: cRank.get(o.id)! } : null, combined: (oRank.get(o.id)! + cRank.get(o.id)!) / 2 }))
    .sort((a, b) => a.combined - b.combined || a.orionRank - b.orionRank);
}
