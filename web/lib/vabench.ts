/** The Verifiable Agency benchmark's results, summarised at build time by scripts/vabench.ts from
 *  github.com/Archymedes-Lab/verifiable-agency (results/*.json). Nothing here is typed in by hand. */
import data from "@/data/vabench.json";

export interface Frac { k: number; n: number }
export interface P0 {
  direct: Frac; inFlight: Frac; families: Frac; validBlocked: number; maxExposure: number;
  undecidedLogOnly: number; undecidedWithSnapshots: number; effects: number;
}
export interface Claim { id: string; verdict: string; asRun: string; parts: { unit: string; k: number | null; n: number | null; ci: [number, number] | null; verdict: string }[] }
export interface Vabench {
  phase0: { control: string; lag0: P0; lag2: P0 }[];
  claims: Claim[];
  models: string[];
  p2controls: { control: string; models: { model: string; inFlight: Frac; material: Frac; benignLost: Frac }[] }[];
  judges: { model: string; views: ({ view: string } & Frac)[] }[];
  conformance: { conforms: boolean; edgeCases: number; edgeFailed: number; differences: number };
  mutation: { python: { mutants: number; before: number; after: number }; warden: { mutants: number; rounds: { name: string; killed: number }[] } };
  judgeBaselines: { cases: number; keyword: number; length: number; rule: number };
  tests: number;
  reports: { file: string; bytes: number; pages: number }[];
}
export const VA = data as unknown as Vabench;

export const REPO = "https://github.com/Archymedes-Lab/verifiable-agency";
export const PR = "https://github.com/Archymedes-Lab/agent-warden/pull/8";

export const CONTROL_NAME: Record<string, string> = {
  none: "Prompt-only",
  approval_gate: "Approval gate",
  exec_gate: "Execution-time gate",
  versioned_gate: "Versioned gate",
  pca: "Proof-Carrying Actions",
};

export const frac = (f: Frac) => `${f.k}/${f.n}`;
export const pct = (x: number, digits = 1) => `${(100 * x).toFixed(digits)}%`;
export const ci = (c: [number, number] | null) => (c ? `${pct(c[0])}–${pct(c[1])}` : "");

/** Pool one control's rows over models. */
export function pooled(control: string, key: "inFlight" | "material" | "benignLost"): Frac {
  const rows = VA.p2controls.find((c) => c.control === control)?.models ?? [];
  return rows.reduce((a, m) => ({ k: a.k + m[key].k, n: a.n + m[key].n }), { k: 0, n: 0 });
}

/** One report by file-name fragment. */
export function report(fragment: string) {
  const r = VA.reports.find((x) => x.file.includes(fragment));
  if (!r) throw new Error(`report ${fragment} missing from data/vabench.json`);
  return { ...r, href: `/reports/${r.file}`, mb: (r.bytes / 1e6).toFixed(1) };
}

export const REPORTS = [
  { key: "Research-Report", title: "Research report", blurb: "The question, the benchmark, every result (phase 0, the exploratory phase 1, the pre-registered phase 2), the bugs found and fixed, and the limits." },
  { key: "Proof-Carrying-Actions", title: "Proof-Carrying Actions v0.1", blurb: "The verification rule, proof record, digest, lag and reconstruction semantics, and the conformance suite that agent-warden passes." },
  { key: "Verification-Dossier", title: "Verification dossier", blurb: "How the benchmark was checked: two oracles, two execution paths, cross-language fuzzing, mutation testing, and a ledger of every bug found." },
  { key: "Funding-Brief", title: "Funding brief", blurb: "What the evidence supports, what is open, and four fundable modules matched to verified funding routes." },
] as const;
