import type { Json } from "./canon.ts";
import { sha256 } from "./canon.ts";
import { type Envelope, MANIFEST_TYPE, publicEntry, seal, type Signer, type Trust } from "./dsse.ts";
import type { Gate } from "./gate.ts";
import { readSbom } from "./sbom.ts";

export const BUNDLE_FORMAT = "arch-evidence/1";
export const PREDICATE = "https://safety.archymedes.xyz/assurance/evidence/v1";

/** One effect as the destination system recorded it, exported from that system and not from the gate. */
export interface Effect { operation: string | null; tool: string; args_sha256: string; at?: number }
export interface Bundle { format: typeof BUNDLE_FORMAT; manifest: Envelope; files: Record<string, string> }

/** Attach an SBOM to the history, so the evidence says what software the gate or agent was built from. */
export function recordSbom(gate: Gate, text: string): void {
  gate.event("sbom", "sbom", { sha256: sha256(text), ...readSbom(text) });
}

/** Everything an outsider needs in one JSON file. The signed manifest is an in-toto Statement over the files. */
export function exportBundle(gate: Gate, signer: Signer, trust: Trust, extra: { sbom?: string; effects?: Effect[]; now?: number } = {}): Bundle {
  const files: Record<string, string> = {
    "ledger.jsonl": gate.ledger.text(),
    "trust.json": JSON.stringify({ version: 1, keys: trust.keys.map(publicEntry) }, null, 2) + "\n",
  };
  if (extra.sbom !== undefined) files["sbom.json"] = extra.sbom;
  if (extra.effects) files["effects.json"] = JSON.stringify(extra.effects, null, 2) + "\n";
  const subject = Object.keys(files).sort().map((name) => ({ name, digest: { sha256: sha256(files[name]!) } }));
  const statement = {
    _type: "https://in-toto.io/Statement/v1", subject, predicateType: PREDICATE,
    predicate: { gate: gate.name, created_at: extra.now ?? gate.ledger.now(), ledger: gate.ledger.head as unknown as Json },
  };
  return { format: BUNDLE_FORMAT, manifest: seal(MANIFEST_TYPE, statement, signer), files };
}
