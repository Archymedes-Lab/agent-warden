/** The gate process: the only holder of the bank credential. It has no authority key, so it cannot approve anything. */
import { readFileSync } from "node:fs";
import { type Effect, exportBundle, Gate, gateServer, makeTrust, recordSbom, sbomFromLockfile, signerFromPem, type Json } from "../../src/assurance/index.ts";

const env = process.env as Record<string, string>;
const signer = signerFromPem(readFileSync(env.GATE_KEY_FILE!, "utf8"), "gate", "payments-gate");
const trust = makeTrust(JSON.parse(readFileSync(env.TRUST_FILE!, "utf8")).keys);
const bank = async (path: string, init: RequestInit = {}) => {
  const r = await fetch(`${env.BANK_URL}${path}`, { ...init, headers: { authorization: `Bearer ${env.BANK_TOKEN}` } });
  if (!r.ok) throw new Error(`bank answered ${r.status}`);
  return r.json();
};
const effects = async () => (await (await fetch(`${env.BANK_URL}/effects`, { headers: { authorization: `Bearer ${env.BANK_AUDIT_TOKEN}` } })).json()) as Effect[];

const gate = new Gate({
  signer, trust, ledgerPath: env.LEDGER_FILE,
  tools: {
    read_invoice: { version: "1.0.0", run: ({ invoice }) => bank(`/invoices/${encodeURIComponent(String(invoice))}`), source: ({ invoice }) => `bank:invoices/${invoice}` },
    pay_invoice: {
      version: "1.0.0",
      observe: async ({ invoice }) => { const i = (await bank(`/invoices/${encodeURIComponent(String(invoice))}`)) as Record<string, Json>; return { payee_on_file: i.payee_account!, amount_due: i.amount_cents! }; },
      run: (args, { operation }) => bank("/pay", { method: "POST", body: JSON.stringify({ operation, args }) }),
      confirm: async (_args, _out, operation) => (await effects()).some((e) => e.operation === operation),
    },
  },
});
const sbom = sbomFromLockfile(readFileSync(new URL("../../bun.lock", import.meta.url), "utf8"), { name: "payments-gate", version: "1.0.0" });
recordSbom(gate, sbom);
const server = gateServer(gate, { agentToken: env.AGENT_TOKEN!, auditorToken: env.AUDITOR_TOKEN!, bundle: () => exportBundle(gate, signer, trust, { sbom }) });
server.listen(0, "127.0.0.1", () => console.log((server.address() as { port: number }).port));
