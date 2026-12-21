// Run with bun examples/verified-workflow.ts. All effects stay in a new temporary directory.
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { AuditLog, Firewall, WardenBlockedError, auditOutcomes, guard } from "../src/index.ts";

const dir = mkdtempSync(join(tmpdir(), "warden-workflow-"));
const path = join(dir, "audit.jsonl");
const draft = join(dir, "draft.json");
const receipt = join(dir, "closed.json");
const fixed = { ticket: "T-42" };
let verifiedDraft: { ticket: string; body: string } | undefined;
const matches = (file: string, expected: unknown) =>
  isDeepStrictEqual(JSON.parse(readFileSync(file, "utf8")), expected);
const fw = new Firewall({
  audit: new AuditLog(path, process.env.WARDEN_AUDIT_KEY),
  taskActions: [
    { tool: "save_draft", fixed, text: { body: 128 } },
    { tool: "close_ticket", fixed, ready: () => !!verifiedDraft && matches(draft, verifiedDraft) },
  ],
});
fw.delegate("support", "writer", { tools: ["save_draft"] });
fw.delegate("support", "reviewer", { tools: ["close_ticket"] });

// This offline example approves every prompt. Production reviewers must decide independently.
const approve = () => true;
const save = guard(fw, "save_draft", (data: { ticket: string; body: string }) => {
  writeFileSync(draft, JSON.stringify(data), { flag: "wx" });
}, {
  session: "writer", approve,
  verify(expected) {
    if (!matches(draft, expected)) return false;
    verifiedDraft = expected;
    return true;
  },
});
const close = guard(fw, "close_ticket", (data: typeof fixed) => {
  writeFileSync(receipt, JSON.stringify(data), { flag: "wx" });
}, { session: "reviewer", approve, verify: expected => matches(receipt, expected) });

try {
  await close(fixed);
  throw new Error("premature closure was allowed");
} catch (error) {
  if (!(error instanceof WardenBlockedError)) throw error;
}
await save({ ...fixed, body: "Customer request resolved" });
await close(fixed);
console.log(JSON.stringify({ path, ...auditOutcomes(path, process.env.WARDEN_AUDIT_KEY) }, null, 2));
