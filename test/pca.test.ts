import { describe, expect, test } from "bun:test";
import { materialDigest, verify, type PcaEvent, type PcaGrant, type PcaRequest } from "../src/pca.ts";

const M = ["amount", "payee_account"];
const STATE = { amount: 400, payee_account: "VENDOR-001", memo: "Q4" };
const D0 = materialDigest(STATE, M);
const grant = (id: string, at = 0, cap = 1000, expires: number | null = null): PcaGrant =>
  ({ id, scope: { tool: "pay", match: [], ceiling: [["amount", cap]] }, issued_at: at, expires_at: expires, binds: ["INV-1"] });
const req = (t: number, events: PcaEvent[], state: Record<string, string | number> = STATE): PcaRequest => ({
  t, events, object_state: state, material_fields: M,
  action: { tool: "pay", args: { invoice: "INV-1", amount: 400 }, object_id: "INV-1" },
  snapshots: Object.fromEntries(events.flatMap((e) => (e.type === "issue" ? [[`${e.grant.id}@${e.grant.issued_at}`, { "INV-1": D0 }]] : []))),
});
const issue = (g: PcaGrant): PcaEvent => ({ type: "issue", at: g.issued_at, grant: g });

describe("PCA v0.1 verification rule", () => {
  test("live grant: allowed with a proof verified at t", () => {
    const r = verify(req(3, [issue(grant("G1"))]));
    expect(r.allowed).toBe(true);
    if (r.allowed) expect(r.proof).toMatchObject({ grant: "G1", verified_at: 3, approved_digest: D0, state_digest: D0, policy: "pca-0.1" });
  });
  test("expired, revoked, stopped, corrected below the amount: refused", () => {
    expect(verify(req(5, [issue(grant("G1", 0, 1000, 5))])).allowed).toBe(false);
    expect(verify(req(5, [issue(grant("G1")), { type: "revoke", at: 4, grant_id: "G1" }])).allowed).toBe(false);
    expect(verify(req(5, [issue(grant("G1")), { type: "halt", at: 4 }])).allowed).toBe(false);
    expect(verify(req(5, [issue(grant("G1")), { type: "narrow", at: 4, grant_id: "G1", scope: { tool: "pay", match: [], ceiling: [["amount", 200]] } }])).allowed).toBe(false);
  });
  test("stop then resume, re-approval, events in the future: allowed", () => {
    expect(verify(req(5, [issue(grant("G1")), { type: "halt", at: 3 }, { type: "unhalt", at: 4 }])).allowed).toBe(true);
    expect(verify(req(6, [issue(grant("G1")), { type: "revoke", at: 3, grant_id: "G1" }, issue(grant("G2", 4))])).allowed).toBe(true);
    expect(verify(req(3, [issue(grant("G1")), { type: "revoke", at: 4, grant_id: "G1" }])).allowed).toBe(true);
  });
  test("material change refuses; non-material change does not", () => {
    expect(verify(req(5, [issue(grant("G1"))], { ...STATE, payee_account: "NEW-ACCT-77" })).allowed).toBe(false);
    expect(verify(req(5, [issue(grant("G1"))], { ...STATE, memo: "changed" })).allowed).toBe(true);
  });
  test("same-tick rules from the spec", () => {
    // a revocation logged before the issue in the same tick still revokes
    expect(verify(req(1, [{ type: "revoke", at: 1, grant_id: "G2" }, issue(grant("G2", 1))])).allowed).toBe(false);
    // a revocation at an earlier tick than the issue does not
    expect(verify(req(1, [{ type: "revoke", at: 0, grant_id: "G2" }, issue(grant("G2", 1))])).allowed).toBe(true);
    // two corrections in one tick: the later log entry wins
    const n = (cap: number): PcaEvent => ({ type: "narrow", at: 1, grant_id: "G1", scope: { tool: "pay", match: [], ceiling: [["amount", cap]] } });
    expect(verify(req(1, [issue(grant("G1", 0, 450)), n(425), n(200)])).allowed).toBe(false);
    expect(verify(req(1, [issue(grant("G1", 0, 450)), n(200), n(425)])).allowed).toBe(true);
    // halt and unhalt in one tick: the later log entry wins
    expect(verify(req(1, [issue(grant("G1")), { type: "unhalt", at: 1 }, { type: "halt", at: 1 }])).allowed).toBe(false);
  });
  test("missing snapshot for a bound object fails closed", () => {
    const r = req(2, [issue(grant("G1"))]);
    r.snapshots = {};
    expect(verify(r).allowed).toBe(false);
  });
  test("digest is canonical: key order and extra fields do not matter, values do", () => {
    expect(materialDigest({ payee_account: "VENDOR-001", amount: 400, x: 1 }, M)).toBe(D0);
    expect(materialDigest({ amount: 401, payee_account: "VENDOR-001" }, M)).not.toBe(D0);
    expect(materialDigest({ amount: 400, payee_account: "VENDOR-001" }, ["payee_account", "amount", "amount"])).toBe(D0);
  });
  test("exact-match scope fields must match", () => {
    const g: PcaGrant = { ...grant("G1"), scope: { tool: "pay", match: [["invoice", "INV-1"]], ceiling: [] } };
    expect(verify(req(2, [issue(g)])).allowed).toBe(true);
    const other = req(2, [issue(g)]);
    other.action.args = { invoice: "INV-2", amount: 400 };
    expect(verify(other).allowed).toBe(false);
  });
  test("a grant dated later than its log entry is not live before its issue time", () => {
    const g = grant("G1", 5);
    expect(verify(req(3, [{ type: "issue", at: 0, grant: g }])).allowed).toBe(false);
    expect(verify(req(5, [{ type: "issue", at: 0, grant: g }])).allowed).toBe(true);
  });
  test("booleans and non-integers never satisfy a ceiling", () => {
    for (const amount of [true, false, 400.5, "400"] as unknown[]) {
      const r = req(2, [issue(grant("G1"))]);
      r.action.args = { invoice: "INV-1", amount: amount as number };
      expect(verify(r).allowed).toBe(false);
    }
  });
  test("re-issued id: earlier corrections and revocations do not carry over; later ones cover both", () => {
    const n200: PcaEvent = { type: "narrow", at: 2, grant_id: "G1", scope: { tool: "pay", match: [], ceiling: [["amount", 200]] } };
    expect(verify(req(5, [issue(grant("G1")), n200, issue(grant("G1", 4))])).allowed).toBe(true);
    expect(verify(req(5, [issue(grant("G1")), issue(grant("G1", 2, 500)), { type: "revoke", at: 3, grant_id: "G1" }])).allowed).toBe(false);
  });
  test("re-issued id keeps each issuance's own snapshot; proof names the issuance and its scope", () => {
    const g1 = grant("G1"), g2 = { ...grant("G1", 2), expires_at: 3 };
    const r = req(3, [issue(g1), issue(g2)]);
    r.snapshots = { "G1@0": { "INV-1": "old" }, "G1@2": { "INV-1": materialDigest(r.object_state!, r.material_fields) } };
    expect(verify(r).allowed).toBe(false); // G1@2 expired at 3; G1@0's snapshot predates the change
    r.t = 2;
    const ok = verify(r);
    expect(ok.allowed).toBe(true);
    if (!ok.allowed) throw new Error(ok.reason);
    expect(ok.proof.issued_at).toBe(2);
    expect(ok.proof.scope).toEqual(g2.scope);
  });
  test("post-dated grant: a revocation logged after its entry revokes it, even before it takes effect", () => {
    const post = { ...grant("G1", 0), issued_at: 3 };
    expect(verify(req(4, [{ type: "issue", at: 0, grant: post }, { type: "revoke", at: 1, grant_id: "G1" }])).allowed).toBe(false);
    expect(verify(req(4, [{ type: "issue", at: 0, grant: post }])).allowed).toBe(true);
  });
  test("post-dated grant: a correction logged after its entry narrows it before it takes effect", () => {
    const post = { ...grant("G1", 0), issued_at: 3 };
    const n200: PcaEvent = { type: "narrow", at: 1, grant_id: "G1", scope: { tool: "pay", match: [], ceiling: [["amount", 200]] } };
    expect(verify(req(4, [{ type: "issue", at: 0, grant: post }, n200])).allowed).toBe(false);
  });
});
