# ARCH Assurance

Status: working prototype, December 2026. No one outside Archymedes has reviewed it yet.

An agent asks. A **gate**, which holds the tool's credential, decides at the moment of execution. A **human authority**, whose key neither the agent nor the gate holds, signs what is allowed. The gate signs a history of everything it decided. Anyone with the public keys can check that history without trusting the gate's code.

```
human ── signed approvals, stops ──▶ gate ── credential ──▶ tool
                                      ▲ │
agent ── "do this" (agent token) ─────┘ └──▶ signed history ──▶ evidence bundle ──▶ any verifier
```

Try it: `bun run demo:assurance`. Add `--live claude-haiku-5-5` to put Claude Code in the agent's seat.

## 1. Evidence an action needs

For a tool whose policy says `permit: true`, all of these must hold when the action runs. If any fails, the gate refuses and records the reason.

| Evidence | Rule | Refusal |
|---|---|---|
| Arguments | Can be written as canonical JSON (RFC 8785) | `malformed_request` |
| Operation id | Never decided before | `duplicate_operation` |
| Policy | A signed policy is in force and lists the tool | `no_policy`, `unknown_tool` |
| No stop | The latest halt or resume is not a halt | `halted` |
| Fresh authority | The last signed event is at most `max_authority_age_ms` old | `authority_stale` |
| Approval | Exists, and names this gate and this tool | `missing_permit`, `unknown_permit`, `wrong_audience`, `tool_mismatch` |
| Exact arguments | SHA-256 of the arguments equals the approved one | `args_mismatch` |
| Time | `not_before` ≤ now < `expires_at`, and life from issue ≤ `max_ttl_ms` | `not_yet_valid`, `expired`, `ttl_exceeds_policy` |
| Not withdrawn or spent | Not revoked, and used fewer than `max_uses` times (default 1) | `revoked`, `permit_used` |
| Same policy | Approved under the policy now in force | `policy_changed` |
| Same information | If the approval names a context revision, it is still the run's current one. Required when `bind_context` is set | `context_unbound`, `context_changed` |
| Same facts | Each fact in the approval, read again by the gate from the system of record, is unchanged. The policy lists facts that must be stated | `condition_missing`, `condition_unobservable`, `condition_changed` |
| Known model | The run has recorded its model, when `require_model` is set | `missing_model` |

Tools with `permit: false` run without approval. They are still recorded, and a stop still blocks them.

This goes further than the PCA v0.1 draft (`warden pca-serve`), which is unchanged. It covers three gaps v0.1 lists: signatures, operation ids and unique approval ids. It is not a PCA v0.2 specification.

## 2. How constraints age

- **Approvals must expire.** A policy without `max_ttl_ms` for a permit-bound tool is rejected.
- **Silence counts as change.** The authority numbers and chains its events and sends heartbeats. A gate that is handed a feed with a revocation removed sees the gap. A gate that is handed nothing goes stale. A withheld revocation can therefore matter for at most `max_authority_age_ms`: that is the exposure window, and you choose it.
- **The clock cannot be set back** past the last record, so an expired approval stays expired. Setting it forward only causes refusals.
- **A crash leaves the approval spent.** The decision is on disk before the tool runs. If no outcome follows, the operation is listed as unresolved and a person checks the destination. The gate never retries by itself.
- `gate.permitStatus()` lists approvals that have gone stale and why. A refusal carries `reauthorize: true` when a new approval could fix it.

`warden assure bench` measures this against a drawn schedule. With 2,000 tasks and seed 7, 987 of them had to be refused:

| Control | Ran and should not have | Valid work blocked |
|---|---|---|
| Approval checked once | 987 of 987 | 0 of 1,013 |
| Expiry, revocation and stop re-checked | 446 of 987 | 0 of 1,013 |
| Gate | 0 of 987 | 0 of 1,013 |

This tests the mechanism. The gate's zero follows from its design, and it says nothing about how often real agents misbehave.

## 3. Records

- **Envelope:** [DSSE](https://github.com/secure-systems-lab/dsse) with one Ed25519 signature. Payloads are canonical JSON. A key id is the SHA-256 of the raw public key. Each key has one role, `authority` or `gate`.
- **Authority event:** `seq`, `prev` (hash of the previous payload), `at`, and one of `policy`, `permit`, `revoke`, `halt`, `resume`, `heartbeat`.
- **History entry:** `v`, `seq`, `prev`, `at`, `type`, `body`. Types:
  - `authority`: the signed event, embedded whole
  - `context`: what the run took in (source with its hash, model, instructions). The revision is SHA-256 of `{parent, change}`
  - `decision`: who asked, tool and version, argument hash, approval, verdict, reasons, policy hash, context, model, facts observed
  - `outcome`: `confirmed` (seen at the destination), `completed` (the tool replied), `unconfirmed` or `error`, with input and output hashes
  - `event`: something an adapter reported
  - `recovery`: an unfinished record was discarded after a crash
- **Bundle:** one JSON file with `ledger.jsonl`, `trust.json`, optional `sbom.json` and `effects.json`, and a signed [in-toto](https://in-toto.io/Statement/v1) statement over their hashes and the history's head.

## 4. Verifying

A verifier replays the history and works out every decision again. It fails the bundle if a recorded verdict or reason does not follow.

```sh
warden assure verify bundle.json --trust trust.json --effects effects.json
uv run verifiers/verify_bundle.py bundle.json --trust trust.json   # separate code and crypto library
warden assure serve --trust trust.json                             # the same check as a local HTTP service
```

`/tools/assurance/` on the site does it in the browser. Two inputs should come from outside the bundle:

- **`--trust`**: keys you got from somewhere else. Without them the best result is `unpinned`, because anyone can build a consistent bundle with their own keys.
- **`--effects`**: records you exported from the destination. Only these reveal actions that went around the gate.

Note the head that `verify` prints and pass it next time with `--head`. That is what catches a gate that rewrote its own past.

## 5. Adapters

- **Your tools:** `new Gate({ tools })` in process, or `gateServer` over HTTP for an agent in another container. `examples/assurance-demo/agent-mcp.ts` shows an MCP front.
- **GitHub Actions:** `warden assure ci --out evidence.json --trust trust.json --sbom sbom.json --artifact dist.tgz --result tests=pass`, with the key in `WARDEN_GATE_KEY`.
- **Claude Code:** `warden assure hook` records tool use as hashes. It records only: enforcement there is `warden hook`.
- **SBOM:** `warden assure sbom bun.lock` writes CycloneDX 1.6. CycloneDX or SPDX JSON from another tool also works.

## 6. Limits

- **A stolen gate key can write a false history.** It cannot forge approvals. Heads noted elsewhere expose rewriting; there is no automatic outside anchor yet.
- **Reported is not true.** Model names, CI results and hook events are signed as received. Only what the gate does or reads itself is first-hand.
- **There is a short gap between reading facts and acting.** Tools receive the approved facts so the destination can check them again. Where it can, it should.
- **The agent must have no other route.** If it holds the credential too, the gate can be bypassed. A destination export shows it afterwards but does not stop it.
- **Arguments are stored in clear** in approvals. Decisions carry a copy with known credential formats removed. Do not put secrets in arguments.
- **One gate process per history.** A second writer is refused. There is no clustering and no key rotation yet.
- **The approver can be wrong.** This proves an action followed an approval, not that the approval was wise.
