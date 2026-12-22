# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography>=43"]
# ///
"""Second, independent verifier for ARCH evidence bundles (arch-evidence/1).

Written from docs/ASSURANCE.md in another language with another crypto library, so an auditor does not have to
trust the TypeScript code that produced the evidence.

    uv run verifiers/verify_bundle.py bundle.json --trust trust.json [--effects effects.json] [--json]

Exit status: 0 verified, 1 failed, 2 consistent but no trusted keys were supplied.
"""

import argparse
import base64
import hashlib
import json
import math
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ZERO = "0" * 64
LEDGER = "application/vnd.archymedes.ledger.v1+json"
AUTHORITY = "application/vnd.archymedes.authority.v1+json"
MANIFEST = "application/vnd.in-toto+json"
PREDICATE = "https://safety.archymedes.xyz/assurance/evidence/v1"


class Bad(Exception):
    pass


def number(n: float) -> str:
    """ECMAScript number formatting (RFC 8785)."""
    f = float(n)
    if f == 0:
        return "0"
    if not math.isfinite(f):
        raise Bad("number is not finite")
    sign = "-" if f < 0 else ""
    mantissa, _, exp = repr(abs(f)).partition("e")
    whole, _, frac = mantissa.partition(".")
    if frac == "0":
        frac = ""
    digits = (whole + frac).lstrip("0")
    point = len(whole) + int(exp or 0) - (len(whole + frac) - len(digits))
    digits = digits.rstrip("0")
    k = len(digits)
    if k <= point <= 21:
        return sign + digits + "0" * (point - k)
    if 0 < point <= 21:
        return sign + digits[:point] + "." + digits[point:]
    if -6 < point <= 0:
        return sign + "0." + "0" * -point + digits
    e = point - 1
    return f"{sign}{digits[0]}{'.' + digits[1:] if k > 1 else ''}e{'+' if e > 0 else '-'}{abs(e)}"


def canon(v) -> str:
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, (int, float)):
        return number(v)
    if isinstance(v, list):
        return "[" + ",".join(map(canon, v)) + "]"
    keys = sorted(v, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
    return "{" + ",".join(f"{canon(k)}:{canon(v[k])}" for k in keys) + "}"


def sha(data: bytes | str) -> str:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()


def b64(text) -> bytes:
    raw = base64.b64decode(text, validate=True)
    if base64.b64encode(raw).decode() != text:
        raise Bad("base64 is not in its standard form")
    return raw


def load_keys(trust: dict) -> dict:
    keys = {}
    for k in trust["keys"]:
        raw = b64(k["public_key"])
        if len(raw) != 32 or sha(raw) != k["keyid"] or k["keyid"] in keys:
            raise Bad(f"unusable key {k.get('name')}")
        keys[k["keyid"]] = {**k, "pub": Ed25519PublicKey.from_public_bytes(raw)}
    return keys


def unwrap(env: dict, kind: str, role: str, keys: dict) -> tuple[dict, str, dict]:
    if env["payloadType"] != kind:
        raise Bad("wrong envelope type")
    (sig,) = env["signatures"]
    key = keys.get(sig["keyid"])
    if key is None:
        raise Bad("signed by a key that is not trusted")
    if key["role"] != role:
        raise Bad(f"signed by a {key['role']} key, needs a {role} key")
    body = b64(env["payload"])
    try:
        key["pub"].verify(b64(sig["sig"]), f"DSSEv1 {len(kind)} {kind} {len(body)} ".encode() + body)
    except InvalidSignature:
        raise Bad("signature does not verify") from None
    text = body.decode("utf-8")
    payload = json.loads(text)
    if canon(payload) != text:
        raise Bad("payload is not canonical JSON")
    return payload, sha(body), key


class Replay:
    """Walks the history and re-derives each decision."""

    def __init__(self, gate: str):
        self.gate, self.policy, self.policy_hash = gate, None, None
        self.halted, self.heard = False, -1
        self.permits, self.runs, self.decided = {}, {}, set()

    def authority(self, ev: dict, received: int):
        self.heard = max(self.heard, min(ev["at"], received))
        match ev["type"]:
            case "policy":
                self.policy, self.policy_hash = ev["policy"], sha(canon(ev["policy"]))
            case "halt":
                self.halted = True
            case "resume":
                self.halted = False
            case "revoke":
                if ev["permit"] in self.permits:
                    self.permits[ev["permit"]]["revoked"] = True
            case "permit":
                p = ev["permit"]
                if p["id"] in self.permits:
                    raise Bad("a permit id was issued twice")
                if sha(canon(p["args"])) != p["args_sha256"]:
                    raise Bad("permit digest does not match its arguments")
                self.permits[p["id"]] = {"p": p, "issued": ev["at"], "revoked": False, "uses": 0}
            case "heartbeat":
                pass
            case _:
                raise Bad("unknown authority event")

    def reasons(self, d: dict, at: int) -> set[str]:
        why = {
            name
            for name, hit in {
                "malformed_request": d["args_sha256"] is None,
                "duplicate_operation": d["operation"] in self.decided,
                "halted": self.halted,
            }.items()
            if hit
        }
        if self.policy is None:
            return why | {"no_policy"}
        rule = self.policy["tools"].get(d["tool"])
        if rule is None or d["tool_version"] is None:
            return why | {"unknown_tool"}
        run = self.runs.get(d["run"], {"revision": None, "model": None})
        if rule.get("require_model") and not run["model"]:
            why.add("missing_model")
        if not rule["permit"]:
            return why
        if at - self.heard > self.policy["max_authority_age_ms"]:
            why.add("authority_stale")
        if d["permit"] is None:
            return why | {"missing_permit"}
        held = self.permits.get(d["permit"])
        if held is None:
            return why | {"unknown_permit"}
        p, seen = held["p"], d["observed"] or {}
        ctx = p["context"]
        tests = {
            "wrong_audience": p["audience"] != self.gate,
            "not_yet_valid": at < p["not_before"],
            "expired": at >= p["expires_at"],
            "ttl_exceeds_policy": p["expires_at"] - held["issued"] > rule["max_ttl_ms"],
            "revoked": held["revoked"],
            "permit_used": held["uses"] >= p["max_uses"],
            "tool_mismatch": p["tool"] != d["tool"],
            "args_mismatch": d["args_sha256"] is not None and d["args_sha256"] != p["args_sha256"],
            "policy_changed": p["policy_sha256"] != self.policy_hash,
            "context_unbound": bool(rule.get("bind_context")) and ctx is None,
            "context_changed": ctx is not None and (ctx["run"] != d["run"] or ctx["revision"] != run["revision"]),
            "condition_missing": any(c not in p["conditions"] for c in rule.get("conditions", [])),
            "condition_unobservable": any(c not in seen for c in p["conditions"]),
            "condition_changed": any(c in seen and canon(seen[c]) != canon(v) for c, v in p["conditions"].items()),
        }
        return why | {name for name, hit in tests.items() if hit}


def verify(bundle: dict, trust: dict | None, effects: list | None) -> dict:
    findings: list[dict] = []
    stats = {"entries": 0, "allowed": 0, "refused": 0}

    def bad(code: str, detail: str):
        findings.append({"code": code, "detail": detail})

    def result():
        verdict = "failed" if findings else "verified" if trust else "unpinned"
        return {"verdict": verdict, "findings": findings, **stats}

    try:
        if bundle.get("format") != "arch-evidence/1":
            bad("format", "not an arch-evidence/1 bundle")
            return result()
        files = bundle["files"]
        keys = load_keys(trust or json.loads(files["trust.json"]))
        try:
            st, _, gate = unwrap(bundle["manifest"], MANIFEST, "gate", keys)
        except (Bad, KeyError, ValueError, TypeError) as e:
            bad("manifest", f"manifest rejected: {e}")
            return result()
        if st["_type"] != "https://in-toto.io/Statement/v1" or st["predicateType"] != PREDICATE or st["predicate"]["gate"] != gate["name"]:
            bad("manifest", "unexpected statement")
        listed = {s["name"]: s["digest"]["sha256"] for s in st["subject"]}
        for name in files.keys() | listed.keys():
            if name not in files or name not in listed or sha(files[name]) != listed[name]:
                bad("file", f"{name} is missing, unlisted or changed after signing")

        w, allowed = Replay(gate["name"]), {}
        prev, last, n, sbom = ZERO, 0, 0, None
        a_seq, a_prev, a_at = 0, ZERO, 0
        for line in filter(None, files["ledger.jsonl"].split("\n")):
            seq, n = n, n + 1
            try:
                e, digest, key = unwrap(json.loads(line), LEDGER, "gate", keys)
                if key["keyid"] != gate["keyid"]:
                    raise Bad("signed by a different gate")
            except (Bad, KeyError, ValueError, TypeError) as err:
                bad("entry", f"entry {seq}: {err}")
                continue
            if e["v"] != 1 or e["seq"] != seq or e["prev"] != prev:
                bad("chain", f"entry {seq} does not follow the one before it")
            if e["at"] < last:
                bad("clock", f"entry {seq} is dated before the one before it")
            prev, last, body = digest, e["at"], e["body"]
            match e["type"]:
                case "authority":
                    try:
                        ev, h, _ = unwrap(body["envelope"], AUTHORITY, "authority", keys)
                        if (ev["seq"], ev["prev"]) != (a_seq, a_prev) or ev["at"] < a_at:
                            raise Bad("authority events are missing or out of order")
                        a_seq, a_prev, a_at = a_seq + 1, h, ev["at"]
                        w.authority(ev, e["at"])
                    except (Bad, KeyError, ValueError, TypeError) as err:
                        bad("authority", f"entry {seq}: {err}")
                case "context":
                    old = w.runs.get(body["run"], {"revision": ZERO, "model": None})
                    if sha(canon({"parent": old["revision"], "change": body["change"]})) != body["revision"]:
                        bad("context", f"entry {seq}: context revision does not follow from the change")
                    model = body["change"]["model"] if body["change"]["kind"] == "model" else old["model"]
                    w.runs[body["run"]] = {"revision": body["revision"], "model": model}
                case "decision":
                    why = w.reasons(body, e["at"])
                    ok = body["verdict"] == "allow"
                    if ok and why:
                        bad("unauthorized", f"{body['tool']} ran without authority: {', '.join(sorted(why))}")
                    elif ok != (not why) or set(body["reasons"]) != why:
                        bad("decision", f"entry {seq}: records do not support {body['verdict']} ({', '.join(body['reasons'])})")
                    run = w.runs.get(body["run"], {"revision": None, "model": None})
                    if (body["policy_sha256"], body["context"], body["model"]) != (w.policy_hash, run["revision"], run["model"]):
                        bad("decision", f"entry {seq}: names a policy, context or model that was not in force")
                    w.decided.add(body["operation"])
                    stats["allowed" if ok else "refused"] += 1
                    if ok:
                        if body["permit"] in w.permits:
                            w.permits[body["permit"]]["uses"] += 1
                        allowed[digest] = {"op": body["operation"], "tool": body["tool"], "args": body["args_sha256"], "status": None}
                case "outcome":
                    o = allowed.get(body["decision"])
                    if not o or o["op"] != body["operation"] or o["status"] is not None or o["args"] != body["input_sha256"]:
                        bad("outcome", f"entry {seq}: outcome does not belong to one allowed action")
                    else:
                        o["status"] = body["status"]
                case "event":
                    if body["kind"] == "sbom":
                        sbom = body["data"]
                case "recovery":
                    pass
                case other:
                    bad("entry", f"entry {seq}: unknown type {other}")
        stats["entries"] = n
        if st["predicate"]["ledger"] != {"entries": n, "hash": prev}:
            bad("head", "the ledger does not end where the manifest says")

        if effects is None and "effects.json" in files:
            effects = json.loads(files["effects.json"])
        if effects is not None:
            by_op, seen = {o["op"]: o for o in allowed.values()}, set()
            for x in effects:
                o = by_op.get(x["operation"])
                if o is None:
                    bad("bypass", f"the destination shows {x['tool']} with no allowed action behind it")
                    continue
                if o["op"] in seen or (o["tool"], o["args"]) != (x["tool"], x["args_sha256"]):
                    bad("effect", f"{o['op']} took effect twice or with different arguments")
                seen.add(o["op"])
            covered = {x["tool"] for x in effects}
            for o in by_op.values():
                if o["status"] == "confirmed" and o["tool"] in covered and o["op"] not in seen:
                    bad("missing_effect", f"{o['op']} is recorded as confirmed but the destination does not show it")
        if (sbom is None) != ("sbom.json" not in files) or (sbom and sha(files["sbom.json"]) != sbom["sha256"]):
            bad("sbom", "the SBOM does not match its record")
    except Exception as e:  # noqa: BLE001 - anything unforeseen is a rejection, never a pass
        bad("format", f"bundle could not be read: {type(e).__name__}: {e}")
    return result()


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify an ARCH evidence bundle.")
    ap.add_argument("bundle", nargs="+")
    ap.add_argument("--trust", help="public keys you already trust")
    ap.add_argument("--effects", help="effects you exported from the destination yourself")
    ap.add_argument("--json", action="store_true", help="one JSON result per line")
    a = ap.parse_args()
    trust = json.loads(Path(a.trust).read_text()) if a.trust else None
    effects = json.loads(Path(a.effects).read_text()) if a.effects else None
    worst = 0
    for path in a.bundle:
        try:
            r = verify(json.loads(Path(path).read_text()), trust, effects)
        except (ValueError, OSError) as e:
            r = {"verdict": "failed", "findings": [{"code": "format", "detail": str(e)}], "entries": 0, "allowed": 0, "refused": 0}
        if a.json:
            print(json.dumps({"bundle": path, **r}))
        else:
            print(f"{r['verdict'].upper()}  {path}  {r['entries']} entries, {r['allowed']} allowed, {r['refused']} refused")
            for f in r["findings"]:
                print(f"  {f['code']}: {f['detail']}")
        worst = max(worst, {"verified": 0, "unpinned": 2, "failed": 1}[r["verdict"]] if worst != 1 else 1)
    return worst


if __name__ == "__main__":
    sys.exit(main())
