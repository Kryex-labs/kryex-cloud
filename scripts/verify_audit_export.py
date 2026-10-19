#!/usr/bin/env python3
"""Verify a Kryex audit-log export offline.

    python verify_audit_export.py kryex-audit-XXXX.jsonl [--public-key key.pem]

Checks, with nothing but this file and the export:
  1. every event's seal: SHA-256 over all of its fields + the previous event's seal
  2. the chain: numbering with no gaps, each event pointing at the one before it
     (a full export starts from the organization's genesis value)
  3. every checkpoint: signed by the Kryex server's key, and its head matches the chain
  4. the export itself: the closing signature covers every line before it
Signature checks (3, 4) need PyJWT with cryptography (`pip install pyjwt cryptography`);
without them the chain is still fully checked and the script says what it skipped.

Pass --public-key with a copy of the server's public key you kept yourself (Admin console:
Audit log > Integrity > Public key). The key inside the export is only a convenience: an
export forged by someone who controls the server would carry their own key.

Exit code 0 = everything verified, 1 = a problem was found, 2 = the file couldn't be read.
This file deliberately duplicates the seal from app/audit_seal.py (tests keep them equal).
"""
import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone

FORMAT = "kryex-audit-v2"


def genesis(org_id):
    return hashlib.sha256(f"{FORMAT}:genesis:{org_id}".encode()).hexdigest()


def ts_text(ts):
    if isinstance(ts, str):
        ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def canon_payload(payload):
    if isinstance(payload, str):
        payload = json.loads(payload)
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def row_seal(r, seq, seal_prev):
    fields = [FORMAT, r["org_id"], seq, r["id"], ts_text(r["ts"]), r["actor_kind"], r["actor_id"],
              r["kind"], r.get("scope_id") or "", r.get("session_id") or "", canon_payload(r["payload"]),
              r.get("prev_hash") or "", r.get("hash") or "", seal_prev]
    return hashlib.sha256("\n".join(json.dumps(f, ensure_ascii=False) for f in fields).encode("utf-8")).hexdigest()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("export")
    ap.add_argument("--public-key", action="append", default=[],
                    help="PEM file with the server's public key you kept yourself (repeat for keys "
                         "retired by a rotation: checkpoints signed before it use the old key)")
    a = ap.parse_args(argv)
    try:
        with open(a.export, "rb") as f:
            raw_lines = f.read().split(b"\n")
    except OSError as e:
        print(f"cannot read {a.export}: {e}")
        return 2
    raw_lines = [l for l in raw_lines if l.strip()]
    if len(raw_lines) < 2:
        print("not a Kryex audit export (too short)")
        return 2
    try:
        header = json.loads(raw_lines[0])
        end = json.loads(raw_lines[-1])
    except ValueError:
        print("not a Kryex audit export (unreadable first/last line)")
        return 2
    if header.get("format") != "kryex-audit-export/1" or header.get("seal_format") != FORMAT:
        print(f"unsupported export format: {header.get('format')} / {header.get('seal_format')}")
        return 2
    org = header["org_id"]
    pubs = [open(k).read() for k in a.public_key] or (header.get("trusted_public_keys") or [header.get("public_key_pem")])
    try:
        import jwt
    except ImportError:
        jwt = None

    def decode(token):
        last = None
        for k in pubs:
            try:
                return jwt.decode(token, k, algorithms=["RS256"], options={"verify_aud": False})
            except Exception as e:
                last = e
        raise last

    problems, skipped = [], []
    body = hashlib.sha256()
    for l in raw_lines[:-1]:
        body.update(l + b"\n")
    events, checkpoints = [], []
    for l in raw_lines[1:-1]:
        obj = json.loads(l)
        if "event" in obj:
            events.append(obj["event"])
        elif "checkpoint" in obj:
            checkpoints.append(obj["checkpoint"])

    full = not (header.get("range") or {}).get("from")
    prev = genesis(org) if full else (events[0].get("seal_prev") if events else None)
    expect = 1 if full else (int(events[0]["seq"]) if events else 1)
    seals = {}
    for r in events:
        seq = int(r["seq"])
        if seq != expect:
            problems.append(f"event #{expect}: missing (found #{seq} next)")
            expect = seq
        if (r.get("seal_prev") or "") != prev:
            problems.append(f"event #{seq} (id {r['id']}): does not point at the event before it")
        if row_seal(r, seq, r.get("seal_prev") or "") != r.get("seal_hash"):
            problems.append(f"event #{seq} (id {r['id']}): contents no longer match its seal")
        seals[seq] = r.get("seal_hash")
        prev = r.get("seal_hash")
        expect = seq + 1

    if jwt is None:
        skipped.append("checkpoint and export signatures (install pyjwt and cryptography)")
    else:
        for cp in checkpoints:
            try:
                c = decode(cp["token"])
                if c.get("org") != org or int(c.get("seq")) != int(cp["seq"]) or c.get("head") != cp["head"]:
                    problems.append(f"checkpoint #{cp['seq']}: signed values differ from the line")
                elif int(cp["seq"]) in seals and seals[int(cp["seq"])] != cp["head"]:
                    problems.append(f"checkpoint #{cp['seq']}: the chain was changed after it was signed")
            except Exception as e:
                problems.append(f"checkpoint #{cp['seq']}: signature invalid ({type(e).__name__})")
        try:
            s = decode(end["signature"])
            if s.get("body_sha256") != body.hexdigest():
                problems.append("export: the file was changed after it was signed")
            if s.get("org") != org or s.get("events") != len(events):
                problems.append("export: signed summary does not match the file")
        except Exception as e:
            problems.append(f"export signature invalid ({type(e).__name__})")

    print(f"Kryex audit export  org {org}")
    print(f"  events checked    {len(events)}" + (f" (#{events[0]['seq']}..#{events[-1]['seq']})" if events else ""))
    print(f"  checkpoints       {len(checkpoints)}")
    if not a.public_key:
        print("  public key        taken from the export (pass --public-key with your own copy for full assurance)")
    for s in skipped:
        print(f"  skipped           {s}")
    if problems:
        print(f"\nFAILED: {len(problems)} problem(s)")
        for p in problems[:50]:
            print(f"  - {p}")
        return 1
    print("\nOK: every event, link" + ("" if jwt is None else ", checkpoint and the export signature") + " verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
