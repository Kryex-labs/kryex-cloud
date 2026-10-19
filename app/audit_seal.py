"""Tamper-evident audit log: seal, checkpoint, verify, export.

How it works (see migrations/053_audit_seal.sql for the database side):

  write   policy.audit_event does ONE plain INSERT -- no read-before-write, no lock, so
          recording an event costs what a single insert costs.
  seal    seal_pending() takes every unsealed event in id order, under an advisory lock
          (one sealer at a time across all server instances), and gives each one the next
          number in its organization's chain:
              seq        1, 2, 3, ... per org, no gaps (unique index)
              seal_prev  the previous event's seal_hash (the org's genesis value for seq 1)
              seal_hash  SHA-256 over every stored field of the event + seal_prev
          The whole batch is one UPDATE. Sealed rows can never change again (trigger).
  anchor  checkpoints: the chain head signed with the server's RS256 key, written every
          CHECKPOINT_EVERY_S while events keep arriving. A database owner could recompute a
          whole fake chain but cannot forge the signatures, and every export carries them.
  verify  verify() walks an org's chain in seq order: numbering, links, every seal
          recomputed, every checkpoint's signature and head. The first broken link is named.
  export  export_lines() streams a signed JSON-lines file that scripts/verify_audit_export.py
          checks offline, with nothing but the server's public key.

The seal (row_seal) is the contract between this module and the offline verifier: change it
and every existing seal stops verifying. FORMAT names the version.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
from datetime import datetime, timezone

import jwt

log = logging.getLogger("kryex.audit_seal")

FORMAT = "kryex-audit-v2"
EXPORT_FORMAT = "kryex-audit-export/1"
_LOCK_KEY = "kryex-audit-seal"
BATCH = 5000                      # events sealed per round (the first run seals history in a few)
CHECKPOINT_EVERY_S = 15 * 60      # a signed checkpoint at most this often per org while events arrive
THREAD_TICK_S = 5                 # self-hosted / no-Cloud-Scheduler mode
_COLS = ("id, org_id::text, ts, actor_kind, actor_id, kind, scope_id::text, session_id, payload, "
         "prev_hash, hash, seq, seal_prev, seal_hash")


# ── the seal ─────────────────────────────────────────────────────────────────
def genesis(org_id: str) -> str:
    return hashlib.sha256(f"{FORMAT}:genesis:{org_id}".encode()).hexdigest()


def ts_text(ts) -> str:
    """A stored timestamptz as fixed-width UTC text (microseconds kept, as Postgres stores)."""
    if isinstance(ts, str):
        ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def canon_payload(payload) -> str:
    """The payload as canonical JSON: keys sorted, no whitespace, UTF-8 kept. jsonb already
    normalises what's stored, so re-reading a row always gives the same text."""
    if isinstance(payload, str):
        payload = json.loads(payload)
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def row_seal(r: dict, seq: int, seal_prev: str) -> str:
    """SHA-256 over every field of the event plus the previous seal. Each field is JSON-encoded
    and the list joined with newlines, so no value can be shifted into its neighbour."""
    fields = [FORMAT, r["org_id"], seq, r["id"], ts_text(r["ts"]), r["actor_kind"], r["actor_id"],
              r["kind"], r.get("scope_id") or "", r.get("session_id") or "", canon_payload(r["payload"]),
              r.get("prev_hash") or "", r.get("hash") or "", seal_prev]
    return hashlib.sha256("\n".join(json.dumps(f, ensure_ascii=False) for f in fields).encode("utf-8")).hexdigest()


def _row(t) -> dict:
    keys = ("id", "org_id", "ts", "actor_kind", "actor_id", "kind", "scope_id", "session_id", "payload",
            "prev_hash", "hash", "seq", "seal_prev", "seal_hash")
    d = dict(zip(keys, t))
    if isinstance(d["payload"], str):
        d["payload"] = json.loads(d["payload"])
    return d


# ── checkpoints ──────────────────────────────────────────────────────────────
def _keys():
    from .main import PRIV_KEY_PEM, PUB_KEY_PEM
    return PRIV_KEY_PEM, PUB_KEY_PEM


def _pem(k) -> str:
    return (k.decode() if isinstance(k, bytes) else str(k or "")).strip()


def trusted_public_keys() -> list:
    """Every public key a checkpoint may have been signed with: the current one, the previous
    one (JWT_PREVIOUS_PUBLIC_KEY_PEM -- for the audit log it stays trusted after the license
    overlap ends), and any older keys kept in KRYEX_AUDIT_TRUSTED_KEYS (PEMs, concatenated).
    Keep every retired public key there when rotating, or older checkpoints stop verifying."""
    import re as _re
    keys = [_pem(_keys()[1]), _pem(os.environ.get("JWT_PREVIOUS_PUBLIC_KEY_PEM", ""))]
    keys += _re.findall(r"-----BEGIN PUBLIC KEY-----.+?-----END PUBLIC KEY-----",
                        os.environ.get("KRYEX_AUDIT_TRUSTED_KEYS", "").replace("\\n", "\n"), _re.S)
    out = []
    for k in keys:
        if k and k not in out:
            out.append(k)
    return out


def key_id(pub_pem) -> str:
    return hashlib.sha256(_pem(pub_pem).encode()).hexdigest()[:16]


def sign_checkpoint(org_id: str, seq: int, row_id: int, head: str, iat: int | None = None) -> str:
    priv, pub = _keys()
    claims = {"typ": "kryex-audit-checkpoint", "fmt": FORMAT, "org": org_id, "seq": int(seq),
              "row": int(row_id), "head": head, "iat": int(iat or time.time())}
    return jwt.encode(claims, priv, algorithm="RS256", headers={"kid": key_id(pub)})


def read_checkpoint(token: str, public_key_pem: str | None = None) -> dict:
    """The checkpoint's claims if its signature is good under the given key, or any trusted
    key (current, previous, retired); raises otherwise."""
    keys = [public_key_pem] if public_key_pem else trusted_public_keys()
    last = None
    for pub in keys:
        try:
            return jwt.decode(token, pub, algorithms=["RS256"], options={"verify_aud": False, "require": ["iat"]})
        except Exception as e:
            last = e
    raise last or jwt.InvalidTokenError("no trusted key")


# ── sealing ──────────────────────────────────────────────────────────────────
def enabled() -> bool:
    """Seal only in a real deployment (Cloud Run / Railway / a self-hosted server started with
    KRYEX_ON_SERVER=1), or when KRYEX_AUDIT_SEAL=1 forces it. Never from a laptop or a test
    run: checkpoints are signed with the server's key and are append-only, so one signed with
    a developer's key would read as "broken" forever. KRYEX_AUDIT_SEAL=0 turns it off."""
    flag = os.environ.get("KRYEX_AUDIT_SEAL", "")
    if flag in ("0", "1"):
        return flag == "1"
    from . import deploy_env as _deploy_env
    return _deploy_env.on_server()


def _in_transaction(con) -> bool:
    """True when `con` is already inside someone else's transaction (pg8000 tracks the server's
    ReadyForQuery status). Sealing must never BEGIN/COMMIT on such a connection: its COMMIT
    would commit the caller's half-finished work too."""
    try:
        import pg8000.core as _pgc
        return getattr(con, "_transaction_status", None) in (_pgc.IN_TRANSACTION, _pgc.IN_FAILED_TRANSACTION)
    except Exception:
        return False


def seal_pending(con, limit: int = BATCH) -> dict:
    """Seal up to `limit` unsealed events (all orgs) in one transaction. Never raises.
    Returns {"sealed": n, "orgs": k} or {"skipped": "<why>"}."""
    if not enabled():
        return {"skipped": "sealing runs only on the server"}
    if _in_transaction(con):
        return {"skipped": "connection is inside another transaction"}
    try:
        con.run("begin")
    except Exception as e:
        return {"skipped": f"no transaction: {e}"}
    try:
        if not con.run("select pg_try_advisory_xact_lock(hashtext(:k))", k=_LOCK_KEY)[0][0]:
            con.run("rollback")
            return {"skipped": "another sealer is running"}
        rows = [_row(t) for t in con.run(
            f"select {_COLS} from kryex.audit_events where seq is null order by id limit :n", n=int(limit))]
        if not rows:
            con.run("rollback")
            return {"sealed": 0, "orgs": 0}
        orgs = sorted({r["org_id"] for r in rows})
        heads = {o: (0, genesis(o)) for o in orgs}
        for o, seq, h in con.run(
                """select distinct on (org_id) org_id::text, seq, seal_hash from kryex.audit_events
                    where org_id = any(cast(:orgs as uuid[])) and seq is not null
                    order by org_id, seq desc""", orgs=orgs):
            heads[o] = (int(seq), h)
        ids, seqs, prevs, seals = [], [], [], []
        last_row = {}
        for r in rows:
            seq, prev = heads[r["org_id"]]
            seq += 1
            seal = row_seal(r, seq, prev)
            ids.append(r["id"]); seqs.append(seq); prevs.append(prev); seals.append(seal)
            heads[r["org_id"]] = (seq, seal)
            last_row[r["org_id"]] = r["id"]
        con.run("""update kryex.audit_events a
                      set seq = v.seq, seal_prev = v.prev, seal_hash = v.seal, sealed_at = now()
                     from unnest(cast(:ids as bigint[]), cast(:seqs as bigint[]),
                                 cast(:prevs as text[]), cast(:seals as text[])) as v(id, seq, prev, seal)
                    where a.id = v.id and a.seq is null""",
                ids=ids, seqs=seqs, prevs=prevs, seals=seals)
        _checkpoint_due(con, heads, last_row)
        con.run("commit")
        return {"sealed": len(rows), "orgs": len(orgs)}
    except Exception as e:
        try:
            con.run("rollback")
        except Exception:
            pass
        log.warning("audit seal round failed (nothing changed): %s: %s", type(e).__name__, e)
        return {"skipped": f"error: {type(e).__name__}"}


def _checkpoint_due(con, heads: dict, last_row: dict) -> None:
    orgs = list(last_row)
    last = {o: (int(s), t) for o, s, t in con.run(
        """select distinct on (org_id) org_id::text, seq, extract(epoch from created_at)
             from kryex.audit_checkpoints where org_id = any(cast(:orgs as uuid[]))
            order by org_id, seq desc""", orgs=orgs)}
    now = time.time()
    for o in orgs:
        seq, head = heads[o]
        prev = last.get(o)
        if prev and (prev[0] >= seq or now - float(prev[1]) < CHECKPOINT_EVERY_S):
            continue
        token = sign_checkpoint(o, seq, last_row[o], head, int(now))
        con.run("""insert into kryex.audit_checkpoints (org_id, seq, row_id, head_hash, token)
                   values (cast(:o as uuid), :s, :r, :h, :t)""", o=o, s=seq, r=last_row[o], h=head, t=token)


def seal_all(con, max_rounds: int = 50) -> int:
    """Seal everything pending (bounded). Used before reading/verifying/exporting."""
    total = 0
    for _ in range(max_rounds):
        res = seal_pending(con)
        n = res.get("sealed") or 0
        total += n
        if n < BATCH:
            break
    return total


def checkpoint_now(con, org_id: str) -> dict | None:
    """A signed checkpoint of the org's current head right now (used by export, so every
    export ends on a fresh signed head). None when the org has no sealed events."""
    row = con.run("""select seq, id, seal_hash from kryex.audit_events
                      where org_id = cast(:o as uuid) and seq is not null order by seq desc limit 1""", o=org_id)
    if not row:
        return None
    seq, rid, head = int(row[0][0]), int(row[0][1]), row[0][2]
    have = con.run("""select token from kryex.audit_checkpoints where org_id = cast(:o as uuid) and seq = :s
                      order by id desc limit 1""", o=org_id, s=seq)
    if have:
        return {"seq": seq, "row_id": rid, "head": head, "token": have[0][0]}
    token = sign_checkpoint(org_id, seq, rid, head)
    con.run("""insert into kryex.audit_checkpoints (org_id, seq, row_id, head_hash, token)
               values (cast(:o as uuid), :s, :r, :h, :t)""", o=org_id, s=seq, r=rid, h=head, t=token)
    return {"seq": seq, "row_id": rid, "head": head, "token": token}


# ── verification ─────────────────────────────────────────────────────────────
def verify_rows(rows, org_id: str, start_prev: str | None = None, start_seq: int = 0,
                problems: list | None = None, max_problems: int = 20) -> tuple:
    """Check a run of sealed rows (seq order). Returns (count, last_seq, last_seal, problems)."""
    problems = problems if problems is not None else []
    prev = start_prev if start_prev is not None else genesis(org_id)
    expect = start_seq + 1
    n = 0
    for r in rows:
        n += 1
        if len(problems) >= max_problems:
            break
        seq = int(r["seq"])
        if seq != expect:
            problems.append({"seq": expect, "id": r["id"], "problem": "missing" if seq > expect else "duplicate or out of order",
                             "detail": f"expected event #{expect}, found #{seq}"})
            expect = seq
        if (r.get("seal_prev") or "") != prev:
            problems.append({"seq": seq, "id": r["id"], "problem": "broken link",
                             "detail": "this event does not point at the event before it"})
        if row_seal(r, seq, r.get("seal_prev") or "") != (r.get("seal_hash") or ""):
            problems.append({"seq": seq, "id": r["id"], "problem": "altered",
                             "detail": "the event's contents no longer match its seal"})
        prev = r.get("seal_hash") or ""
        expect = seq + 1
    return n, expect - 1, prev, problems


def verify(con, org_id: str, seal_first: bool = True) -> dict:
    """The whole org chain + every checkpoint. Streams in batches; never loads it all at once."""
    t0 = time.time()
    if seal_first:
        seal_all(con)
    problems: list = []
    total, last_seq, prev = 0, 0, genesis(org_id)
    cps = con.run("""select seq, row_id, head_hash, token, created_at from kryex.audit_checkpoints
                      where org_id = cast(:o as uuid) order by seq""", o=org_id)
    cp_seqs = {int(c[0]) for c in cps}
    heads = {}                                  # seal at each checkpoint position only
    while True:
        batch = [_row(t) for t in con.run(
            f"""select {_COLS} from kryex.audit_events
                 where org_id = cast(:o as uuid) and seq > :s order by seq limit :n""",
            o=org_id, s=last_seq, n=BATCH)]
        if not batch:
            break
        n, last_seq, prev, problems = verify_rows(batch, org_id, prev, last_seq, problems)
        for r in batch:
            if int(r["seq"]) in cp_seqs:
                heads[int(r["seq"])] = r.get("seal_hash")
        total += n
        if len(problems) >= 20 or len(batch) < BATCH:
            break
    bad_cp = []
    for seq, rid, head, token, created in cps:
        try:
            c = read_checkpoint(token)
            ok = (c.get("org") == org_id and int(c.get("seq")) == int(seq) and c.get("head") == head)
        except Exception:
            ok = False
        if not ok:
            bad_cp.append({"seq": int(seq), "problem": "checkpoint signature invalid or altered"})
        elif heads.get(int(seq)) != head:
            bad_cp.append({"seq": int(seq), "problem": "chain does not match a signed checkpoint",
                           "detail": "the log was changed after this checkpoint was signed"})
    unsealed = con.run("select count(*) from kryex.audit_events where org_id = cast(:o as uuid) and seq is null",
                       o=org_id)[0][0]
    last_sealed = con.run("select max(sealed_at) from kryex.audit_events where org_id = cast(:o as uuid)", o=org_id)[0][0]
    all_problems = problems + bad_cp
    return {
        "status": "broken" if all_problems else ("sealing" if unsealed else "intact"),
        "format": FORMAT,
        "events": total,
        "unsealed": int(unsealed),
        "head": {"seq": last_seq, "seal": prev if total else None},
        "last_sealed_at": last_sealed.isoformat() if last_sealed else None,
        "checkpoints": {"count": len(cps), "last_at": cps[-1][4].isoformat() if cps else None,
                        "last_seq": int(cps[-1][0]) if cps else None},
        "problems": all_problems[:20],
        "checked_in_ms": int((time.time() - t0) * 1000),
    }


# ── export ───────────────────────────────────────────────────────────────────
def export_lines(con, org_id: str, ts_from=None, ts_to=None):
    """A signed JSON-lines export, as a generator of text lines. Line 1: header (format, org,
    range, the public key to verify with). Then one line per event (seq order, all fields).
    Then every checkpoint in range plus a fresh one for the current head. Last line: a
    signature over the SHA-256 of everything before it. A date range exports a contiguous run
    of the chain; the first event carries seal_prev so the run links to what came before."""
    seal_all(con)
    fresh = checkpoint_now(con, org_id) if enabled() else None
    _, pub = _keys()
    where, args = "org_id = cast(:o as uuid) and seq is not null", {"o": org_id}
    if ts_from:
        where += " and ts >= cast(:f as timestamptz)"; args["f"] = str(ts_from)
    if ts_to:
        where += " and ts < cast(:t as timestamptz)"; args["t"] = str(ts_to)
    digest = hashlib.sha256()

    def emit(obj) -> str:
        line = json.dumps(obj, ensure_ascii=False, default=str) + "\n"
        digest.update(line.encode("utf-8"))
        return line

    yield emit({"format": EXPORT_FORMAT, "seal_format": FORMAT, "org_id": org_id,
                "generated_at": ts_text(datetime.now(timezone.utc)),
                "range": {"from": str(ts_from) if ts_from else None, "to": str(ts_to) if ts_to else None},
                "genesis": genesis(org_id), "public_key_pem": _pem(pub),
                "trusted_public_keys": trusted_public_keys()})
    last_seq, first, count, last_seal = 0, None, 0, None
    while True:
        batch = [_row(t) for t in con.run(
            f"select {_COLS} from kryex.audit_events where {where} and seq > :s order by seq limit :n",
            s=last_seq, n=BATCH, **args)]
        if not batch:
            break
        for r in batch:
            first = first or int(r["seq"])
            count += 1
            last_seal = r["seal_hash"]
            yield emit({"event": {**r, "ts": ts_text(r["ts"])}})
        last_seq = int(batch[-1]["seq"])
        if len(batch) < BATCH:
            break
    cps = con.run("""select seq, row_id, head_hash, token from kryex.audit_checkpoints
                      where org_id = cast(:o as uuid) order by seq""", o=org_id)
    for seq, rid, head, token in cps:
        yield emit({"checkpoint": {"seq": int(seq), "row_id": int(rid), "head": head, "token": token}})
    summary = {"org": org_id, "events": count, "first_seq": first, "last_seq": last_seq or None,
               "last_seal": last_seal, "head_checkpoint": fresh, "body_sha256": digest.hexdigest()}
    priv, _ = _keys()
    yield json.dumps({"end": summary, "signature": jwt.encode(
        {"typ": "kryex-audit-export", **{k: v for k, v in summary.items() if k != "head_checkpoint"},
         "iat": int(time.time())}, priv, algorithm="RS256")}) + "\n"


# ── scheduling ───────────────────────────────────────────────────────────────
def tick():
    """One sealing round for Cloud Scheduler (app/background.py) or the thread below."""
    from .main import db
    with db() as con:
        res = seal_all(con, max_rounds=20)
    return res


_started = False


def start():
    """Self-hosted / no-scheduler mode: seal every few seconds in a background thread."""
    global _started
    from . import background as _bg
    if _started or not _bg.threads_mode() or not enabled():
        return
    _started = True

    def loop():
        time.sleep(20)
        while True:
            try:
                tick()
            except Exception as e:
                log.warning("audit seal tick skipped: %s", e)
            time.sleep(THREAD_TICK_S)

    threading.Thread(target=loop, name="kryex-audit-seal", daemon=True).start()
