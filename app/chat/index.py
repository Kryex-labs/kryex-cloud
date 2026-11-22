"""The small database index of a person's chats (migration 091): titles, dates, flags. Content is in store.py.

Every query is scoped to the caller's own user id: a chat id alone never reaches another person's chat.
"""
from __future__ import annotations

import uuid
from datetime import date

LEASE_S = 1800        # a turn holds its chat (another one waits / is refused) for at most this long; renewed while it runs

_COLS = ("id, title, model_key, created_at, updated_at, pinned, archived, message_count, origin, legacy_ref, "
         "running_until is not null and running_until > now()")


def _row(r) -> dict:
    return {"id": str(r[0]), "title": r[1] or "", "model": r[2] or "",
            "created_at": r[3].isoformat() if r[3] else None, "updated_at": r[4].isoformat() if r[4] else None,
            "pinned": bool(r[5]), "archived": bool(r[6]), "message_count": int(r[7] or 0),
            "origin": r[8] or "chat", "legacy_ref": r[9] or "", "running": bool(r[10])}


def valid_id(cid: str) -> bool:
    try:
        return str(uuid.UUID(str(cid))) == str(cid).lower()
    except (ValueError, TypeError, AttributeError):
        return False


def list_convs(con, uid: str, limit: int = 50, before: str = "", archived: bool | None = None, q: str = "") -> list:
    limit = max(1, min(200, int(limit or 50)))
    where = ["user_id = cast(:u as uuid)", "deleted_at is null"]
    params = {"u": uid, "n": limit}
    if archived is not None:
        where.append("archived = :a"); params["a"] = bool(archived)
    if before:
        where.append("updated_at < cast(:b as timestamptz)"); params["b"] = before
    if q:
        where.append("title ilike :q"); params["q"] = "%" + q.replace("%", r"\%").replace("_", r"\_")[:100] + "%"
    rows = con.run(f"select {_COLS} from kryex.chat_conversations where {' and '.join(where)} "
                   f"order by pinned desc, updated_at desc limit :n", **params)
    return [_row(r) for r in rows]


def get(con, uid: str, cid: str) -> dict | None:
    if not valid_id(cid):
        return None
    rows = con.run(f"select {_COLS} from kryex.chat_conversations where id = cast(:c as uuid) "
                   f"and user_id = cast(:u as uuid) and deleted_at is null", c=cid, u=uid)
    return _row(rows[0]) if rows else None


def create(con, uid: str, org_id: str | None, title: str = "", model: str = "", origin: str = "chat",
           legacy_ref: str = "", cid: str | None = None) -> dict:
    cid = cid if (cid and valid_id(cid)) else str(uuid.uuid4())
    con.run("insert into kryex.chat_conversations (id, user_id, org_id, title, model_key, origin, legacy_ref) "
            "values (cast(:c as uuid), cast(:u as uuid), cast(nullif(:o, '') as uuid), :t, :m, :g, :l) "
            "on conflict (id) do nothing",
            c=cid, u=uid, o=org_id or "", t=(title or "")[:200], m=(model or "")[:200], g=origin, l=legacy_ref or "")
    return get(con, uid, cid) or {"id": cid}


def update(con, uid: str, cid: str, **fields) -> bool:
    sets, params = [], {"c": cid, "u": uid}
    for k in ("title", "pinned", "archived", "model_key", "message_count"):
        if k in fields and fields[k] is not None:
            v = fields[k]
            if k == "title":
                v = str(v).strip()[:200]
            sets.append(f"{k} = :{k}"); params[k] = v
    if fields.get("touch"):
        sets.append("updated_at = now()")
    if not sets or not valid_id(cid):
        return False
    rows = con.run(f"update kryex.chat_conversations set {', '.join(sets)} where id = cast(:c as uuid) "
                   f"and user_id = cast(:u as uuid) and deleted_at is null returning id", **params)
    return bool(rows)


def soft_delete(con, uid: str, cid: str) -> bool:
    if not valid_id(cid):
        return False
    rows = con.run("update kryex.chat_conversations set deleted_at = now() where id = cast(:c as uuid) "
                   "and user_id = cast(:u as uuid) and deleted_at is null returning id", c=cid, u=uid)
    return bool(rows)


# ── one turn at a time per chat, across every instance of the service ──────────────────────────────────────────────
def take_lease(con, uid: str, cid: str) -> bool:
    rows = con.run("update kryex.chat_conversations set running_until = now() + make_interval(secs => :s), "
                   "stop_requested_at = null where id = cast(:c as uuid) and user_id = cast(:u as uuid) "
                   "and deleted_at is null and (running_until is null or running_until < now()) returning id",
                   c=cid, u=uid, s=LEASE_S)
    return bool(rows)


def renew_lease(con, uid: str, cid: str) -> None:
    con.run("update kryex.chat_conversations set running_until = now() + make_interval(secs => :s) "
            "where id = cast(:c as uuid) and user_id = cast(:u as uuid)", c=cid, u=uid, s=LEASE_S)


def release_lease(con, uid: str, cid: str) -> None:
    con.run("update kryex.chat_conversations set running_until = null where id = cast(:c as uuid) "
            "and user_id = cast(:u as uuid)", c=cid, u=uid)


def request_stop(con, uid: str, cid: str) -> bool:
    rows = con.run("update kryex.chat_conversations set stop_requested_at = now() where id = cast(:c as uuid) "
                   "and user_id = cast(:u as uuid) and running_until > now() returning id", c=cid, u=uid)
    return bool(rows)


def stop_requested(con, uid: str, cid: str) -> bool:
    rows = con.run("select stop_requested_at is not null from kryex.chat_conversations where id = cast(:c as uuid) "
                   "and user_id = cast(:u as uuid)", c=cid, u=uid)
    return bool(rows and rows[0][0])


# ── the daily web-search allowance on Kryex's own search key ───────────────────────────────────────────────────────
def take_search(con, uid: str, daily: int) -> bool:
    """One search from today's allowance; False when it's used up."""
    rows = con.run("insert into kryex.chat_search_usage (user_id, day, count) values (cast(:u as uuid), :d, 1) "
                   "on conflict (user_id, day) do update set count = kryex.chat_search_usage.count + 1 "
                   "where kryex.chat_search_usage.count < :n returning count",
                   u=uid, d=date.today(), n=int(daily))
    return bool(rows)
