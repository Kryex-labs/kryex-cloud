"""The small database index of a person's chats (migration 091): titles, dates, flags. Content is in store.py.

Every query is scoped to the caller's own user id: a chat id alone never reaches another person's chat.
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import date

LEASE_S = 1800        # a turn holds its chat (another one waits / is refused) for at most this long; renewed while it runs

_COLS = ("id, title, model_key, created_at, updated_at, pinned, archived, message_count, origin, legacy_ref, "
         "running_until is not null and running_until > now(), title_source, forked_from, nest_parent")


def _row(r) -> dict:
    return {"id": str(r[0]), "title": r[1] or "", "model": r[2] or "",
            "created_at": r[3].isoformat() if r[3] else None, "updated_at": r[4].isoformat() if r[4] else None,
            "pinned": bool(r[5]), "archived": bool(r[6]), "message_count": int(r[7] or 0),
            "origin": r[8] or "chat", "legacy_ref": r[9] or "", "running": bool(r[10]),
            "title_source": r[11] or "", "forked_from": _json(r[12]), "nest_parent": r[13] or "",
            "timestamp": r[4].timestamp() if r[4] else 0}


def _json(v):
    if v is None or isinstance(v, (dict, list)):
        return v
    try:
        return json.loads(v)
    except Exception:
        return None


_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def valid_id(cid: str) -> bool:
    """A chat id: the app's own ("c" + 32 hex, made when the chat is created) or any id of letters, digits, - and _."""
    return isinstance(cid, str) and bool(_ID_RE.match(cid))


def new_chat_id() -> str:
    return "c" + uuid.uuid4().hex


def count_convs(con, uid: str) -> int:
    rows = con.run("select count(*) from kryex.chat_conversations where user_id = cast(:u as uuid) and deleted_at is null", u=uid)
    return int(rows[0][0]) if rows else 0


def pinned_archived(con, uid: str) -> list:
    rows = con.run(f"select {_COLS} from kryex.chat_conversations where user_id = cast(:u as uuid) and deleted_at is null "
                   f"and (pinned or archived) order by updated_at desc limit 500", u=uid)
    return [_row(r) for r in rows]


def list_convs(con, uid: str, limit: int = 50, before: str = "", archived: bool | None = None, q: str = "",
               offset: int = 0, order: str = "pinned") -> list:
    limit = max(1, min(500, int(limit or 50)))
    where = ["user_id = cast(:u as uuid)", "deleted_at is null"]
    params = {"u": uid, "n": limit, "o": max(0, int(offset or 0))}
    if archived is not None:
        where.append("archived = :a"); params["a"] = bool(archived)
    if before:
        where.append("updated_at < cast(:b as timestamptz)"); params["b"] = before
    if q:
        where.append("title ilike :q"); params["q"] = "%" + q.replace("%", r"\%").replace("_", r"\_")[:100] + "%"
    by = "updated_at desc, id desc" if order == "recent" else "pinned desc, updated_at desc"
    rows = con.run(f"select {_COLS} from kryex.chat_conversations where {' and '.join(where)} "
                   f"order by {by} limit :n offset :o", **params)
    return [_row(r) for r in rows]


def get(con, uid: str, cid: str) -> dict | None:
    if not valid_id(cid):
        return None
    rows = con.run(f"select {_COLS} from kryex.chat_conversations where id = :c "
                   f"and user_id = cast(:u as uuid) and deleted_at is null", c=cid, u=uid)
    return _row(rows[0]) if rows else None


def create(con, uid: str, org_id: str | None, title: str = "", model: str = "", origin: str = "chat",
           legacy_ref: str = "", cid: str | None = None, title_source: str = "", forked_from: dict | None = None) -> dict:
    """A new chat for this person. An id that already belongs to someone else is never taken over: the insert does
    nothing and get() (scoped to this person) finds nothing."""
    cid = cid if (cid and valid_id(cid)) else new_chat_id()
    con.run("insert into kryex.chat_conversations (id, user_id, org_id, title, model_key, origin, legacy_ref, "
            "title_source, forked_from) values (:c, cast(:u as uuid), cast(nullif(:o, '') as uuid), :t, "
            ":m, :g, :l, :ts, cast(nullif(:ff, '') as jsonb)) on conflict (id) do nothing",
            c=cid, u=uid, o=org_id or "", t=(title or "")[:200], m=(model or "")[:200], g=origin, l=legacy_ref or "",
            ts=title_source or "", ff=json.dumps(forked_from) if forked_from else "")
    return get(con, uid, cid) or {}


def legacy_refs(con, uid: str) -> list:
    """Every earlier machine chat already brought over -- deleted ones too, so a chat the person deleted never comes
    back on the next import."""
    rows = con.run("select legacy_ref from kryex.chat_conversations where user_id = cast(:u as uuid) and legacy_ref <> ''", u=uid)
    return [r[0] for r in rows]


def find_legacy(con, uid: str, ref: str) -> str:
    """The chat an earlier machine conversation already became (import runs once per conversation)."""
    rows = con.run("select id from kryex.chat_conversations where user_id = cast(:u as uuid) and legacy_ref = :r "
                   "and deleted_at is null", u=uid, r=ref)
    return str(rows[0][0]) if rows else ""


def update(con, uid: str, cid: str, **fields) -> bool:
    sets, params = [], {"c": cid, "u": uid}
    for k in ("title", "pinned", "archived", "model_key", "message_count", "title_source", "nest_parent"):
        if k in fields and fields[k] is not None:
            v = fields[k]
            if k == "title":
                v = str(v).strip()[:200]
            sets.append(f"{k} = :{k}"); params[k] = v
    if fields.get("touch"):
        sets.append("updated_at = now()")
    if not sets or not valid_id(cid):
        return False
    rows = con.run(f"update kryex.chat_conversations set {', '.join(sets)} where id = :c "
                   f"and user_id = cast(:u as uuid) and deleted_at is null returning id", **params)
    return bool(rows)


def soft_delete(con, uid: str, cid: str) -> bool:
    if not valid_id(cid):
        return False
    rows = con.run("update kryex.chat_conversations set deleted_at = now() where id = :c "
                   "and user_id = cast(:u as uuid) and deleted_at is null returning id", c=cid, u=uid)
    return bool(rows)


# ── one turn at a time per chat, across every instance of the service ──────────────────────────────────────────────
def take_lease(con, uid: str, cid: str) -> bool:
    rows = con.run("update kryex.chat_conversations set running_until = now() + make_interval(secs => :s), "
                   "stop_requested_at = null where id = :c and user_id = cast(:u as uuid) "
                   "and deleted_at is null and (running_until is null or running_until < now()) returning id",
                   c=cid, u=uid, s=LEASE_S)
    return bool(rows)


def renew_lease(con, uid: str, cid: str) -> None:
    con.run("update kryex.chat_conversations set running_until = now() + make_interval(secs => :s) "
            "where id = :c and user_id = cast(:u as uuid)", c=cid, u=uid, s=LEASE_S)


def release_lease(con, uid: str, cid: str) -> None:
    """The turn is over. A "Send now" message it never read is dropped here: the app gets the list of the ones it read
    (done.steer_applied) and sends the rest as the next message, so none is read twice. Open approval cards end too."""
    con.run("update kryex.chat_conversations set running_until = null, steer = '[]'::jsonb, approvals = '{}'::jsonb "
            "where id = :c and user_id = cast(:u as uuid)", c=cid, u=uid)


def request_stop(con, uid: str, cid: str) -> bool:
    rows = con.run("update kryex.chat_conversations set stop_requested_at = now() where id = :c "
                   "and user_id = cast(:u as uuid) and running_until > now() returning id", c=cid, u=uid)
    return bool(rows)


def stop_requested(con, uid: str, cid: str) -> bool:
    rows = con.run("select stop_requested_at is not null from kryex.chat_conversations where id = :c "
                   "and user_id = cast(:u as uuid)", c=cid, u=uid)
    return bool(rows and rows[0][0])


# ── "Send now": messages sent while a turn runs, read by that turn before its next model call ─────────────────────
STEER_MAX = 20


def add_steer(con, uid: str, cid: str, sid: str, text: str) -> bool:
    """Only while a turn runs (False otherwise: the app queues it instead)."""
    item = json.dumps([{"id": sid, "text": text}])
    rows = con.run("update kryex.chat_conversations set steer = steer || cast(:i as jsonb) where id = :c "
                   "and user_id = cast(:u as uuid) and running_until > now() and jsonb_array_length(steer) < :n "
                   "returning id", i=item, c=cid, u=uid, n=STEER_MAX)
    return bool(rows)


def take_steers(con, uid: str, cid: str) -> list:
    rows = con.run("update kryex.chat_conversations c set steer = '[]'::jsonb from (select id, steer as old from "
                   "kryex.chat_conversations where id = :c and user_id = cast(:u as uuid) for update) o "
                   "where c.id = o.id and jsonb_array_length(o.old) > 0 returning o.old", c=cid, u=uid)
    if not rows:
        return []
    v = _json(rows[0][0]) or []
    return [x for x in v if isinstance(x, dict) and x.get("id") and isinstance(x.get("text"), str)]


def steer_pending(con, uid: str, cid: str) -> bool:
    rows = con.run("select jsonb_array_length(steer) > 0 from kryex.chat_conversations where id = :c "
                   "and user_id = cast(:u as uuid)", c=cid, u=uid)
    return bool(rows and rows[0][0])


def cancel_steer(con, uid: str, cid: str, sid: str) -> bool:
    """Take back a "Send now" message the turn hasn't read yet."""
    rows = con.run("update kryex.chat_conversations set steer = coalesce((select jsonb_agg(x) from "
                   "jsonb_array_elements(steer) x where x->>'id' <> :s), '[]'::jsonb) where id = :c "
                   "and user_id = cast(:u as uuid) and steer @> cast(:m as jsonb) returning id",
                   s=sid, m=json.dumps([{"id": sid}]), c=cid, u=uid)
    return bool(rows)


# ── approval cards: the running turn asks, the person answers (/code/approve) ─────────────────────────────────────
def open_approval(con, uid: str, cid: str, aid: str) -> bool:
    """The running turn shows a card and waits; only a card opened here can be answered."""
    rows = con.run("update kryex.chat_conversations set approvals = approvals || jsonb_build_object(cast(:a as text), "
                   "jsonb_build_object('state', 'waiting')) where id = :c and user_id = cast(:u as uuid) "
                   "and running_until > now() returning id", a=aid, c=cid, u=uid)
    return bool(rows)


def decide_approval(con, uid: str, cid: str, aid: str, approved: bool, feedback: str = "") -> bool:
    """The person's answer to an open card (once; never for someone else's chat or a card that isn't waiting)."""
    v = json.dumps({"state": "decided", "approved": bool(approved), "feedback": str(feedback or "")[:4000]})
    rows = con.run("update kryex.chat_conversations set approvals = approvals || jsonb_build_object(cast(:a as text), "
                   "cast(:v as jsonb)) where id = :c and user_id = cast(:u as uuid) "
                   "and approvals -> cast(:a as text) ->> 'state' = 'waiting' returning id", a=aid, v=v, c=cid, u=uid)
    return bool(rows)


def take_approval(con, uid: str, cid: str, aid: str) -> dict | None:
    """The answer, once it's there (and the card is closed); None while it waits."""
    rows = con.run("update kryex.chat_conversations c set approvals = c.approvals - cast(:a as text) from (select id, "
                   "approvals -> cast(:a as text) as v from kryex.chat_conversations where id = :c and "
                   "user_id = cast(:u as uuid) for update) o where c.id = o.id and o.v ->> 'state' = 'decided' "
                   "returning o.v", a=aid, c=cid, u=uid)
    if not rows:
        return None
    v = _json(rows[0][0]) or {}
    return {"approved": bool(v.get("approved")), "feedback": str(v.get("feedback") or "")}


def close_approval(con, uid: str, cid: str, aid: str) -> None:
    con.run("update kryex.chat_conversations set approvals = approvals - cast(:a as text) where id = :c "
            "and user_id = cast(:u as uuid)", a=aid, c=cid, u=uid)


# ── the daily web-search allowance on Kryex's own search key ───────────────────────────────────────────────────────
def take_search(con, uid: str, daily: int) -> bool:
    """One search from today's allowance; False when it's used up."""
    rows = con.run("insert into kryex.chat_search_usage (user_id, day, count) values (cast(:u as uuid), :d, 1) "
                   "on conflict (user_id, day) do update set count = kryex.chat_search_usage.count + 1 "
                   "where kryex.chat_search_usage.count < :n returning count",
                   u=uid, d=date.today(), n=int(daily))
    return bool(rows)
