"""The desktop backend's Chat API, answered by the cloud: POST /v1/chat/rpc/<path> takes the same body as the app's
own request to its backend (POST <path>) and answers the same way, so the app only decides WHERE a Chat request goes
(prototype/js/chat-cloud.js) and draws the answer exactly as it does today.

Covered (everything a Chat session asks its backend; anything else is refused with 404):
    code/sessions/list | load | rename | delete | flag | autotitle | fork | nest | peek
    code/chat (server-sent events)  code/stop  code/steer  code/steer/cancel  code/next_prompt
    code/artifact/list | read | save_user        code/file/read
Every call is scoped to the signed-in person: another person's chat id is simply "not found".
"""
from __future__ import annotations

import time

from fastapi import HTTPException
from fastapi.responses import JSONResponse, StreamingResponse
from starlette.concurrency import run_in_threadpool

from . import artifacts as _arts
from . import engine as _engine
from . import index as _index
from . import ownkey as _ownkey
from . import store as _store
from . import tools as _tools

TASK_MAX = 100_000
STEER_TEXT_MAX = 20_000


def _db():
    from ..main import db
    return db()


def _err(status: int, msg: str, **extra) -> JSONResponse:
    return JSONResponse(status_code=status, content={"ok": False, "error": msg, **extra})


def _cid(p: dict) -> str:
    cid = str(p.get("conv_id") or "").strip()
    if not cid:
        sid = str(p.get("session_id") or "")
        cid = sid[5:] if sid.startswith("chat-") else ""
    return cid if _index.valid_id(cid) else ""


def row_view(r: dict) -> dict:
    """A chat as the sidebar's row (the desktop's _list_convs fields)."""
    return {"id": r["id"], "title": r.get("title") or "New chat", "timestamp": r.get("timestamp") or 0,
            "repo_path": "", "group_repo_path": "", "message_count": r.get("message_count") or 0,
            "pinned": bool(r.get("pinned")), "archived": bool(r.get("archived")), "sandbox_keep": False,
            "imported_from": "", "work_path": "", "parent_id": "", "family_status": "", "family_kind": "",
            "family_count": 0, "nest_parent": r.get("nest_parent") or "", "forked_from": r.get("forked_from") or "",
            "running": bool(r.get("running")), "cloud_chat": True, "origin": r.get("origin") or "chat"}


# ── sessions ────────────────────────────────────────────────────────────────────────────────────────────────────────
def sessions_list(user, p):
    uid = user["sub"]
    try:
        limit = int(p.get("limit") if p.get("limit") is not None else 30)
    except (TypeError, ValueError):
        limit = 30
    offset = max(0, int(p.get("offset") or 0))
    with _db() as con:
        rows = _index.list_convs(con, uid, limit=limit, offset=offset, order="recent")
        total = _index.count_convs(con, uid)
        pa = _index.pinned_archived(con, uid)
    return {"sessions": [row_view(r) for r in rows], "total": total, "has_more": offset + len(rows) < total,
            "pinned_archived": [row_view(r) for r in pa], "kept_with_account": False}


def _row_or_none(uid: str, cid: str):
    with _db() as con:
        return _index.get(con, uid, cid)


def sessions_load(user, p):
    uid, cid = user["sub"], _cid(p)
    row = _row_or_none(uid, cid) if cid else None
    if not row:
        return _err(404, "Conversation not found")
    conv = _store.load_conv(uid, cid)
    conv["id"] = cid
    return _engine.load_view(uid, conv, row)


def sessions_rename(user, p):
    uid, cid = user["sub"], _cid(p)
    title = str(p.get("title") or "").strip()[:200]
    if not cid:
        return _err(400, "conv_id required")
    with _db() as con:
        if not _index.update(con, uid, cid, title=title or "New chat", title_source="user"):
            return _err(404, "Conversation not found")
    return {"ok": True}


def sessions_delete(user, p):
    uid, cid = user["sub"], _cid(p)
    if not cid:
        return _err(400, "conv_id required")
    row = _row_or_none(uid, cid)
    if not row:
        return {"ok": True}                       # already gone (the desktop answers the same)
    if row.get("running"):
        return _err(409, "This conversation is still running — stop it, then delete it.")
    with _db() as con:
        _index.soft_delete(con, uid, cid)
    try:
        _store.delete_conv(uid, cid)
    except Exception:
        pass                                      # the index already hides it
    return {"ok": True}


def sessions_flag(user, p):
    uid, cid = user["sub"], _cid(p)
    if not cid:
        return _err(400, "conv_id required")
    fields = {k: bool(p[k]) for k in ("pinned", "archived") if k in p}
    if not fields:
        return {"ok": True}
    with _db() as con:
        if not _index.update(con, uid, cid, **fields):
            return _err(404, "Conversation not found")
    return {"ok": True}


def sessions_nest(user, p):
    uid, cid = user["sub"], _cid(p)
    if not cid:
        return _err(400, "conv_id required")
    parent = str(p.get("parent_id") or "").strip()[:80]
    with _db() as con:
        if not _index.update(con, uid, cid, nest_parent=parent if parent else ""):
            return _err(404, "Conversation not found")
    return {"ok": True, "nest_parent": parent}


def sessions_peek(user, p):
    uid, cid = user["sub"], _cid(p)
    row = _row_or_none(uid, cid) if cid else None
    if not row:
        return _err(404, "Conversation not found")
    conv = _store.load_conv(uid, cid)
    last = next((m for m in reversed(conv.get("messages") or []) if m.get("role") == "assistant"
                 and not m.get("_display_only") and _engine._text_of(m.get("content")).strip()), None)
    text = _engine._text_of(last.get("content")) if last else ""
    return {"ok": True, "conv_id": cid, "title": row.get("title") or "", "status": "working" if row.get("running") else "idle",
            "last_reply": text[-600:], "asks": False}


async def sessions_autotitle(request, user, p):
    uid, cid = user["sub"], _cid(p)
    row = await run_in_threadpool(_row_or_none, uid, cid) if cid else None
    if not row:
        return _err(404, "Conversation not found")
    title, src = row.get("title") or "", row.get("title_source") or ""
    if src == "user":
        return {"ok": True, "changed": False, "title": title, "reason": "user-renamed"}
    if src == "auto":
        return {"ok": True, "changed": False, "title": title, "reason": "already-titled"}
    conv = await run_in_threadpool(_store.load_conv, uid, cid)
    after = ((conv.get("forked_from") or {}).get("msg_id") or "") if src == "fork" else ""
    text = _engine.transcript(conv, after_msg_id=after, limit=3000)
    hint = str(p.get("hint_text") or "").strip()
    if not text and hint:
        text = "Person: " + hint[:1200]
    if not text:
        return {"ok": True, "changed": False, "title": title, "reason": "fork-waiting" if src == "fork" else "empty"}
    model = conv.get("model_key") or _engine.resolve_model(user, conv.get("model_id") or row.get("model") or "")
    if not model:
        return {"ok": True, "changed": False, "title": title, "reason": "no-model"}
    own_spec = None
    if _ownkey.is_own(model):
        try:
            with _db() as con:
                own_spec = _ownkey.resolve(con, user, model, p.get("own_key") if isinstance(p.get("own_key"), dict) else None)
        except HTTPException:
            return {"ok": True, "changed": False, "title": title, "reason": "no-key"}
    new = await _engine.side_call(request, user, model, "Name this conversation by its subject in 2 to 6 words. "
                                  "Reply with the name only: no quotes, no full stop.", text, 24, own_spec)
    new = (new.strip().strip("\"'").splitlines() or [""])[0][:80].strip() if new else ""
    if not new:
        return {"ok": True, "changed": False, "title": title, "reason": "no-title"}
    with _db() as con:
        _index.update(con, uid, cid, title=new, title_source="auto")
    return {"ok": True, "changed": new != title, "title": new}


def sessions_fork(user, p):
    uid, cid = user["sub"], _cid(p)
    msg_id = str(p.get("msg_id") or "").strip()
    if not cid or not msg_id:
        return _err(400, "conv_id and msg_id required")
    row = _row_or_none(uid, cid)
    if not row:
        return _err(404, "Conversation not found")
    conv = _store.load_conv(uid, cid)
    try:
        msgs = _engine.fork_messages(conv, msg_id)
    except ValueError as e:
        return _err(404, str(e))
    if msg_id == "__latest__":
        msg_id = next((m.get("_id") for m in reversed(msgs) if m.get("_id")), "")
    title = row.get("title") or "New chat"
    with _db() as con:
        new = _index.create(con, uid, user.get("org_id"), title=title, model=row.get("model") or "",
                            title_source="fork", forked_from={"conv_id": cid, "msg_id": msg_id, "title": title})
    nid = new["id"]
    kept_ids = {m.get("_id") for m in msgs}
    fork = {"v": 2, "id": nid, "messages": msgs, "model_id": conv.get("model_id") or "",
            "turn_meta": [t for t in conv.get("turn_meta") or [] if t.get("msg_id") in kept_ids],
            "attachments": [a for a in conv.get("attachments") or [] if a.get("msg_id") in kept_ids],
            "files": dict(conv.get("files") or {}), "written": dict(conv.get("written") or {}),
            "forked_from": {"conv_id": cid, "msg_id": msg_id, "title": title}}
    _store.copy_conv_objs(uid, cid, nid)       # its artifacts and files, as its own copies
    _store.save_conv(uid, nid, fork)
    with _db() as con:
        _index.update(con, uid, nid, message_count=row.get("message_count") or 0)
    return {"ok": True, "conv_id": nid, "title": title}


# ── a turn ──────────────────────────────────────────────────────────────────────────────────────────────────────────
async def chat(request, user, p):
    cid = _cid(p)
    if not cid:
        return _err(400, "conv_id required")
    task = str(p.get("task") or "")
    if len(task) > TASK_MAX or len(str(p.get("display_text") or "")) > TASK_MAX:
        return _err(413, f"That message is too long (the limit is {TASK_MAX:,} characters).")
    if not task.strip() and not p.get("images") and not p.get("attached_files"):
        return _err(400, "task required")
    uid = user["sub"]

    def ensure():
        with _db() as con:
            return _index.get(con, uid, cid) or _index.create(con, uid, user.get("org_id"), cid=cid)
    if not await run_in_threadpool(ensure):
        return _err(404, "Conversation not found")      # an id that belongs to someone else
    own = p.get("own_key") if isinstance(p.get("own_key"), dict) else None   # kept on the person's computer: this turn only
    gen = _engine.turn(request, user, cid, p, own)
    return StreamingResponse(gen, media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


def stop(user, p):
    cid = _cid(p)
    if not cid:
        return _err(404, "Session not found")
    with _db() as con:
        _index.request_stop(con, user["sub"], cid)
    return {"ok": True}


def steer(user, p):
    import re
    cid = _cid(p)
    text = str(p.get("text") or "").strip()
    sid = re.sub(r"[^A-Za-z0-9_-]", "", str(p.get("id") or ""))[:64]
    if not text or not sid:
        return _err(400, "text and id are required")
    if len(text) > STEER_TEXT_MAX:
        return _err(413, "That message is too long to send while Kryex is working; queue it instead.")
    if not cid:
        return {"ok": False, "code": "not_running"}
    with _db() as con:
        if not _index.add_steer(con, user["sub"], cid, sid, text):
            return {"ok": False, "code": "not_running"}
    return {"ok": True, "interrupted": False}


def steer_cancel(user, p):
    import re
    cid = _cid(p)
    sid = re.sub(r"[^A-Za-z0-9_-]", "", str(p.get("id") or ""))[:64]
    if not cid or not sid:
        return {"ok": True, "cancelled": False}
    with _db() as con:
        return {"ok": True, "cancelled": _index.cancel_steer(con, user["sub"], cid, sid)}


async def next_prompt(request, user, p):
    uid, cid = user["sub"], _cid(p)
    if not cid:
        return _err(400, "conv_id required")
    row = await run_in_threadpool(_row_or_none, uid, cid)
    if not row:
        return {"ok": True, "suggestion": "", "reason": "not-found"}
    conv = await run_in_threadpool(_store.load_conv, uid, cid)
    model = conv.get("model_key") or await run_in_threadpool(_engine.resolve_model, user, conv.get("model_id") or row.get("model") or "")
    text = _engine.transcript(conv, limit=4000)
    if not model or not text or _ownkey.is_own(model):
        return {"ok": True, "suggestion": "", "reason": "skipped"}
    s = await _engine.side_call(request, user, model, (
        "Suggest the single most likely next message the person would send in this conversation, written as they "
        "would type it (under 12 words). If nothing natural follows, reply with exactly NONE."), text, 40)
    s = (s.strip().strip("\"'").splitlines() or [""])[0][:140].strip() if s else ""
    if not s or s.upper().startswith("NONE"):
        return {"ok": True, "suggestion": "", "reason": "none"}
    return {"ok": True, "suggestion": s, "reason": "model"}


# ── artifacts and files ─────────────────────────────────────────────────────────────────────────────────────────────
def _own_conv(uid: str, p: dict):
    cid = _cid(p)
    if not cid or not _row_or_none(uid, cid):
        return None
    return cid


def artifact_list(user, p):
    cid = _own_conv(user["sub"], p)
    if not cid:
        return {"ok": True, "artifacts": []}
    return {"ok": True, "artifacts": _arts.list_for_conv(user["sub"], cid)}


def artifact_read(user, p):
    cid = _own_conv(user["sub"], p)
    if not cid:
        return _err(404, "Conversation not found")
    try:
        v = p.get("version")
        rec = _arts.read(user["sub"], cid, str(p.get("artifact_id", "")), int(v) if v else None)
    except (ValueError, TypeError) as e:
        return _err(404, str(e))
    return dict(rec, ok=True)


def artifact_save_user(user, p):
    cid = _own_conv(user["sub"], p)
    if not cid:
        return _err(404, "Conversation not found")
    aid = str(p.get("artifact_id", "")).strip()
    if aid and not _arts.valid_id(aid):
        return _err(400, "artifact_id is not valid")
    title = "" if aid else str(p.get("title", "")).strip()[:120]
    try:
        rec = _arts.save(user["sub"], cid, title, str(p.get("html", "")), aid or None,
                         note="edited by the user" if aid else "a file shared by the user")
    except ValueError as e:
        return _err(400, str(e))
    return dict(rec, ok=True)


def file_read(user, p):
    uid = user["sub"]
    cid = _own_conv(uid, p)
    if not cid:
        return _err(404, "File not found")
    conv = _store.load_conv(uid, cid)
    conv["id"] = cid
    path = str(p.get("path") or "")
    f = _tools.find_upload(conv, path)
    if f:
        if f.get("kind") != "text":
            return _err(415, "This file can't be shown as text.")
        raw = _store.get_obj(uid, cid, f"f/{f['id']}")
        if raw is None:
            return _err(404, "File not found")
        return {"path": _tools.upload_name(f), "content": raw.decode("utf-8", errors="replace")}
    text = _tools.read_written(uid, conv, path)
    if text is None:
        return _err(404, "File not found")
    return {"path": _tools.clean_path(path), "content": text}


SYNC = {
    "code/sessions/list": sessions_list, "code/sessions/load": sessions_load, "code/sessions/rename": sessions_rename,
    "code/sessions/delete": sessions_delete, "code/sessions/flag": sessions_flag, "code/sessions/fork": sessions_fork,
    "code/sessions/nest": sessions_nest, "code/sessions/peek": sessions_peek, "code/stop": stop, "code/steer": steer,
    "code/steer/cancel": steer_cancel, "code/artifact/list": artifact_list, "code/artifact/read": artifact_read,
    "code/artifact/save_user": artifact_save_user, "code/file/read": file_read,
}
ASYNC = {"code/chat": chat, "code/sessions/autotitle": sessions_autotitle, "code/next_prompt": next_prompt}
PATHS = set(SYNC) | set(ASYNC)


async def dispatch(request, user: dict, path: str, payload: dict):
    path = path.strip("/")
    if path in ASYNC:
        return await ASYNC[path](request, user, payload)
    fn = SYNC.get(path)
    if not fn:
        raise HTTPException(404, "Not available for a cloud chat")
    return await run_in_threadpool(fn, user, payload)
