"""The desktop backend's Chat API, answered by the cloud: POST /v1/chat/rpc/<path> takes the same body as the app's
own request to its backend (POST <path>) and answers the same way, so the app only decides WHERE a Chat request goes
(prototype/js/chat-cloud.js) and draws the answer exactly as it does today.

Covered (everything a Chat session asks its backend; anything else is refused with 404):
    code/sessions/list | load | rename | delete | flag | autotitle | fork | nest | peek
    code/chat (server-sent events)  code/stop  code/steer  code/steer/cancel  code/next_prompt
    code/artifact/list | read | save_user | share | comment        code/file/read   code/files/raw (download in pieces)
    code/memory/pin | state | compact | compact-status            code/search (the person's chats)
    code/share/create | inbox | mine | revoke | import             (sharing a chat with people)
    account/rating-config | rating | rating-comment | request-access | limits | feedback
                                                 (what a web Chat page asks without a machine; the desktop's own
                                                 backend answers these itself, with the licence)
Every call is scoped to the signed-in person: another person's chat id is simply "not found".
"""
from __future__ import annotations

import json
import re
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


def _fork_parent_id(ff) -> str:
    """The original's id, as the sidebar's tree reads forked_from (the desktop's rows give the id): the index keeps
    {conv_id, msg_id, title}; sending that whole object left a fork in Chat flat instead of under its original."""
    if isinstance(ff, dict):
        return str(ff.get("conv_id") or "")
    return str(ff or "")


def row_view(r: dict) -> dict:
    """A chat as the sidebar's row (the desktop's _list_convs fields)."""
    return {"id": r["id"], "title": r.get("title") or "New chat", "timestamp": r.get("timestamp") or 0,
            "repo_path": "", "group_repo_path": "", "message_count": r.get("message_count") or 0,
            "pinned": bool(r.get("pinned")), "archived": bool(r.get("archived")), "sandbox_keep": False,
            "imported_from": "", "work_path": "", "parent_id": "", "family_status": "", "family_kind": "",
            "family_count": 0, "nest_parent": r.get("nest_parent") or "", "forked_from": _fork_parent_id(r.get("forked_from")),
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
        from . import memory as _memory
        _memory.forget_chat(con, uid, cid)            # its words leave "search and reference chats" with it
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
    # Where it was forked from (the hover card's "Forked from <original>" link) and the question its reply ended on
    # ("Kryex asked · ..."), as the desktop's own peek gives them.
    ff = row.get("forked_from") if isinstance(row.get("forked_from"), dict) else {}
    fork = None
    if ff.get("conv_id"):
        orig = _row_or_none(uid, str(ff["conv_id"]))
        fork = {"id": str(ff["conv_id"]), "title": (orig or {}).get("title") or ff.get("title") or "", "exists": bool(orig)}
    tail = text.strip().splitlines()[-1].strip() if text.strip() else ""
    ask = tail if tail.endswith("?") and len(tail) <= 300 else ""
    return {"ok": True, "conv_id": cid, "title": row.get("title") or "", "status": "working" if row.get("running") else "idle",
            "last_reply": text[-600:], "last_ask": ask, "asks": bool(ask), "parent": None, "forked_from": fork}


_THINK = re.compile(r"<think(?:ing)?>.*?(?:</think(?:ing)?>|$)", re.S | re.I)


def _clean_title(s: str) -> str:
    """The name from a title answer: without a reasoning model's <think> block, quotes, a "Title:" label or a full
    stop; the first line only; at most 80 characters."""
    s = _THINK.sub("", str(s or ""))
    line = next((ln.strip() for ln in s.splitlines() if ln.strip()), "")
    line = re.sub(r"^(title|name)\s*:\s*", "", line, flags=re.I).strip().strip("*#`").strip().strip("\"'“”‘’").strip()
    return line.rstrip(".").strip()[:80].strip()


def _first_words_title(transcript: str) -> str:
    """A plain name from the person's first message (the engine's own words_title, as for the first-turn name)."""
    first = next((ln[len("Person: "):] for ln in str(transcript or "").split("\n\n") if ln.startswith("Person: ")), "")
    return _engine.words_title(first)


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
    new, answered = await _engine.side_call_ex(request, user, model, "Name this conversation by its subject in 2 to 6 words. "
                                               "Reply with the name only: no quotes, no full stop.", text, 24, own_spec)
    raw_title = new
    new = _clean_title(new)
    if not new and answered:
        # The model answered but wrote no name (a reasoning model can spend everything on thinking): name it after their
        # first words rather than ask again on every turn.
        new = title if (src == "provisional" and title) else _first_words_title(text)
    fallback = bool(new) and not _clean_title(raw_title)
    _engine.trace("INFO" if new else "WARNING", "chat title", uid=uid, cid=cid, model=model, own_key=bool(own_spec),
                  answered=answered, named=bool(new), fallback=fallback)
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


_NEXT = "next.json"          # in the chat's own folder: {n: how many messages it was made after, s: the suggestion}


def _kept_next(uid: str, cid: str, n: int) -> str:
    try:
        d = json.loads((_store.get_obj(uid, cid, _NEXT) or b"{}").decode("utf-8"))
        return str(d.get("s") or "")[:140] if d.get("n") == n else ""
    except Exception:
        return ""


async def next_prompt(request, user, p):
    uid, cid = user["sub"], _cid(p)
    if not cid:
        return _err(400, "conv_id required")
    row = await run_in_threadpool(_row_or_none, uid, cid)
    if not row:
        return {"ok": True, "suggestion": "", "reason": "not-found"}
    conv = await run_in_threadpool(_store.load_conv, uid, cid)
    n = len(conv.get("messages") or [])
    if p.get("reason") == "reload":
        # An old chat opened again: what was suggested when its last reply ended. Asking a model each time a chat was
        # opened took a little of the person's free usage for looking at it.
        s = await run_in_threadpool(_kept_next, uid, cid, n)
        return {"ok": True, "suggestion": s, "reason": "saved" if s else "none"}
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
    try:
        await run_in_threadpool(_store.put_obj, uid, cid, _NEXT, json.dumps({"n": n, "s": s}).encode("utf-8"), "application/json")
    except Exception:
        pass                 # it is shown now; only a reopened chat goes without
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


def _chat_path(p: dict) -> str:
    """The chat file a request names. The file panel sends full paths under the folder chats are shown in
    (".../kryex_local_session/plan.md", or under the request's repo_path / root): only the chat's own name counts."""
    raw = str(p.get("path") or "").strip().replace("\\", "/")
    for base in (p.get("repo_path"), p.get("root")):
        b = str(base or "").strip().replace("\\", "/").rstrip("/")
        if b and raw.lower().startswith(b.lower() + "/"):
            return raw[len(b) + 1:]
    m = re.search(r"(?:^|/)kryex_local_session/(.+)$", raw, re.I)
    return m.group(1) if m else raw


def file_read(user, p):
    uid = user["sub"]
    cid = _own_conv(uid, p)
    if not cid:
        return _err(404, "File not found")
    conv = _store.load_conv(uid, cid)
    conv["id"] = cid
    path = _chat_path(p)
    f = _tools.find_upload(conv, path)
    if f:
        if f.get("kind") != "text":
            return _err(415, "This file can't be shown as text.")
        raw = _store.get_obj(uid, cid, f"f/{f['id']}")
        if raw is None:
            return _err(404, "File not found")
        return {"path": _tools.upload_name(f), "content": raw.decode("utf-8", errors="replace")}
    meta = _tools.written_meta(conv, path)
    if meta and meta.get("binary"):
        return _err(415, "This file can't be shown as text.")
    text = _tools.read_written(uid, conv, path)
    if text is None:
        return _err(404, "File not found")
    return {"path": _tools.clean_path(path), "content": text}


def _chat_file_bytes(uid: str, cid: str, conv: dict, path: str):
    """(bytes, mime, name) of an attached or a written file of this chat, or None."""
    f = _tools.find_upload(conv, path)
    if f:
        raw = _store.get_obj(uid, cid, f"f/{f['id']}")
        return (raw, f.get("mime") or "", f["name"]) if raw is not None else None
    got = _tools.written_bytes(uid, conv, path)
    if got is None:
        return None
    return got[0], got[1], path.replace("\\", "/").rsplit("/", 1)[-1]


def files_preview(user, p):
    """The file panel's document view (the desktop's /code/files/preview): PDF pages, Word, Excel, PowerPoint."""
    from . import doc_preview as _dp
    uid = user["sub"]
    cid = _own_conv(uid, p)
    if not cid:
        return {"ok": False, "error": "File not found"}
    conv = _store.load_conv(uid, cid)
    conv["id"] = cid
    got = _chat_file_bytes(uid, cid, conv, _chat_path(p))
    if got is None:
        return {"ok": False, "error": "File not found"}
    page = p.get("page")
    return _dp.preview_bytes(got[0], got[2], page=int(page) if isinstance(page, (int, float)) and not isinstance(page, bool) else None)


IMAGE_MAX = 20 * 1024 * 1024
_IMAGE_TYPES = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
                ".webp": "image/webp", ".bmp": "image/bmp", ".ico": "image/x-icon", ".svg": "image/svg+xml"}


def files_image(user, p):
    """The file panel's image view (the desktop's /code/files/image): an attached picture or a written .svg."""
    import base64
    import io
    import os
    uid = user["sub"]
    cid = _own_conv(uid, p)
    if not cid:
        return {"ok": False, "error": "File not found"}
    conv = _store.load_conv(uid, cid)
    conv["id"] = cid
    got = _chat_file_bytes(uid, cid, conv, _chat_path(p))
    if got is None:
        return {"ok": False, "error": "File not found"}
    raw, mime, name = got
    ext = os.path.splitext(name)[1].lower()
    mime = _IMAGE_TYPES.get(ext) or (mime if str(mime).startswith("image/") else "")
    if not mime:
        return {"ok": False, "error": "This file isn't an image."}
    if len(raw) > IMAGE_MAX:
        return {"ok": False, "error": f"File too large to view ({len(raw)} bytes, max {IMAGE_MAX})", "too_large": True}
    width = height = 0
    fmt = ext.lstrip(".").upper()
    if ext != ".svg":
        try:
            from PIL import Image
            with Image.open(io.BytesIO(raw)) as im:
                width, height = im.size
                fmt = im.format or fmt
        except Exception:
            pass
    return {"ok": True, "data_url": f"data:{mime};base64,{base64.b64encode(raw).decode('ascii')}",
            "width": width, "height": height, "size": len(raw), "format": fmt}



# ── pins, the context meter, Compress now ───────────────────────────────────────────────────────────────────────────
def memory_pin(user, p):
    """Pin a message of the person's (the desktop's /code/memory/pin). A cloud chat has no compression, but a pinned
    message is always kept when a very long chat is cut to fit the model (engine._fit)."""
    uid, cid = user["sub"], _cid(p)
    if not cid:
        return _err(400, "conv_id is required")
    mid, text = str(p.get("message_id") or "").strip(), str(p.get("match_text") or "").strip()
    if not mid and not text:
        return _err(400, "message_id OR match_text is required")
    if not _row_or_none(uid, cid):
        return _err(404, f"No conversation '{cid}'")
    conv = _store.load_conv(uid, cid)
    hit = None
    for m in conv.get("messages") or []:
        if m.get("role") != "user" or m.get("_nudge") or m.get("_display_only"):
            continue
        if (mid and m.get("_id") == mid) or (text and _engine._text_of(m.get("content")).strip() == text):
            hit = m
    if not hit or not hit.get("_id"):
        return _err(404, "No matching message found to pin.")
    pins = [x for x in (conv.get("pinned_ids") or []) if x != hit["_id"]]
    if bool(p.get("pinned", True)):
        pins.append(hit["_id"])
    conv["pinned_ids"] = pins
    _store.save_conv(uid, cid, conv)
    return {"conv_id": cid, "message_id": hit["_id"], "pinned": bool(p.get("pinned", True)), "total_pinned": len(pins)}


def memory_state(user, p):
    """The context meter's numbers for a cloud chat (the desktop's /code/memory/state, the fields a chat has)."""
    uid, cid = user["sub"], _cid(p)
    if not cid:
        return _err(400, "conv_id is required")
    # A chat the page opened but nothing was sent in yet (a new session) has no row: its meter is simply empty -- not a
    # 404 on every page load.
    conv = _store.load_conv(uid, cid) if _row_or_none(uid, cid) else {}
    msgs = [m for m in conv.get("messages") or [] if not m.get("_display_only")]
    pins = set(conv.get("pinned_ids") or [])
    pinned_texts = [_engine._text_of(m.get("content")) for m in msgs if m.get("_id") in pins]
    last_in = 0
    for t in reversed(conv.get("turn_meta") or []):
        if t.get("input_tokens"):
            last_in = int(t["input_tokens"]); break
    return {"conv_id": cid, "active_turn_count": len(msgs), "pinned_count": len(pinned_texts), "pinned_total": len(pins),
            "pinned_texts": pinned_texts, "compression_rounds": 0, "compression_history": [], "has_summary": False,
            "summary_text": "", "summary_tokens_est": 0, "working_notes": str(conv.get("working_notes") or ""),
            "last_usage_input": last_in,
            "effective_window": 0, "window_state": "uncharted", "window_authoritative": False, "observed_max": 0,
            "observed_min_failure": None, "static_prior": 0, "cloud_chat": True,
            "breakdown": {"model_window": 0, "total_used": last_in, "active_tokens": last_in, "pinned_tokens": 0,
                          "summary_tokens": 0}}


def approve(user, p):
    """The person's answer on an approval card (the desktop's /code/approve: session_id "chat-<id>", approval_id,
    approved, feedback). Only a card the running turn opened, once."""
    uid = user["sub"]
    sid = str(p.get("session_id") or "")
    cid = sid[5:] if sid.startswith("chat-") else _cid(p)
    aid = str(p.get("approval_id") or "")
    if not cid or not aid or not _row_or_none(uid, cid):
        return _err(404, "Session or pending approval not found")
    with _db() as con:
        ok = _index.decide_approval(con, uid, cid, aid, bool(p.get("approved")), str(p.get("feedback") or ""))
    if not ok:
        return _err(404, "Session or pending approval not found")
    return {"ok": True}


def memory_edit_notes(user, p):
    """The person replaces this chat's working notes in the Memory pane (the desktop's /code/memory/edit_notes):
    '' clears them; Kryex is told with their next message."""
    from . import tools as _t
    uid, cid = user["sub"], _cid(p)
    row = _row_or_none(uid, cid) if cid else None
    if not row:
        return _err(404, "No such conversation")
    if row.get("running"):      # the running turn rewrites the chat when it saves: edit once it has finished
        return _err(409, "Kryex is working in this chat. Edit the notes when it finishes.")
    notes = str(p.get("notes") or "").strip()
    if len(notes) > _t.MAX_WORKING_NOTES_CHARS:
        return _err(400, f"Notes too long ({len(notes)} characters, max {_t.MAX_WORKING_NOTES_CHARS}).")
    conv = _store.load_conv(uid, cid)
    conv["working_notes"] = notes
    conv["notes_edited"] = True
    _store.save_conv(uid, cid, conv)
    return {"saved": True, "working_notes": notes}


def memory_compact(user, p):
    return {"started": False, "conv_id": _cid(p),
            "error": "A chat is kept within the model's window automatically, so there's nothing to compress."}


def memory_compact_status(user, p):
    return {"conv_id": _cid(p), "state": "done", "compressed_now": False}


# ── downloading a file of the chat (any size, in pieces, like the desktop's /code/files/raw) ──────────────────────
RAW_CHUNK = 4 * 1024 * 1024


def files_raw(user, p):
    import base64
    import mimetypes
    uid = user["sub"]
    cid = _own_conv(uid, p)
    if not cid:
        return {"ok": False, "error": "File not found"}
    conv = _store.load_conv(uid, cid)
    conv["id"] = cid
    path = _chat_path(p)
    got = _chat_file_bytes(uid, cid, conv, path)
    if got is None:
        return {"ok": False, "error": "File not found"}
    raw, mime = got[0], (got[1] if not str(got[1]).startswith("text/plain") else "")
    try:
        offset = max(0, int(p.get("offset") or 0))
        length = max(1, min(int(p.get("length") or RAW_CHUNK), RAW_CHUNK))
    except (TypeError, ValueError):
        return {"ok": False, "error": "Bad range"}
    piece = raw[offset:offset + length]
    return {"ok": True, "data_b64": base64.b64encode(piece).decode("ascii"), "offset": offset, "size": len(raw),
            "eof": offset + len(piece) >= len(raw),
            "mime": mime or mimetypes.guess_type(path)[0] or "application/octet-stream"}


# ── search over the person's chats (Ctrl+K; the desktop's /code/search shape) ────────────────────────────────────────
SEARCH_CONTENT_CHATS = 40          # the newest chats whose messages are searched too (titles: all of them)


def search(user, p):
    import time as _t
    t0 = _t.perf_counter()
    uid = user["sub"]
    q = str(p.get("q") or "").strip().lower()[:200]
    try:
        limit = max(1, min(int(p.get("limit") or 20), 50))
    except (TypeError, ValueError):
        limit = 20
    if not q:
        return {"ok": True, "results": [], "indexed": 0, "total": 0, "complete": True, "files": [], "took_ms": 0}
    with _db() as con:
        rows = _index.list_convs(con, uid, limit=500, order="recent")
    out = []
    for i, r in enumerate(rows):
        title = (r.get("title") or "").lower()
        kind, snippet, hits = "", "", 0
        if q in title:
            kind = "title"
        if i < SEARCH_CONTENT_CHATS:
            conv = _store.load_conv(uid, r["id"])
            for m in conv.get("messages") or []:
                if m.get("_display_only") or m.get("_nudge"):
                    continue
                t = _engine._text_of(m.get("content"))
                pos = t.lower().find(q)
                if pos >= 0:
                    hits += 1
                    if not snippet:
                        snippet = ("…" if pos > 60 else "") + t[max(0, pos - 60):pos + 120].replace("\n", " ")
            if hits and not kind:
                kind = "content"
        if not kind:
            continue
        out.append({"conv_id": r["id"], "title": r.get("title") or "", "updated": r.get("timestamp") or 0,
                    "repo_path": "", "kind": kind, "hits": hits, "score": (900 if kind == "title" else 500) + min(hits, 20) * 2,
                    "snippet": snippet, "match": [], "msg_index": None, "cloud_chat": True})
    out.sort(key=lambda x: (-x["score"], -float(x["updated"] or 0)))
    return {"ok": True, "results": out[:limit], "indexed": len(rows), "total": len(out), "complete": True, "files": [],
            "took_ms": round((_t.perf_counter() - t0) * 1000, 1)}


# ── account features a Chat page uses (the desktop backend's /account/* answers, from the cloud) ────────────────────
_RATINGS = ("bad", "fine", "good")
_RATING_DEFAULTS = {"enabled": True, "after_replies": 3, "on_error": True}
_SENT_MORE = "Requested — you'll get a notification here and by email when your admin decides."
_SENT_ACCESS = "Request sent — your admin has been notified."
_ALREADY = "Already requested — you'll get a notification here and by email when your admin decides."


def _detail(e) -> str:
    d = getattr(e, "detail", "")
    if isinstance(d, dict):
        return str(d.get("message") or d.get("detail") or "")
    return str(d or "")


def _s(v, n: int) -> str:
    return str(v if v is not None else "")[:n]


def account_rating_config(user, p):
    from .. import ratings_api as _r
    try:
        j = _r.rating_config(user=user) or {}
    except Exception:
        return {"ok": False, **_RATING_DEFAULTS}
    return {"ok": True, "enabled": bool(j.get("enabled", True)), "after_replies": int(j.get("after_replies") or 3),
            "on_error": bool(j.get("on_error", True))}


def account_rating_with(request, user, p):
    from .. import ratings_api as _r
    rating = str(p.get("rating") or "")
    if rating not in _RATINGS:
        return {"ok": False, "error": "Pick Bad, Fine or Good"}
    try:
        replies = max(0, int(p.get("reply_count") or 0))
    except (TypeError, ValueError):
        replies = 0
    body = {"rating": rating, "conv_id": _s(p.get("conv_id"), 80), "reply_count": replies,
            "trigger": _s(p.get("trigger") or "replies", 20), "model": _s(p.get("model"), 120),
            "provider": _s(p.get("provider"), 60), "effort": _s(p.get("effort"), 20),
            "app_version": "web", "platform": "Kryex on the web",
            "client_time": _s(p.get("client_time"), 40), "time_zone": _s(p.get("time_zone"), 60),
            "locale": _s(p.get("locale"), 20), "client_id": _s(p.get("client_id"), 64)}
    try:
        j = _r.submit_rating(body, request, user=user) or {}
    except HTTPException as e:
        return {"ok": False, "error": _detail(e) or "Sending your rating didn't work. Try again."}
    return {"ok": True, "id": j.get("id")}


def account_rating_comment(user, p):
    from .. import ratings_api as _r
    try:
        rid = int(p.get("id"))
    except (TypeError, ValueError):
        return {"ok": False, "error": "Unknown rating"}
    text = str(p.get("comment") or "").strip()
    if not text:
        return {"ok": False, "error": "Write a few words first"}
    try:
        _r.rating_comment(rid, {"comment": text[:2000]}, user=user)
    except HTTPException as e:
        return {"ok": False, "error": _detail(e) or "Sending your note didn't work. Try again."}
    return {"ok": True}


def account_request_access(user, p):
    from .. import gateway as _gw
    key = _engine.resolve_model(user, str(p.get("model_key") or "").strip())
    if not key:
        return {"ok": False, "message": "No model to ask about.", "network": False}
    kind = p.get("kind") if p.get("kind") in ("access", "more_usage") else None
    body = {"model_key": key}
    if kind:
        body["kind"] = kind
    note = str(p.get("note") or "").strip()[:500]
    if note:
        body["note"] = note
    try:
        j = _gw.request_access(body, user=user) or {}
    except HTTPException as e:
        if e.status_code == 403 and e.detail == "Account suspended":
            return {"ok": False, "network": False, "message": "Your Kryex account has been suspended. If you think this is "
                                                              "a mistake, email support@kryexlabs.com."}
        if e.status_code == 404:
            return {"ok": False, "network": False, "message": "Kryex doesn't know this model any more — refresh your "
                                                              "models and try again."}
        return {"ok": False, "network": False, "message": _detail(e) or f"Couldn't send the request ({e.status_code}) — try again."}
    k = j.get("kind") or kind or "more_usage"
    created = bool(j.get("created", True))
    if j.get("status") == "granted" and j.get("auto"):
        return {"ok": True, "created": created, "status": "granted", "auto": True, "id": j.get("id"), "kind": k,
                "amount": j.get("amount"), "until": j.get("until"),
                "message": str(j.get("message") or "Done: you have more to use now."), "network": False}
    msg = (_SENT_MORE if k == "more_usage" else _SENT_ACCESS) if created else (
        _ALREADY if (j.get("status") or "pending") == "pending" else _SENT_MORE)
    return {"ok": True, "created": created, "status": j.get("status") or "pending", "id": j.get("id"), "kind": k,
            "message": msg, "network": False}


def account_limits(user, p):
    from .. import gateway as _gw
    try:
        return {"ok": True, **(_gw.usage_limits(user=user) or {})}
    except HTTPException as e:
        return {"ok": False, "error": _detail(e) or ("Account suspended" if e.status_code == 403 else "Usage fetch failed")}


def account_feedback(user, p):
    from .. import feedback_api as _fb
    import uuid as _uuid
    if len(str(p.get("message") or "").strip()) < 3:
        return {"ok": False, "code": "invalid", "error": "Tell us a little about what happened first."}
    body = dict(p)
    body["client_id"] = _uuid.uuid4().hex
    try:
        _fb.submit_feedback(body, user=user)
    except HTTPException as e:
        return {"ok": False, "code": "error", "error": _detail(e) or "Couldn't send your report. Try again."}
    return {"ok": True, "queued": True}



# ── sharing an artifact (the desktop's /code/artifact/share; the organization's sharing policy applies) ──────────────
def artifact_share(user, p):
    from .. import artifacts as _shares
    cid = _own_conv(user["sub"], p)
    if not cid:
        return _err(404, "Conversation not found")
    op = str(p.get("op") or "").strip()
    aid = str(p.get("artifact_id") or "").strip()
    if op != "policy" and not _arts.valid_id(aid):
        return _err(400, "artifact_id required")
    try:
        if op == "policy":
            body = _shares.member_policy(user=user)
        elif op == "get":
            body = _shares.member_get_share(aid, user=user)
        elif op == "unshare":
            body = _shares.member_unshare(aid, user=user)
        elif op == "reset":
            body = _shares.member_reset_link(aid, user=user)
        elif op == "share":
            v = p.get("version")
            try:
                rec = _arts.read(user["sub"], cid, aid, int(v) if v else None)
            except (ValueError, TypeError) as e:
                return _err(404, str(e))
            req = {"artifact_id": aid, "title": rec["title"], "html": rec["html"], "version": rec["version"],
                   "access": str(p.get("access") or "private"),
                   "emails": [str(e) for e in (p.get("emails") or []) if str(e).strip()][:50]}
            if p.get("expires_days") is not None:
                try:
                    req["expires_days"] = int(p.get("expires_days"))
                except (TypeError, ValueError):
                    return _err(400, "expires_days must be a number of days")
            if isinstance(p.get("listed"), bool):
                req["listed"] = p["listed"]
            body = _shares.member_share(_shares.ShareBody(**req), user=user)
        else:
            return _err(400, "unknown op")
    except HTTPException as e:
        d = e.detail
        msg = d if isinstance(d, str) else (d.get("message") if isinstance(d, dict) and d.get("message") else
                                              "Sharing isn't available right now." if e.status_code == 404 else
                                              f"Kryex said {e.status_code}.")
        return _err(e.status_code if e.status_code in (401, 403, 404, 413, 422) else 502, msg)
    return dict(body or {}, ok=True)


# ── "Ask Kryex to change this" on an artifact (the desktop's /code/artifact/comment) ────────────────────────────────
def artifact_comment(user, p):
    """While a turn runs the comment reaches it before its next model call (the turn says artifact_comments_applied);
    when nothing runs this answers queued 0 and the app sends the comment as a normal message, as it does today."""
    import uuid as _uuid
    cid = _own_conv(user["sub"], p)
    text = str(p.get("text") or "").strip()[:2000]
    if not cid or not text:
        return _err(400, "text required")
    title = str(p.get("title") or "")[:120]
    aid = str(p.get("artifact_id") or "")[:40]
    note = f"[A comment on the artifact {aid} \"{title}\" from the person:]\n{text}"
    with _db() as con:
        ok = _index.add_steer(con, user["sub"], cid, "ac_" + _uuid.uuid4().hex[:12], note)
    return {"ok": True, "queued": 1 if ok else 0}



# ── sharing a chat with people (the desktop's /code/share/*; Kryex Cloud's own shares, migration 070) ───────────────
def share_create(user, p):
    from . import share as _sh
    from .. import session_shares as _ss
    uid, cid = user["sub"], _cid(p)
    row = _row_or_none(uid, cid) if cid else None
    if not row:
        return _err(404, "No such conversation")
    conv = _store.load_conv(uid, cid)
    conv["id"] = cid
    try:
        snap = _sh.snapshot(_engine.load_view(uid, conv, row))
    except ValueError as e:
        return _err(422, str(e))
    summary = {"title": snap["title"], "messages": len(snap["payload"]["messages"]), "bytes": snap["bytes"],
               "removed": snap["removed"], "removed_total": sum(snap["removed"].values()),
               "images_dropped": snap["images_dropped"], "has_notes": False,
               "too_big": snap["bytes"] > _sh.MAX_PAYLOAD_BYTES}
    if p.get("preview"):
        return dict(summary, ok=True)
    if summary["too_big"]:
        return _err(413, f"This conversation is {snap['bytes'] / 1048576:.1f} MB even without images — sharing allows "
                         "up to 8 MB.")
    recipients = [str(e).strip().lower() for e in (p.get("recipients") or []) if str(e).strip()]
    bad = [e for e in recipients if not _sh._EMAIL_RE.match(e)]
    if not recipients or bad:
        return _err(422, f"Check this email: {bad[0]}" if bad else "Add the email of at least one person to share with.")
    req = {"title": snap["title"], "model_label": snap["model_label"], "payload": snap["payload"],
           "recipients": recipients[:20], "note": str(p.get("note") or "").strip()[:500]}
    if p.get("expires_days") is not None:
        try:
            req["expires_days"] = int(p["expires_days"])
        except (TypeError, ValueError):
            return _err(400, "expires_days must be a number of days")
    try:
        body = _ss.share_session(_ss.ShareBody(**req), user=user) or {}
    except HTTPException as e:
        code, msg = _sh.http_error(e)
        return _err(code, msg)
    return dict(body, summary=summary, ok=True)


def share_inbox(user, p):
    from . import share as _sh
    from .. import session_shares as _ss
    try:
        body = _ss.shared_with_me(user=user) or {}
    except HTTPException as e:
        code, msg = _sh.http_error(e)
        return _err(code, msg)
    with _db() as con:
        for s in body.get("shares") or []:
            s["local_conv_id"] = _index.find_legacy(con, user["sub"], "share_" + str(s.get("token") or "")) if s.get("token") else ""
    return dict(body, ok=True)


def share_mine(user, p):
    from . import share as _sh
    from .. import session_shares as _ss
    try:
        return dict(_ss.my_shares(user=user) or {}, ok=True)
    except HTTPException as e:
        code, msg = _sh.http_error(e)
        return _err(code, msg)


def share_revoke(user, p):
    from . import share as _sh
    from .. import session_shares as _ss
    token = str(p.get("token") or "").strip()
    if not _sh._TOKEN_RE.match(token):
        return _err(400, "token is required")
    try:
        return dict(_ss.revoke_share(token, user=user) or {}, ok=True)
    except HTTPException as e:
        code, msg = _sh.http_error(e)
        return _err(code, msg)


def share_import(user, p):
    """A chat someone shared becomes a NEW chat of this person's, marked "Shared by <name>" (once per share)."""
    from . import share as _sh
    from .. import session_shares as _ss
    from .api import _clean_import_message
    uid = user["sub"]
    token = str(p.get("token") or "").strip()
    if not _sh._TOKEN_RE.match(token):
        return _err(400, "token is required")
    ref = "share_" + token
    with _db() as con:
        prev = _index.find_legacy(con, uid, ref)
    if prev and not p.get("again"):
        return {"ok": True, "conv_id": prev, "existing": True}
    try:
        body = _ss.open_shared(token, user=user) or {}
    except HTTPException as e:
        code, msg = _sh.http_error(e)
        return _err(code, msg)
    share, snap = body.get("share") or {}, body.get("payload") or {}
    msgs = [c for c in (_clean_import_message(m) for m in (snap.get("messages") or [])) if c]
    if not any(m["role"] == "user" for m in msgs):
        return _err(422, "This shared session has no messages.")
    who = (share.get("from_name") or "").strip() or share.get("from_email") or "someone"
    user_turns = sum(1 for m in msgs if m["role"] == "user" and any(b["type"] == "text" for b in m["content"]))
    notice = {"role": "assistant", "_display_only": True, "_display_kind": "import_notice", "_id": _engine.new_id("d"),
              "_ts": time.time(), "_import": {"provider": "kryex_shared", "name": who, "from_email": share.get("from_email") or "",
                                              "messages": len(msgs), "turns": user_turns, "note": share.get("note") or "",
                                              "updated": (snap.get("meta") or {}).get("shared_at") or 0, "original_cwd": ""},
              "content": [{"type": "text", "text": f"Shared by {who}"}]}
    title = (share.get("title") or (snap.get("meta") or {}).get("title") or "Shared session").strip()[:80]
    with _db() as con:
        meta = _index.create(con, uid, user.get("org_id"), title=title, origin="shared", legacy_ref=ref, title_source="auto")
    nid = meta["id"]
    conv = {"v": 2, "id": nid, "messages": [notice] + msgs, "turn_meta": [], "attachments": [], "files": {}, "written": {},
            "imported_from": {"provider": "kryex_shared", "name": who, "source_id": token}}
    _engine._close_open_calls(conv, "[Not run.]")
    _store.save_conv(uid, nid, conv)
    with _db() as con:
        _index.update(con, uid, nid, message_count=user_turns)
    return {"ok": True, "conv_id": nid, "title": title, "existing": False}


SYNC = {
    "code/sessions/list": sessions_list, "code/sessions/load": sessions_load, "code/sessions/rename": sessions_rename,
    "code/sessions/delete": sessions_delete, "code/sessions/flag": sessions_flag, "code/sessions/fork": sessions_fork,
    "code/sessions/nest": sessions_nest, "code/sessions/peek": sessions_peek, "code/stop": stop, "code/steer": steer,
    "code/steer/cancel": steer_cancel, "code/artifact/list": artifact_list, "code/artifact/read": artifact_read,
    "code/artifact/save_user": artifact_save_user, "code/file/read": file_read,
    "code/memory/pin": memory_pin, "code/memory/state": memory_state, "code/memory/compact": memory_compact,
    "code/memory/compact-status": memory_compact_status, "code/files/raw": files_raw, "code/search": search,
    "code/files/preview": files_preview, "code/files/image": files_image, "code/memory/edit_notes": memory_edit_notes,
    "code/approve": approve,
    "account/rating-config": account_rating_config, "account/rating-comment": account_rating_comment,
    "account/request-access": account_request_access, "account/limits": account_limits,
    "account/feedback": account_feedback,
    "code/artifact/share": artifact_share, "code/artifact/comment": artifact_comment,
    "code/share/create": share_create, "code/share/inbox": share_inbox, "code/share/mine": share_mine,
    "code/share/revoke": share_revoke, "code/share/import": share_import,
}


async def account_rating(request, user, p):
    return await run_in_threadpool(account_rating_with, request, user, p)

async def chat_memory_instruct(request, user, p):
    """Settings > Memory's "Tell Kryex what to change": the person's own model (the one they chat with: p.model_id)
    rewrites their memory as they say -- one short call, its JSON changes applied (app/chat/memory.py)."""
    from . import memory as _memory
    uid, text = user["sub"], str(p.get("text") or "").strip()
    if not _memory.ENABLED:
        return {"ok": False, "error": "not available yet"}
    if not text:
        return {"ok": False, "error": "Type what to change."}
    why = _memory.refused(text)
    if why:
        return {"ok": False, "error": why}
    with _db() as con:
        st = _memory.state(con, uid)
    if not st.get("allowed"):
        return {"ok": False, "error": "Your organization has turned memory off."}
    model = _engine.resolve_model(user, str(p.get("model_id") or ""))
    if not model:
        return {"ok": False, "error": "Pick a model first."}
    own_spec = None
    if _ownkey.is_own(model):
        try:
            with _db() as con:
                own_spec = _ownkey.resolve(con, user, model, None)
        except HTTPException:
            return {"ok": False, "error": "That model's key isn't available: pick another model."}
    reply, answered = await _engine.side_call_ex(request, user, model, _memory.INSTRUCT_SYSTEM,
                                                 _memory.instruct_prompt(st, text), 4000, own_spec)
    if not answered or not str(reply or "").strip():
        return {"ok": False, "error": "Kryex couldn't make that change right now. Try again."}
    with _db() as con:
        out = _memory.apply_instruct(con, uid, reply)
        if out.get("ok"):
            out["state"] = _memory.state(con, uid)
    return out


async def voice_transcribe(request, user, p):
    """The mic in the web app (Chat and Code, a computer or a phone): one dictation chunk -> {text}, the desktop's own
    /code/voice/transcribe_groq answer shape ({text} / {ok: false, error, code}), so the app's words for each failure
    (quota, not configured, ...) are the same. The same Groq call, pacing and free-plan rules as the desktop app's
    (app/voice_gateway.transcribe); no machine is involved."""
    from .. import voice_gateway as _voice
    try:
        out = await run_in_threadpool(_voice.transcribe, request, user, p)
    except HTTPException as e:
        d = e.detail if isinstance(e.detail, dict) else {}
        msg = str(d.get("message") or (e.detail if isinstance(e.detail, str) else "") or "Transcription failed")
        code = str(d.get("code") or ("quota_exceeded" if e.status_code == 429 else "upstream_error"))
        return _err(e.status_code, msg, code=code)
    return {"ok": True, "text": str((out or {}).get("text") or "")}


ASYNC = {"code/chat": chat, "code/sessions/autotitle": sessions_autotitle, "code/next_prompt": next_prompt,
         "account/rating": account_rating, "code/chat_memory/instruct": chat_memory_instruct,
         "code/voice/transcribe_groq": voice_transcribe}
# Settings on the web (Account, My requests / reports, Usage, global instructions, the organization's content): the
# cloud's own answers in the desktop's shapes, so opening Settings in Chat never starts the person's machine.
from . import account_rpc as _account_rpc  # noqa: E402
SYNC.update(_account_rpc.HANDLERS)
PATHS = set(SYNC) | set(ASYNC)


async def dispatch(request, user: dict, path: str, payload: dict):
    path = path.strip("/")
    if path in ASYNC:
        return await ASYNC[path](request, user, payload)
    fn = SYNC.get(path)
    if not fn:
        raise HTTPException(404, "Not available for a cloud chat")
    return await run_in_threadpool(fn, user, payload)
