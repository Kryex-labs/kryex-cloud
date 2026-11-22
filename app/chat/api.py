"""/v1/chat/*: Kryex Chat v2 routes. Signed in with the Kryex licence (the desktop's own; on the web, the one the web
broker holds for the person). Every route is scoped to the caller: another person's chat id is simply "not found".

    GET    /v1/chat/conversations                      the person's chats (pinned first, newest first; ?q= search titles)
    POST   /v1/chat/conversations                      a new chat {title?, id?}
    GET    /v1/chat/conversations/{id}                 one chat: messages as shown, its artifacts and files
    PATCH  /v1/chat/conversations/{id}                 rename / pin / archive {title?, pinned?, archived?}
    DELETE /v1/chat/conversations/{id}                 delete it, with everything it made and everything attached
    POST   /v1/chat/conversations/{id}/messages        send {text, model, attachments?, ui_language?} -> server-sent events
    POST   /v1/chat/conversations/{id}/stop            stop the running answer
    POST   /v1/chat/conversations/{id}/files           attach a file {name, mime, data (base64)} -> {id, name, kind, size}
    GET    /v1/chat/conversations/{id}/files/{fid}     download an attached file
    GET    /v1/chat/conversations/{id}/artifacts/{aid} an artifact's content (?version=)
Sharing an artifact uses the existing PUT /v1/artifacts/share (the organization's sharing policy applies).
"""
from __future__ import annotations

import base64
import binascii
import re
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response, StreamingResponse
from starlette.concurrency import run_in_threadpool

from ..gateway import license_user
from . import engine as _engine
from . import index as _index
from . import ownkey as _ownkey
from . import store as _store

router = APIRouter()

TEXT_MAX = 100_000
FILE_MAX = 10 * 1024 * 1024
_TEXT_EXT = {".txt", ".md", ".csv", ".json", ".py", ".js", ".ts", ".tsx", ".jsx", ".html", ".css", ".java", ".c", ".cpp",
             ".h", ".cs", ".go", ".rs", ".rb", ".php", ".sh", ".yml", ".yaml", ".toml", ".xml", ".sql", ".kt", ".swift",
             ".ini", ".log", ".tex"}
_IMAGE = {"image/png", "image/jpeg", "image/gif", "image/webp"}


def _db():
    from ..main import db
    return db()


def _meta_or_404(uid: str, cid: str) -> dict:
    with _db() as con:
        m = _index.get(con, uid, cid)
    if not m:
        raise HTTPException(404, "Chat not found")
    return m


@router.get("/v1/chat/conversations")
def list_conversations(limit: int = 50, before: str = "", archived: bool | None = None, q: str = "",
                       user: dict = Depends(license_user)):
    with _db() as con:
        return {"conversations": _index.list_convs(con, user["sub"], limit, before, archived, q)}


@router.post("/v1/chat/conversations")
def create_conversation(body: dict | None = None, user: dict = Depends(license_user)):
    body = body or {}
    with _db() as con:
        return _index.create(con, user["sub"], user.get("org_id"), title=str(body.get("title") or ""),
                             cid=str(body.get("id") or "") or None)


@router.get("/v1/chat/conversations/{cid}")
def get_conversation(cid: str, user: dict = Depends(license_user)):
    meta = _meta_or_404(user["sub"], cid)
    conv = _store.load_conv(user["sub"], cid)
    return {**meta, "messages": _engine.display_messages(conv),
            "artifacts": list((conv.get("artifacts") or {}).values()), "files": list((conv.get("files") or {}).values())}


@router.patch("/v1/chat/conversations/{cid}")
def patch_conversation(cid: str, body: dict, user: dict = Depends(license_user)):
    fields = {k: body[k] for k in ("title", "pinned", "archived") if k in (body or {})}
    for k in ("pinned", "archived"):
        if k in fields and not isinstance(fields[k], bool):
            raise HTTPException(400, f"{k} must be true or false")
    with _db() as con:
        if not _index.update(con, user["sub"], cid, **fields):
            raise HTTPException(404, "Chat not found")
        return _index.get(con, user["sub"], cid)


@router.delete("/v1/chat/conversations/{cid}")
def delete_conversation(cid: str, user: dict = Depends(license_user)):
    uid = user["sub"]
    _meta_or_404(uid, cid)
    conv = _store.load_conv(uid, cid)
    with _db() as con:
        _index.soft_delete(con, uid, cid)
    try:
        _store.delete_conv(uid, conv)
    except Exception:
        pass                                    # the index already hides it; storage is cleaned on the next try
    return {"ok": True}


@router.post("/v1/chat/conversations/{cid}/messages")
async def send_message(cid: str, request: Request, user: dict = Depends(license_user)):
    body = await request.json()
    if not isinstance(body, dict):
        raise HTTPException(400, "The request body must be a JSON object.")
    text = str(body.get("text") or "")
    if len(text) > TEXT_MAX:
        raise HTTPException(413, f"That message is too long ({len(text)} characters; the limit is {TEXT_MAX}).")
    attachments = [str(a) for a in (body.get("attachments") or []) if isinstance(a, str)][:20]
    if not text.strip() and not attachments:
        raise HTTPException(400, "Type a message or attach a file.")
    model = str(body.get("model") or "").strip()
    if not model:
        raise HTTPException(400, "Pick a model.")
    if not _index.valid_id(cid):
        raise HTTPException(400, "Bad chat id")
    uid = user["sub"]

    def ensure():
        with _db() as con:
            return _index.get(con, uid, cid) or _index.create(con, uid, user.get("org_id"), model=model, cid=cid)
    await run_in_threadpool(ensure)
    own = body.get("own_key") if isinstance(body.get("own_key"), dict) else None    # kept on the person's computer: this turn only
    gen = _engine.turn(request, user, cid, text, model, attachments, str(body.get("ui_language") or ""), own)
    return StreamingResponse(gen, media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ── models and the person's own keys ────────────────────────────────────────────────────────────────────────────────
@router.get("/v1/chat/models")
def chat_models(user: dict = Depends(license_user)):
    """Everything the person can chat with: Kryex models (as GET /v1/models) and their saved own-key models."""
    from .. import gateway as _gw
    kryex = _gw.list_models(user)
    with _db() as con:
        own = _ownkey.own_models(con, user)
    return {"kryex": kryex, "own": own, "personal_keys": _ownkey.personal_keys_allowed(user),
            "providers": [{"id": k, "name": v[0]} for k, v in _ownkey.PROVIDERS.items()]}


@router.get("/v1/chat/keys")
def list_keys(user: dict = Depends(license_user)):
    with _db() as con:
        return {"keys": _ownkey.list_keys(con, user["sub"]), "personal_keys": _ownkey.personal_keys_allowed(user)}


@router.post("/v1/chat/keys")
def save_key(body: dict, user: dict = Depends(license_user)):
    """Save a key to the account {provider, key, models, label?}. The key is never returned again (only its last 4)."""
    with _db() as con:
        return _ownkey.save_key(con, user, (body or {}).get("provider"), (body or {}).get("key"),
                                (body or {}).get("models"), (body or {}).get("label") or "")


@router.post("/v1/chat/keys/models")
def provider_models(body: dict, user: dict = Depends(license_user)):
    """The provider's model list for a key being added (helps picking; the key isn't stored by this call)."""
    if not _ownkey.personal_keys_allowed(user):
        raise HTTPException(403, "Your organization has turned off personal API keys.")
    return {"models": _ownkey.list_provider_models(str((body or {}).get("provider") or "").lower(),
                                                   str((body or {}).get("key") or ""))}


@router.patch("/v1/chat/keys/{kid}")
def update_key(kid: str, body: dict, user: dict = Depends(license_user)):
    if not _index.valid_id(kid):
        raise HTTPException(404, "Key not found")
    with _db() as con:
        if not _ownkey.update_models(con, user["sub"], kid, (body or {}).get("models")):
            raise HTTPException(404, "Key not found")
        return {"ok": True}


@router.delete("/v1/chat/keys/{kid}")
def delete_key(kid: str, user: dict = Depends(license_user)):
    if not _index.valid_id(kid):
        raise HTTPException(404, "Key not found")
    with _db() as con:
        if not _ownkey.delete_key(con, user["sub"], kid):
            raise HTTPException(404, "Key not found")
        return {"ok": True}


@router.post("/v1/chat/import")
def import_chat(body: dict, user: dict = Depends(license_user)):
    """An earlier chat from the person's cloud machine, brought into Chat so it can be continued with its context.
    The web broker reads it from the machine's own copy (only the broker can) and sends {legacy_ref, title,
    messages: [{role: user|assistant, text}]}. Importing the same one again returns the chat it already became."""
    body = body or {}
    ref = re.sub(r"[^A-Za-z0-9_-]", "", str(body.get("legacy_ref") or ""))[:64]
    if not ref:
        raise HTTPException(400, "legacy_ref is required")
    msgs = []
    for m in (body.get("messages") or [])[:600]:
        role = (m or {}).get("role")
        text = str((m or {}).get("text") or "")[:50_000]
        if role in ("user", "assistant") and text.strip():
            msgs.append((role, text))
    if not msgs:
        raise HTTPException(400, "Nothing to import")
    uid = user["sub"]
    with _db() as con:
        hit = con.run("select id from kryex.chat_conversations where user_id = cast(:u as uuid) and legacy_ref = :r "
                      "and deleted_at is null", u=uid, r=ref)
        if hit:
            return {**_index.get(con, uid, str(hit[0][0])), "imported": False}
        meta = _index.create(con, uid, user.get("org_id"), title=str(body.get("title") or "Earlier chat")[:200],
                             origin="web_machine", legacy_ref=ref)
    conv = _store.load_conv(uid, meta["id"])
    for role, text in msgs:
        conv["messages"].append({"role": role, "content": text, "_id": "m" + uuid.uuid4().hex[:16], "_imported": True,
                                 **({"_shown": text} if role == "user" else {})})
    _store.save_conv(uid, meta["id"], conv)
    with _db() as con:
        _index.update(con, uid, meta["id"], message_count=sum(1 for r, _ in msgs if r == "user"))
        return {**_index.get(con, uid, meta["id"]), "imported": True}


@router.post("/v1/chat/conversations/{cid}/stop")
def stop(cid: str, user: dict = Depends(license_user)):
    with _db() as con:
        return {"ok": True, "stopping": _index.request_stop(con, user["sub"], cid)}


def _kind(name: str, mime: str) -> str:
    low = name.lower()
    if mime in _IMAGE:
        return "image"
    if mime == "application/pdf" or low.endswith(".pdf"):
        return "pdf"
    if mime.startswith("text/") or any(low.endswith(e) for e in _TEXT_EXT) or mime in ("application/json", "application/xml"):
        return "text"
    return ""


@router.post("/v1/chat/conversations/{cid}/files")
def attach_file(cid: str, body: dict, user: dict = Depends(license_user)):
    uid = user["sub"]
    if not _index.valid_id(cid):
        raise HTTPException(400, "Bad chat id")
    name = re.sub(r"[\\/:*?\"<>|\x00-\x1f]", "_", str((body or {}).get("name") or "file"))[:160]
    mime = str((body or {}).get("mime") or "").lower()[:100]
    try:
        data = base64.b64decode(str((body or {}).get("data") or ""), validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(400, "The file data must be base64.")
    if not data:
        raise HTTPException(400, "The file is empty.")
    if len(data) > FILE_MAX:
        raise HTTPException(413, f"That file is too big ({len(data) // 1024 // 1024} MB; the limit is {FILE_MAX // 1024 // 1024} MB).")
    kind = _kind(name, mime)
    if not kind:
        raise HTTPException(415, "Chat can read images, PDFs and text or code files. For other files, use the Code tab.")
    if kind == "text":
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            raise HTTPException(415, "That file isn't text Chat can read.")
    with _db() as con:
        if not _index.get(con, uid, cid):
            _index.create(con, uid, user.get("org_id"), cid=cid)
    fid = "f" + uuid.uuid4().hex[:16]
    _store.put_file(uid, fid, data, mime or "application/octet-stream")
    conv = _store.load_conv(uid, cid)
    meta = {"id": fid, "name": name, "mime": mime, "kind": kind, "size": len(data)}
    conv.setdefault("files", {})[fid] = meta
    _store.save_conv(uid, cid, conv)
    return meta


@router.get("/v1/chat/conversations/{cid}/files/{fid}")
def download_file(cid: str, fid: str, user: dict = Depends(license_user)):
    uid = user["sub"]
    _meta_or_404(uid, cid)
    f = (_store.load_conv(uid, cid).get("files") or {}).get(fid)
    raw = _store.get_file(uid, fid) if f else None
    if raw is None:
        raise HTTPException(404, "File not found")
    return Response(raw, media_type=f.get("mime") or "application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{f["name"]}"',
                             "X-Content-Type-Options": "nosniff"})


@router.get("/v1/chat/conversations/{cid}/artifacts/{aid}")
def get_artifact(cid: str, aid: str, version: int = 0, user: dict = Depends(license_user)):
    uid = user["sub"]
    _meta_or_404(uid, cid)
    a = (_store.load_conv(uid, cid).get("artifacts") or {}).get(aid)
    if not a:
        raise HTTPException(404, "Artifact not found")
    v = version if 1 <= version <= a["version"] else a["version"]
    return {**a, "shown_version": v, "content": _store.get_artifact(uid, aid, v) or ""}
