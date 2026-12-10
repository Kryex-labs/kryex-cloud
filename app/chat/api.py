"""/v1/chat/*: chats without a machine. Signed in as the person (app/chat/auth.py: the desktop's licence, or the web
broker's signature for them). Every route is scoped to the caller: another person's chat id is simply "not found".

    POST   /v1/chat/rpc/<path>                   the app's own Chat request to its backend, answered by the cloud
                                                 (rpc.py: sessions, a turn as server-sent events, stop, send now,
                                                 titles, artifacts, files) -- same body, same answer
    POST   /v1/chat/files/{cid}                  attach a file {name, mime, data (base64)} -> {id, name, kind, size, path}
    GET    /v1/chat/raw/{cid}?path=              download a file of the chat (one it was given, or one it wrote)
    GET    /v1/chat/models                       Kryex models and the person's saved own-key models
    GET|POST /v1/chat/keys, POST /v1/chat/keys/models, PATCH|DELETE /v1/chat/keys/{id}
                                                 the person's own API keys saved to the account (encrypted)
    POST   /v1/chat/import                       an earlier chat from the person's cloud machine, continued here
"""
from __future__ import annotations

import base64
import binascii
import json
import os
import re
import time
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response

from .auth import chat_user
from . import artifacts as _arts
from . import index as _index
from . import ownkey as _ownkey
from . import rpc as _rpc
from . import store as _store
from . import tools as _tools

router = APIRouter()

FILE_MAX = 10 * 1024 * 1024
_TEXT_EXT = {".txt", ".md", ".csv", ".json", ".py", ".js", ".ts", ".tsx", ".jsx", ".html", ".css", ".java", ".c", ".cpp",
             ".h", ".cs", ".go", ".rs", ".rb", ".php", ".sh", ".yml", ".yaml", ".toml", ".xml", ".sql", ".kt", ".swift",
             ".ini", ".log", ".tex", ".r", ".m", ".dart", ".vue", ".svelte", ".scss", ".env.example", ".bat", ".ps1"}
_IMAGE = {"image/png", "image/jpeg", "image/gif", "image/webp"}


def _db():
    from ..main import db
    return db()


@router.post("/v1/chat/rpc/{path:path}")
async def chat_rpc(path: str, request: Request, user: dict = Depends(chat_user)):
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        raise HTTPException(400, "The request body must be a JSON object.")
    return await _rpc.dispatch(request, user, path, payload)


# ── files ───────────────────────────────────────────────────────────────────────────────────────────────────────────
def _kind(name: str, mime: str) -> str:
    from . import docs as _docs
    low = name.lower()
    if mime in _IMAGE:
        return "image"
    if _docs.is_doc(name):
        return "doc"                                     # Word / Excel / PowerPoint: their text is read (docs.py)
    if mime == "application/pdf" or low.endswith(".pdf"):
        return "pdf"
    if mime.startswith("text/") or any(low.endswith(e) for e in _TEXT_EXT) or mime in ("application/json", "application/xml"):
        return "text"
    return ""


@router.post("/v1/chat/files/{cid}")
def attach_file(cid: str, body: dict, user: dict = Depends(chat_user)):
    uid = user["sub"]
    if not _index.valid_id(cid):
        raise HTTPException(400, "Bad chat id")
    name = re.sub(r"[\\/:*?\"<>|\x00-\x1f]", "_", str((body or {}).get("name") or "file"))[:160] or "file"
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
    from . import docs as _docs
    if not kind and _docs.ext_of(name) in _docs.OLD:
        old = _docs.ext_of(name)
        raise HTTPException(415, f"That's an older {old} file. Save it as {_docs.OLD[old]} and attach it again.")
    if not kind:
        raise HTTPException(415, "Chat can read images, PDFs, Word, Excel, PowerPoint and text or code files. For "
                                 "other files, use the Code tab.")
    if kind == "doc":
        try:
            _docs.extract(data, name)                    # refused now if it can't be read, not later in a reply
        except _docs.DocError as e:
            raise HTTPException(415, f"Kryex can't read that file: {e}.")
    if kind == "text":
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            raise HTTPException(415, "That file isn't text Chat can read.")
    with _db() as con:
        if not (_index.get(con, uid, cid) or _index.create(con, uid, user.get("org_id"), cid=cid)):
            raise HTTPException(404, "Chat not found")
    fid = "f" + uuid.uuid4().hex[:16]
    _store.put_obj(uid, cid, f"f/{fid}", data, mime or "application/octet-stream")
    conv = _store.load_conv(uid, cid)
    meta = {"id": fid, "name": name, "mime": mime, "kind": kind, "size": len(data)}
    conv.setdefault("files", {})[fid] = meta
    _store.save_conv(uid, cid, conv)
    return {**meta, "path": _tools.upload_name(meta)}


@router.get("/v1/chat/raw/{cid}")
def download_file(cid: str, path: str = "", user: dict = Depends(chat_user)):
    uid = user["sub"]
    with _db() as con:
        if not _index.get(con, uid, cid):
            raise HTTPException(404, "File not found")
    conv = _store.load_conv(uid, cid)
    conv["id"] = cid
    f = _tools.find_upload(conv, path)
    if f:
        raw, name, mime = _store.get_obj(uid, cid, f"f/{f['id']}"), f["name"], f.get("mime") or "application/octet-stream"
    else:
        got = _tools.written_bytes(uid, conv, path)
        raw, mime = (got if got else (None, ""))
        name = path.rsplit("/", 1)[-1] or "file"
    if raw is None:
        raise HTTPException(404, "File not found")
    safe = re.sub(r"[^\w.\- ]", "_", name)[:120] or "file"
    return Response(raw, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{safe}"',
                                                   "X-Content-Type-Options": "nosniff"})


# ── what the web page needs to open Chat, with no machine ───────────────────────────────────────────────────────────
_MASK = "__MASKED__"                      # the desktop's own mask for a key that exists (http_server._API_KEY_MASK)
_MODES = ["plan", "manual", "accept_edits", "auto", "bypass"]


def app_model_id(key: str) -> str:
    """The id the app gives a Kryex model (kryex_account.py's synced entries)."""
    return "kryex-" + str(key).split("/", 1)[-1].replace("/", "-")


def openrouter_note_for(con, user: dict) -> bool:
    """Whether the web shows the once-only "Connect your OpenRouter account" note (openrouter-note.js) to this person.
    KRYEX_OPENROUTER_NOTE: "on" everyone, "off" no one, anything else (the default, "staff") only Kryex's platform
    admins -- so the real openrouter.ai sign-in is tried by staff before everyone is told about it. Never shown when
    the organization turned personal keys off. Connecting itself works for anyone either way."""
    if not _ownkey.personal_keys_allowed(user):
        return False
    mode = (os.environ.get("KRYEX_OPENROUTER_NOTE") or "staff").strip().lower()
    if mode in ("on", "off"):
        return mode == "on"
    try:
        return bool(con.run("select 1 from kryex.platform_admins where user_id = cast(:u as uuid) and status <> 'revoked'",
                            u=user["sub"]))
    except Exception:
        return False


@router.get("/v1/chat/bootstrap")
def bootstrap(user: dict = Depends(chat_user)):
    """The answers a page's startup requests get from a desktop backend, built from the cloud for this person, so the
    web's Chat opens without a machine: /account/state, /models/list, /app/edition, /secrets/status, /gateway/policy,
    /code/thinking/get -- each in the desktop's own shape."""
    from .. import gateway as _gw
    from .. import editions as _ed
    kryex = _gw.list_models(user) or {}
    with _db() as con:
        own = _ownkey.own_models(con, user)
        try:
            edition = _ed.for_user(con, user["sub"]) or "individual"
        except Exception:
            edition = "individual"
        or_note = openrouter_note_for(con, user)
        try:
            from .. import effort_caps as _effort_caps, policy as _policy
            effort_levels = _effort_caps.clean_levels(_policy.effort_levels_for(con, user["sub"])) if own else []
        except Exception:
            effort_levels = []
    models, default_id = [], None
    for m in kryex.get("data") or []:
        key = str((m or {}).get("id") or "")
        if not key:
            continue
        e = {"id": app_model_id(key), "label": f"Kryex · {m.get('display_name') or key}", "provider": "openai",
             "model_id": key, "api_key": _MASK, "base_url": "", "enabled": True, "kryex_managed": True,
             "shows_thinking": bool((m.get("thinking") or {}).get("visible")), "tier": "unknown", "small": False,
             "vision_capable_observed": False, "vision_incapable_observed": False}
        for k in ("context_window", "max_output_tokens", "inputs", "effort", "free_credit", "free_credit_replies"):
            if m.get(k):
                e[k] = m[k]
        if e.get("context_window"):
            e["context_window_static"] = e["context_window"]
            e["context_window_source"] = "kryex"
        if m.get("default") and not default_id:
            default_id = e["id"]
        models.append(e)
    for o in own:
        # The desktop's model card shows an account model under its real provider, by its own name (OpenRouter's name
        # for it when known: "Anthropic: Claude Haiku 5.5"), with "from your Kryex account" -- the same fields here.
        e = {"id": o["id"], "label": o.get("label") or o["name"], "provider": o["provider"], "model_id": o["name"], "api_key": _MASK,
             "base_url": "", "enabled": True, "own_key": True, "shows_thinking": False, "tier": "unknown", "small": False,
             "prompt_caching": o.get("prompt_caching") or "unknown", "provider_name": o.get("provider_name") or o["provider"],
             "account_key_id": o.get("account_key_id"), "account_model": True, "account_provider": o["provider"],
             "account_provider_name": o.get("provider_name") or o["provider"], "account_model_name": o["name"],
             "account_key_hint": o.get("key_hint") or ""}
        if o.get("context_window"):
            e["context_window"] = e["context_window_static"] = o["context_window"]
        # The Effort row and Show thinking of the REAL provider and model (the gateway resolves the pick the same way:
        # gateway._resolve_own_effort), as the desktop's effort.py does for account models.
        prov = _ownkey.PROVIDERS.get(o["provider"])
        if prov:
            eff = _gw.own_effort_public(prov[1], o["provider"], prov[2], o["name"], effort_levels)
            if eff:
                e["effort"] = eff
            e["shows_thinking"] = bool(_gw._shows_thinking(prov[1], o["provider"], prov[2], o["name"]))
        models.append(e)
    default_id = default_id or (models[0]["id"] if models else None)
    tier = str(user.get("tier") or "free")
    # The person's name and photo (Settings > Account), as the desktop's /account/state carries them: the sidebar chip
    # and the home greeting use them ("Geetha", not the email's "ecode950").
    try:
        from . import account_rpc as _account_rpc
        prof = _account_rpc._local(user)
    except Exception:
        prof = {}
    day = int(time.time()) + 86400
    return {
        "/account/state": {"ok": True, "signed_in": True, "cloud_url": "", "web": True,
                           "account": {"email": user.get("email") or "", "tier": tier, "license_exp": day,
                                       "name": prof.get("name") or "", "full_name": prof.get("full_name") or "",
                                       "display_name": prof.get("display_name") or "", "avatar": prof.get("avatar") or "",
                                       "license_hours_left": 24, "suspended": False,
                                       "gateway_models": [x["label"] for x in models if x.get("kryex_managed")]},
                           "signin_progress": {}, "session": {"license_seconds_left": 86400, "offline_grace": False,
                                                              "renewing": False, "last_renewed_at": int(time.time()),
                                                              "last_problem": ""}},
        "/models/list": {"models": models, "active_code_id": default_id, "active_ask_id": default_id,
                         "effort_by_model": {}, "conv_effort": {}, "revoked_managed": {}, "restore_active": {},
                         "supported_providers": [], "local_models_enabled": bool(_ownkey.personal_keys_allowed(user)),
                         "openrouter_note": or_note,
                         "kryex_models_refreshing": False},
        "/models/version": {"version": int(time.time())},
        "/app/edition": {"ok": True, "edition": edition, "known": True},
        "/secrets/status": {"protected": True, "backend": "kryex-cloud", "problem": ""},
        "/gateway/policy": {"min_permission_mode": "", "source": "", "allowed": list(_MODES), "exec_denied": False,
                            "rules": {"read_only": False, "refused": False, "message": "", "reason": ""}},
        "/code/thinking/get": {"show": True},
    }


# ── models and the person's own keys ────────────────────────────────────────────────────────────────────────────────
@router.get("/v1/chat/models")
def chat_models(user: dict = Depends(chat_user)):
    """Everything the person can chat with: Kryex models (as GET /v1/models) and their saved own-key models."""
    from .. import gateway as _gw
    kryex = _gw.list_models(user)
    with _db() as con:
        own = _ownkey.own_models(con, user)
    return {"kryex": kryex, "own": own, "personal_keys": _ownkey.personal_keys_allowed(user),
            "providers": [{"id": k, "name": v[0]} for k, v in _ownkey.PROVIDERS.items()]}


@router.get("/v1/chat/keys")
def list_keys(user: dict = Depends(chat_user)):
    with _db() as con:
        return {"keys": _ownkey.list_keys(con, user["sub"]), "personal_keys": _ownkey.personal_keys_allowed(user)}


@router.post("/v1/chat/keys")
def save_key(body: dict, user: dict = Depends(chat_user)):
    """Save a key to the account {provider, key, models, label?, via?}. The key is never returned again (only its last 4).
    via (migration 097): "connect_desktop" (the desktop app's Connect OpenRouter), "desktop" (copied from the desktop
    app's model list) or "pasted" (the default)."""
    b = body or {}
    with _db() as con:
        if str(b.get("provider") or "").strip().lower() == _ownkey.CUSTOM:
            # A connection kept for the person's own computers (never called by Kryex's servers).
            return _ownkey.save_custom(con, user, b.get("kind"), b.get("connection") if isinstance(b.get("connection"), dict) else {},
                                       b.get("models"), b.get("label") or "", key=str(b.get("key") or ""),
                                       base_url=str(b.get("base_url") or ""), via=b.get("via"))
        return _ownkey.save_key(con, user, b.get("provider"), b.get("key"), b.get("models"), b.get("label") or "",
                                via=b.get("via"))


@router.post("/v1/chat/keys/openrouter")
def connect_openrouter(body: dict, user: dict = Depends(chat_user)):
    """Connect OpenRouter from the web {code, code_verifier}: the one-time code from openrouter.ai/auth is exchanged
    here (the key is made on the person's OpenRouter account and saved sealed to theirs; it never goes back to the
    browser). Answers {ok, key: <listing without the key>, models}."""
    from . import engine as _engine
    with _db() as con:
        saved = _ownkey.connect_openrouter(con, user, (body or {}).get("code"), (body or {}).get("code_verifier"))
    _engine.trace("INFO", "openrouter connected", uid=user["sub"], key_id=saved["id"], models=len(saved["models"]))
    return {"ok": True, "key": saved, "models": [f"own:{saved['id']}:{m}" for m in saved["models"]]}


@router.post("/v1/chat/keys/openrouter/start")
def openrouter_start(body: dict, user: dict = Depends(chat_user)):
    """Begin Connect OpenRouter from the web {origin, back}: {auth_url} for a new tab (or this one). The sign-in waits
    with the account -- finished from any tab, after signing in again, or offered again on any device if it didn't."""
    with _db() as con:
        out = _ownkey.openrouter_start(con, user, (body or {}).get("origin") or "", (body or {}).get("back") or "/chat")
    return {"ok": True, **out}


@router.post("/v1/chat/keys/openrouter/complete")
def openrouter_complete(body: dict, user: dict = Depends(chat_user)):
    """Finish it {code, state}: the key is made on the person's OpenRouter account and kept sealed on theirs."""
    from . import engine as _engine
    with _db() as con:
        saved = _ownkey.openrouter_complete(con, user, (body or {}).get("code"), (body or {}).get("state"))
    _engine.trace("INFO", "openrouter connected", uid=user["sub"], key_id=saved["id"], models=len(saved["models"]), via="pending")
    return {"ok": True, "key": saved, "models": [f"own:{saved['id']}:{m}" for m in saved["models"]]}


@router.post("/v1/chat/keys/openrouter/pending")
def openrouter_pending(body: dict | None = None, user: dict = Depends(chat_user)):
    """Is a Connect OpenRouter waiting to finish, and is OpenRouter connected?"""
    with _db() as con:
        return {"ok": True, **_ownkey.openrouter_pending(con, user)}


@router.post("/v1/chat/keys/openrouter/dismiss")
def openrouter_dismiss(body: dict | None = None, user: dict = Depends(chat_user)):
    """'Not now' on an unfinished connection: it isn't offered again (a new Connect starts fresh)."""
    with _db() as con:
        return _ownkey.openrouter_dismiss(con, user)


@router.post("/v1/chat/keys/test")
def test_key(body: dict, user: dict = Depends(chat_user)):
    """Does a key work? {key_id} for one saved to the account (opened here), or {provider, key} for one being added.
    Answers {ok, error?}; the key is never returned or logged."""
    _ownkey._refuse_if_off(user)
    b = body or {}
    kid = str(b.get("key_id") or "")
    if kid:
        if not _uuid_ok(kid):
            raise HTTPException(404, "Key not found")
        with _db() as con:
            return _ownkey.test_saved(con, user, kid)
    return _ownkey.test_key(str(b.get("provider") or ""), str(b.get("key") or ""))


@router.post("/v1/chat/keys/models")
def provider_models(body: dict, user: dict = Depends(chat_user)):
    """The provider's model list for a key being added {provider, key}, or for one saved to the account {key_id}
    (helps picking; nothing is stored by this call). Hopscotch also answers `entries`: the picker's rich list (name
    and host, prices, context, tools, vision, prompt caching)."""
    if not _ownkey.personal_keys_allowed(user):
        raise HTTPException(403, "Your organization has turned off personal API keys.")
    b = body or {}
    kid = str(b.get("key_id") or "")
    if kid:
        if not _uuid_ok(kid):
            raise HTTPException(404, "Key not found")
        with _db() as con:
            entries = _ownkey.saved_model_entries(con, user, kid)
        return {"models": [e["id"] for e in entries], "entries": entries}
    provider, key = str(b.get("provider") or "").lower(), str(b.get("key") or "")
    entries = _ownkey.provider_model_entries(provider, key)
    if entries:
        return {"models": [e["id"] for e in entries], "entries": entries}
    return {"models": _ownkey.list_provider_models(provider, key)}


def _uuid_ok(v: str) -> bool:
    try:
        return str(uuid.UUID(str(v))) == str(v).lower()
    except (ValueError, TypeError, AttributeError):
        return False


@router.patch("/v1/chat/keys/{kid}")
def update_key(kid: str, body: dict, user: dict = Depends(chat_user)):
    """{models:[...]} replaces the list; {add:[...]} / {remove:[...]} change it without touching the rest (what the
    app's model picker and the desktop's account sync send). Answers {ok, models}."""
    if not _uuid_ok(kid):
        raise HTTPException(404, "Key not found")
    b = body or {}
    with _db() as con:
        if "add" in b or "remove" in b:
            out = _ownkey.change_models(con, user["sub"], kid, add=b.get("add") or [], remove=b.get("remove") or [])
            if out is None:
                raise HTTPException(404, "Key not found")
            return {"ok": True, "models": out}
        if not _ownkey.update_models(con, user["sub"], kid, b.get("models")):
            raise HTTPException(404, "Key not found")
        return {"ok": True}


_SECRET_FETCHES: dict = {}
SECRET_FETCH_LIMIT = 30          # an hour, per person: one sign-in adopting all their custom connections fits


@router.get("/v1/chat/keys/{kid}/secret")
def key_secret(kid: str, request: Request, user: dict = Depends(chat_user)):
    """A connection kept for the person's own computers (provider "custom"), for THEIR signed-in desktop to use
    locally: never a browser, never a web machine (both arrive as client "web"), never one of the 15 providers' keys
    (those are called through Kryex). Each fetch is audited; at most SECRET_FETCH_LIMIT an hour."""
    if user.get("client") == "web" or request.headers.get("x-kryex-broker"):
        raise HTTPException(403, detail={"code": "desktop_only", "message": "Only the Kryex desktop app can fetch a saved connection."})
    _ownkey._refuse_if_off(user)
    if not _uuid_ok(kid):
        raise HTTPException(404, "Key not found")
    now = time.time()
    seen = [t for t in _SECRET_FETCHES.get(user["sub"], []) if now - t < 3600]
    if len(seen) >= SECRET_FETCH_LIMIT:
        raise HTTPException(429, detail={"code": "slow_down", "message": "Too many saved connections fetched; try again later."})
    _SECRET_FETCHES[user["sub"]] = seen + [now]
    with _db() as con:
        out = _ownkey.custom_secret(con, user, kid)
        try:
            from .. import policy as _policy
            _policy.audit_event(con, "user", user["sub"], "own_key.secret_fetched",
                                {"key_id": kid, "kind": out.get("kind"), "device_id": user.get("device_id") or ""},
                                org_id=user.get("org_id"))
        except Exception:
            pass
    return out


@router.get("/v1/chat/keys/{kid}/account")
def key_account(kid: str, user: dict = Depends(chat_user)):
    """What OpenRouter (or Hopscotch) says about a key kept on the account -- spend today / this month / in all, its
    limit, the account's credit (Hopscotch: also its balance and the exact charges per model for the last 7 days) --
    in the desktop's /models/openrouter-account shape. The key never leaves the cloud."""
    _ownkey._refuse_if_off(user)
    if not _uuid_ok(kid):
        raise HTTPException(404, "Key not found")
    with _db() as con:
        return _ownkey.openrouter_account(con, user, kid)


@router.post("/v1/chat/keys/openrouter/models")
def openrouter_models(user: dict = Depends(chat_user)):
    """OpenRouter's public model list as the app's model picker shows it (no key needed)."""
    if not _ownkey.personal_keys_allowed(user):
        raise HTTPException(403, "Your organization has turned off personal API keys.")
    return {"ok": True, "models": _ownkey.openrouter_catalogue_entries()}


@router.delete("/v1/chat/keys/{kid}")
def delete_key(kid: str, user: dict = Depends(chat_user)):
    if not _uuid_ok(kid):
        raise HTTPException(404, "Key not found")
    with _db() as con:
        if not _ownkey.delete_key(con, user["sub"], kid):
            raise HTTPException(404, "Key not found")
        return {"ok": True}


# ── an earlier chat from the person's cloud machine ─────────────────────────────────────────────────────────────────
_IMPORT_BLOCKS = ("text", "tool_use", "tool_result")
# The images a tool round produced (browser screenshots, image files read), which the desktop sends to the model in
# their own user-role message after the tool results (code_agent; flagged `_tool_images` since 2026-12-10, the text
# alone before; the second wording is the pre-2026-10-30 one). Images aren't imported, so all that would arrive is that
# sentence -- drawn as a message the person never sent, and handed to the model as if they had said it.
_TOOL_IMAGES_PREFIXES = ("(Image(s) for the tool call(s) above", "(Screenshot(s) from browser_screenshot")


def _is_tool_images(m: dict) -> bool:
    if (m or {}).get("role") != "user":
        return False
    if m.get("_tool_images"):
        return True
    c = m.get("content")
    first = c if isinstance(c, str) else next((str(b.get("text") or "") for b in c or []
                                                if isinstance(b, dict) and b.get("type") == "text"), "")
    return first.lstrip().startswith(_TOOL_IMAGES_PREFIXES)


def _clean_import_message(m: dict) -> dict | None:
    """One message from the machine's conversation (the desktop's own format), kept as it was minus anything that
    could only work on that machine. Text, tool calls and their results stay, so the chat reads the same and continues
    with its context."""
    role = (m or {}).get("role")
    if role not in ("user", "assistant"):
        return None
    if _is_tool_images(m):
        return None
    content = m.get("content")
    if isinstance(content, str):
        blocks = [{"type": "text", "text": content[:50_000]}] if content.strip() else []
    else:
        blocks = []
        for b in content or []:
            if not isinstance(b, dict) or b.get("type") not in _IMPORT_BLOCKS:
                continue
            if b["type"] == "text":
                blocks.append({"type": "text", "text": str(b.get("text") or "")[:50_000]})
            elif b["type"] == "tool_use":
                blocks.append({"type": "tool_use", "id": str(b.get("id") or "")[:80], "name": str(b.get("name") or "")[:80],
                               "input": b.get("input") if isinstance(b.get("input"), dict) else {}})
            else:
                c = b.get("content")
                c = c if isinstance(c, str) else json.dumps(c)[:20_000] if c is not None else ""
                blocks.append({"type": "tool_result", "tool_use_id": str(b.get("tool_use_id") or "")[:80],
                               "content": c[:20_000], "is_error": bool(b.get("is_error"))})
    if not blocks:
        return None
    out = {"role": role, "content": blocks, "_id": str(m.get("_id") or ("m" + uuid.uuid4().hex[:16]))[:40],
           "_ts": m.get("_ts") if isinstance(m.get("_ts"), (int, float)) else time.time(), "_imported": True}
    for k in ("_nudge", "_steer", "_display_only", "_display_kind"):
        if m.get(k):
            out[k] = m[k] if k == "_display_kind" else True
    return out


@router.get("/v1/chat/status")
def chat_status(user: dict = Depends(chat_user)):
    """Whether the desktop app's Chat tab uses this service (the same chats as the web).
    desktop       0.2.45 and earlier wait for this (KRYEX_CHAT_DESKTOP=on, off by default; turning it on would make
                  those builds copy their local chats up, which is no longer wanted -- leave it off)
    desktop_chat  later builds keep Chat on this service whenever the person is signed in (Deepak, 2026-11-28); only
                  an explicit false turns that off -- the emergency switch KRYEX_CHAT_DESKTOP_CHAT=off"""
    on = lambda v: str(v or "").strip().lower() in ("1", "on", "true", "yes")
    off = str(os.environ.get("KRYEX_CHAT_DESKTOP_CHAT") or "").strip().lower() in ("0", "off", "false", "no")
    return {"desktop": on(os.environ.get("KRYEX_CHAT_DESKTOP")), "desktop_chat": not off}


@router.get("/v1/chat/imported")
def imported_refs(user: dict = Depends(chat_user)):
    """Which earlier machine chats are already here (the web broker imports the rest, once each)."""
    with _db() as con:
        return {"refs": _index.legacy_refs(con, user["sub"])}


@router.post("/v1/chat/import")
def import_chat(body: dict, user: dict = Depends(chat_user)):
    """An earlier chat brought into Chat so it can be continued with its context: from the person's cloud machine (the
    web broker reads it from the machine's own copy and sends {legacy_ref, title, messages}) or from their computer
    (the desktop app copies its chats once, origin "desktop", with their artifacts: [{id, title, versions: [html]}]).
    Messages are in the desktop's own format, or plain {role, text}. Importing the same one again returns the chat it
    already became."""
    body = body or {}
    origin = "desktop" if body.get("origin") == "desktop" else "web_machine"
    ref = re.sub(r"[^A-Za-z0-9_-]", "", str(body.get("legacy_ref") or ""))[:64]
    if not ref:
        raise HTTPException(400, "legacy_ref is required")
    msgs = []
    for m in (body.get("messages") or [])[:2000]:
        if isinstance(m, dict) and "text" in m and "content" not in m:
            m = {"role": m.get("role"), "content": str(m.get("text") or "")}
        c = _clean_import_message(m)
        if c:
            msgs.append(c)
    if not any(m["role"] == "user" and not m.get("_nudge") for m in msgs):
        raise HTTPException(400, "Nothing to import")
    uid = user["sub"]
    with _db() as con:
        hit = _index.find_legacy(con, uid, ref)
        if hit:
            return {**_rpc.row_view(_index.get(con, uid, hit)), "imported": False}
        meta = _index.create(con, uid, user.get("org_id"), title=str(body.get("title") or "Earlier chat")[:200],
                             origin=origin, legacy_ref=ref, title_source="auto")
    cid = meta["id"]
    conv = _store.load_conv(uid, cid)
    conv["id"] = cid
    conv["messages"] = msgs
    conv["model_id"] = str(body.get("model_id") or "")[:200]
    conv["imported_from"] = {"provider": "kryex-desktop" if origin == "desktop" else "kryex-web-machine", "ref": ref}
    for a in (body.get("artifacts") or [])[:100] if isinstance(body.get("artifacts"), list) else []:
        if isinstance(a, dict):
            _arts.restore(uid, cid, str(a.get("id") or ""), str(a.get("title") or ""), a.get("versions") or [])
    from . import engine as _engine
    _engine._close_open_calls(conv, "[Not run.]")
    _store.save_conv(uid, cid, conv)
    n = sum(1 for m in msgs if m["role"] == "user" and not m.get("_nudge") and not m.get("_steer")
            and any(b["type"] == "text" for b in m["content"]))
    with _db() as con:
        _index.update(con, uid, cid, message_count=n)
        return {**_rpc.row_view(_index.get(con, uid, cid)), "imported": True}
