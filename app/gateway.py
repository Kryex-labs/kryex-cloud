"""
Kryex model gateway — OpenAI-compatible proxy the extension talks to for
pool models. Auth = the Kryex license JWT (RS256, issued by /license/exchange),
NOT a provider key: clients never see upstream credentials.

    GET  /v1/models             → models THIS user may use (enabled + open/granted)
    POST /v1/chat/completions   → streamed (SSE) or plain proxy to the upstream

Per request: verify license → resolve model + access → daily-quota check →
proxy (pure passthrough for OpenAI-compatible upstreams; live translation for
Anthropic-style upstreams) → record usage + bump quota counter.
"""
import json
import time
from datetime import date, datetime, timedelta, timezone

import jwt
import requests
from fastapi import APIRouter, Depends, HTTPException, Header, Request
from fastapi.responses import StreamingResponse

from .main import PUB_KEY_PEM, db

router = APIRouter()

_UPSTREAM_TIMEOUT = (5, 300)   # connect, read


# ── License auth ─────────────────────────────────────────────────────────────
def license_user(authorization: str = Header(...)) -> dict:
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "Bearer license required")
    try:
        claims = jwt.decode(authorization[7:], PUB_KEY_PEM, algorithms=["RS256"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "License expired — sign in again")
    except Exception:
        raise HTTPException(401, "Invalid license")
    # The JWT signature alone only proves the license WAS valid when issued
    # (it's valid for LICENSE_TTL_HOURS = 24h) — it says nothing about
    # whether the account has since been suspended. Suspending someone in
    # the admin panel must take effect immediately, not up to 24h later, so
    # every gateway call re-checks the LIVE profile status, same as
    # verify_supabase_user already does for /license/exchange.
    with db() as con:
        status = con.run(
            "select status from kryex.profiles where user_id = :uid", uid=claims["sub"])
    if not status or status[0][0] != "active":
        raise HTTPException(403, "Account suspended")
    return claims   # sub, email, tier, quota_class


def _allowed_models(con, user_id: str) -> list:
    return con.run(
        """select m.key, m.display_name, m.kind, m.base_url, m.upstream_model,
                  m.api_key, m.api_version
             from kryex.gateway_models m
            where m.enabled
              and (m.open_to_all
                   or exists (select 1 from kryex.user_model_access a
                               where a.model_key = m.key and a.user_id = :uid))
            order by m.key""",
        uid=user_id)


# ── Endpoints ────────────────────────────────────────────────────────────────
@router.get("/v1/models")
def list_models(user: dict = Depends(license_user)):
    with db() as con:
        rows = _allowed_models(con, user["sub"])
    return {"object": "list",
            "data": [{"id": r[0], "object": "model", "owned_by": "kryex",
                      "display_name": r[1]} for r in rows]}


@router.post("/v1/access-request")
def request_access(body: dict, user: dict = Depends(license_user)):
    """Extension calls this when a chat call hits a quota 429 and the user
    clicks "Request more access". Idempotent — a second click while one
    request is still pending is a no-op (enforced by the DB's partial
    unique index), so the admin never sees duplicate notifications for the
    same user+model."""
    model_key = str(body.get("model_key") or "")
    if not model_key:
        raise HTTPException(422, "model_key required")
    with db() as con:
        if not con.run("select 1 from kryex.gateway_models where key=:k", k=model_key):
            raise HTTPException(404, f"Unknown model '{model_key}'")
        row = con.run(
            """insert into kryex.access_requests(user_id, model_key)
               values (:u, :m)
               on conflict (user_id, model_key) where status = 'pending' do nothing
               returning id""",
            u=user["sub"], m=model_key)
        if row:
            return {"ok": True, "created": True}
        existing = con.run(
            """select status from kryex.access_requests
                where user_id=:u and model_key=:m order by created_at desc limit 1""",
            u=user["sub"], m=model_key)
    return {"ok": True, "created": False,
            "status": existing[0][0] if existing else "pending"}


@router.post("/v1/chat/completions")
async def chat_completions(request: Request, user: dict = Depends(license_user)):
    body = await request.json()
    model_key = str(body.get("model") or "")
    user_id   = user["sub"]
    quota     = int(user.get("quota_class") or 0)

    with db() as con:
        rows = [r for r in _allowed_models(con, user_id) if r[0] == model_key]
        if not rows:
            raise HTTPException(404, f"Model '{model_key}' not available on your plan")
        _, _, kind, base_url, upstream_model, api_key, api_version = rows[0]

        # Admin-set per-user-per-model override takes precedence over the
        # tier-based global daily quota for this model when present. Checked
        # live (not from the JWT) so an admin change takes effect immediately,
        # same reasoning as the live suspension check in license_user().
        override = con.run(
            """select limit_tokens, reset_hours, window_start, tokens_used
                 from kryex.user_model_quota
                where user_id=:uid and model_key=:mk""",
            uid=user_id, mk=model_key)
        if override:
            limit_tokens, reset_hours, window_start, used_in_window = override[0]
            now = datetime.now(timezone.utc)
            window_expired = (now - window_start) >= timedelta(hours=reset_hours)
            used = 0 if window_expired else used_in_window
            quota_info = {"used": used, "limit": limit_tokens, "source": "override"}
            if limit_tokens and used >= limit_tokens:
                reset_at = (now if window_expired else window_start) + timedelta(hours=reset_hours)
                raise HTTPException(
                    429, f"Model quota exhausted for {model_key}. "
                         f"Resets at {reset_at.strftime('%Y-%m-%d %H:%M UTC')}.")
        else:
            used = con.run(
                "select coalesce(tokens_used,0) from kryex.quota_counters "
                "where user_id=:uid and day=:d", uid=user_id, d=date.today())
            used = used[0][0] if used else 0
            quota_info = {"used": used, "limit": quota, "source": "tier"}
            if quota and used >= quota:
                raise HTTPException(429, "Daily token quota exhausted. Resets at midnight UTC.")

    t0 = time.time()
    if kind == "anthropic":
        return _proxy_anthropic(body, base_url, upstream_model, api_key, api_version,
                                user_id, model_key, t0, quota_info)
    return _proxy_openai(body, base_url, upstream_model, api_key,
                         user_id, model_key, t0, quota_info)


# ── Accounting ───────────────────────────────────────────────────────────────
def _record(user_id, model_key, tin, tout, t0, status="ok"):
    try:
        with db() as con:
            con.run("""insert into kryex.gateway_usage
                         (user_id, model, tokens_in, tokens_out, duration_ms, status)
                       values (:u,:m,:i,:o,:ms,:s)""",
                    u=user_id, m=model_key, i=tin, o=tout,
                    ms=int((time.time()-t0)*1000), s=status)
            con.run("""insert into kryex.quota_counters(user_id, day, tokens_used)
                       values (:u,:d,:t)
                       on conflict (user_id, day)
                       do update set tokens_used = kryex.quota_counters.tokens_used + :t""",
                    u=user_id, d=date.today(), t=tin+tout)
            # No-op (0 rows) unless an admin previously created an override
            # row for this (user, model) — default users are never touched.
            con.run("""update kryex.user_model_quota
                          set tokens_used = case
                                when now() - window_start >= make_interval(hours => reset_hours)
                                then :t else tokens_used + :t end,
                              window_start = case
                                when now() - window_start >= make_interval(hours => reset_hours)
                                then now() else window_start end
                        where user_id=:u and model_key=:m""",
                    u=user_id, m=model_key, t=tin+tout)
    except Exception:
        pass   # accounting must never break a completion


def _est(txt) -> int:
    return max(1, len(str(txt)) // 4)


# ── OpenAI-compatible upstream: pure passthrough ─────────────────────────────
def _proxy_openai(body, base_url, upstream_model, api_key, user_id, model_key, t0,
                  quota_info=None):
    up_body = dict(body)
    up_body["model"] = upstream_model
    stream = bool(up_body.get("stream"))
    try:
        r = requests.post(f"{base_url.rstrip('/')}/chat/completions",
                          headers={"Authorization": f"Bearer {api_key}",
                                   "Content-Type": "application/json"},
                          json=up_body, stream=stream, timeout=_UPSTREAM_TIMEOUT)
    except requests.RequestException as e:
        _record(user_id, model_key, 0, 0, t0, "upstream_error")
        raise HTTPException(502, f"Upstream unreachable: {e.__class__.__name__}")
    if r.status_code != 200:
        _record(user_id, model_key, 0, 0, t0, "upstream_error")
        raise HTTPException(502, f"Upstream error {r.status_code}: {r.text[:300]}")

    if not stream:
        data = r.json()
        u = data.get("usage") or {}
        _record(user_id, model_key,
                int(u.get("prompt_tokens") or _est(body.get("messages"))),
                int(u.get("completion_tokens") or 0), t0)
        data["model"] = model_key         # clients see the Kryex id, not upstream
        if quota_info:
            data["kryex_quota"] = quota_info
        return data

    def pump():
        tin = tout = 0
        done_seen = False
        try:
            for line in r.iter_lines(decode_unicode=False):
                if not line:
                    yield b"\n"
                    continue
                # Track usage from the final chunk when the provider sends it.
                if line.startswith(b"data: ") and b'"usage"' in line:
                    try:
                        ev = json.loads(line[6:])
                        u = ev.get("usage") or {}
                        tin  = int(u.get("prompt_tokens") or tin)
                        tout = int(u.get("completion_tokens") or tout)
                    except Exception:
                        pass
                # Inject the pre-call quota snapshot right before [DONE] so
                # the client (Kryex extension only — an extra unknown key is
                # harmless to any spec-compliant OpenAI client) can show an
                # "approaching your limit" warning without a second round
                # trip. Must land BEFORE [DONE]: clients stop reading the
                # instant they see it.
                if quota_info and line.strip() == b"data: [DONE]":
                    done_seen = True
                    yield ("data: " + json.dumps({"kryex_quota": quota_info}) + "\n\n").encode()
                yield line + b"\n"
            if quota_info and not done_seen:
                yield ("data: " + json.dumps({"kryex_quota": quota_info}) + "\n\n").encode()
        finally:
            if tin == 0:
                tin = _est(body.get("messages"))
            _record(user_id, model_key, tin, tout, t0)
    return StreamingResponse(pump(), media_type="text/event-stream")


# ── Anthropic-style upstream: OpenAI <-> Messages translation ────────────────
def _proxy_anthropic(body, base_url, upstream_model, api_key, api_version,
                     user_id, model_key, t0, quota_info=None):
    msgs, system = [], []
    for m in body.get("messages") or []:
        role, content = m.get("role"), m.get("content")
        if role == "system":
            system.append(content if isinstance(content, str) else json.dumps(content))
        else:
            msgs.append({"role": "assistant" if role == "assistant" else "user",
                         "content": content})
    up = {"model": upstream_model,
          "max_tokens": int(body.get("max_tokens") or 4096),
          "messages": msgs,
          "stream": bool(body.get("stream"))}
    if system:
        up["system"] = "\n".join(system)
    if body.get("temperature") is not None:
        up["temperature"] = body["temperature"]

    url = base_url
    # anthropic-version is part of the Messages API protocol itself, not
    # something Azure's own api-version query param substitutes for —
    # Azure-hosted Anthropic (the pilot pool) rejects requests without it
    # exactly like the direct API does: "anthropic-version: header is
    # required". Confirmed live in production (kryex/opus-4.5 failing
    # 400 on every call before this fix).
    headers = {"Content-Type": "application/json", "anthropic-version": "2023-06-01"}
    if "anthropic.com" in url:
        headers["x-api-key"] = api_key
    else:                                # Azure-hosted Anthropic (the pilot pool)
        headers["Authorization"] = f"Bearer {api_key}"
        if api_version:
            url = f"{url}?api-version={api_version}"

    try:
        r = requests.post(url, headers=headers, json=up,
                          stream=up["stream"], timeout=_UPSTREAM_TIMEOUT)
    except requests.RequestException as e:
        _record(user_id, model_key, 0, 0, t0, "upstream_error")
        raise HTTPException(502, f"Upstream unreachable: {e.__class__.__name__}")
    if r.status_code != 200:
        _record(user_id, model_key, 0, 0, t0, "upstream_error")
        raise HTTPException(502, f"Upstream error {r.status_code}: {r.text[:300]}")

    created = int(datetime.now(timezone.utc).timestamp())
    rid = f"chatcmpl-kryex-{created}"

    if not up["stream"]:
        data = r.json()
        text = "".join(b.get("text", "") for b in data.get("content", [])
                       if b.get("type") == "text")
        u = data.get("usage") or {}
        tin, tout = int(u.get("input_tokens") or 0), int(u.get("output_tokens") or 0)
        _record(user_id, model_key, tin, tout, t0)
        out = {"id": rid, "object": "chat.completion", "created": created,
                "model": model_key,
                "choices": [{"index": 0, "finish_reason": "stop",
                             "message": {"role": "assistant", "content": text}}],
                "usage": {"prompt_tokens": tin, "completion_tokens": tout,
                          "total_tokens": tin + tout}}
        if quota_info:
            out["kryex_quota"] = quota_info
        return out

    def chunk(delta, finish=None):
        return ("data: " + json.dumps(
            {"id": rid, "object": "chat.completion.chunk", "created": created,
             "model": model_key,
             "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
        ) + "\n\n").encode()

    def pump():
        tin = tout = 0
        try:
            yield chunk({"role": "assistant"})
            for line in r.iter_lines(decode_unicode=True):
                if not line or not line.startswith("data:"):
                    continue
                try:
                    ev = json.loads(line[5:].strip())
                except Exception:
                    continue
                et = ev.get("type")
                if et == "content_block_delta":
                    txt = (ev.get("delta") or {}).get("text") or ""
                    if txt:
                        yield chunk({"content": txt})
                elif et == "message_start":
                    tin = int(((ev.get("message") or {}).get("usage") or {})
                              .get("input_tokens") or 0)
                elif et == "message_delta":
                    tout = int((ev.get("usage") or {}).get("output_tokens") or tout)
            yield chunk({}, finish="stop")
            if quota_info:
                yield ("data: " + json.dumps({"kryex_quota": quota_info}) + "\n\n").encode()
            yield b"data: [DONE]\n\n"
        finally:
            _record(user_id, model_key, tin, tout, t0)
    return StreamingResponse(pump(), media_type="text/event-stream")
