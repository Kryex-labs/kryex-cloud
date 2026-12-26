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
import base64
import contextvars
import hashlib
import json
import logging
import os
import queue
import re
import threading
import time
from datetime import date, datetime, timedelta, timezone

import jwt
import requests
from fastapi import APIRouter, Depends, HTTPException, Header, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.concurrency import run_in_threadpool

from .main import PUB_KEY_PEM, db, decode_license
from . import quota as _quota
from . import notify as _notify
from . import model_health as _model_health
from . import crypto_vault as _crypto_vault
from . import effort_caps as _effort
from . import free_access as _free_access
from . import free_guard as _free_guard
from . import client_filter as _client_filter
from . import brain as _brain
from . import free_credit as _free_credit
from .chat import hopscotch as _hopscotch
from . import tool_history as _tool_history

log = logging.getLogger("kryex.gateway")

router = APIRouter()

_UPSTREAM_TIMEOUT = (5, 300)   # connect, read

# A profile with no org counts as belonging to the default org (same convention as admin_api's
# _ORG_SCOPE). Mirrors policy.DEFAULT_ORG; a test asserts the two stay equal.
_DEFAULT_ORG = "00000000-0000-0000-0000-000000000001"


def _client_ip(request) -> str:
    """The caller's real IP (app/client_ip.py: the last X-Forwarded-For hop, the one Cloud Run appended), "" when unknown."""
    from .client_ip import client_ip as _real_ip
    return _real_ip(request)


def _free_caller_ip(request, user: dict) -> str:
    """The address the free plan's network rules judge for a call to one of Kryex's free models: the caller's own --
    or, for a Kryex web machine (app/web_client.py), its person's browser, seen within 30 minutes (403 otherwise)."""
    if user.get("client") == "web":
        from . import web_client as _web_client
        return _web_client.free_models_ip(user)
    return _client_ip(request)


# ── License auth ─────────────────────────────────────────────────────────────
def license_user(request: Request, authorization: str = Header(...)) -> dict:
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "Bearer license required")
    try:
        claims = decode_license(authorization[7:])
    except jwt.ExpiredSignatureError:
        request.state.kx_known = True       # a genuine one, only too old: an app that slept (main._network_guard)
        raise HTTPException(401, "License expired — sign in again")
    except Exception:
        raise HTTPException(401, "Invalid license")
    # A Kryex web machine's licence works only from the web machines' NAT (app/web_client.py): copied out, worthless.
    from . import web_client as _web_client
    web = claims.get("client") == "web"
    if web:
        _web_client.check_licence_origin(claims, _client_ip(request))
    # The JWT signature alone only proves the license WAS valid when issued
    # (it's valid for LICENSE_TTL_HOURS = 24h) — it says nothing about
    # whether the account has since been suspended. Suspending someone in
    # the admin panel must take effect immediately, not up to 24h later, so
    # every gateway call re-checks the LIVE profile status, same as
    # verify_supabase_user already does for /license/exchange.
    # Device binding is checked in the SAME statement as the profile status --
    # one query, exactly as before. A second round-trip here would be paid on
    # every gateway call, and a security check that makes the product slower is
    # a security check people eventually turn off.
    #
    # Enforced only when the token actually carries a device_id, so licenses
    # minted before device binding existed keep working unchanged. Absence of a
    # device row is treated as NOT revoked (a client can register slightly after
    # its first call); only an explicit revoked_at rejects.
    device_id = claims.get("device_id") or ""
    # A licence carrying a device id Kryex Code never makes came from another client (app/free_access.py).
    if _free_access.code_only_enabled() and not _free_access.kryex_code_device(device_id):
        raise HTTPException(403, _free_access.CODE_ONLY_MESSAGE)
    with db() as con:
        if web and device_id:
            # Same single statement, plus where the person's browser is (app/web_client.py): no extra round trip.
            rows = con.run(_web_client.WEB_PRESENCE_SQL, uid=claims["sub"], did=device_id)
        elif device_id:
            rows = con.run(
                """select p.status, d.revoked_at,
                          p.settings->'kryex_code'->>'local_models_enabled',
                          d.signed_out_at
                     from kryex.profiles p
                     left join kryex.devices d
                            on d.user_id = p.user_id and d.device_id = :did
                    where p.user_id = :uid""",
                uid=claims["sub"], did=device_id)
        else:
            rows = con.run(
                """select status, null::timestamptz,
                          settings->'kryex_code'->>'local_models_enabled',
                          null::timestamptz
                     from kryex.profiles where user_id = :uid""",
                uid=claims["sub"])
    if not rows or rows[0][0] != "active":
        raise HTTPException(403, "Account suspended")
    from . import user_admin
    if user_admin.is_blocked(db, claims.get("email")):
        raise HTTPException(403, "This account has been blocked.")
    if rows[0][1] is not None:
        raise HTTPException(401, "This device's access has been revoked. "
                                 "Sign in again on an approved device.")
    # Signed out (Settings > Account on another device, "Log out of all
    # devices", or signing out here): every license this device got before that
    # moment stops working. Signing in again issues a newer one.
    so = rows[0][3]
    if so is not None:
        try:
            iat = float(claims.get("iat") or 0)
        except (TypeError, ValueError):
            iat = 0.0
        if iat <= so.timestamp():
            raise HTTPException(401, "This device was signed out of your Kryex account. Sign in again to continue.")
    # Read live rather than trusting the JWT's own claim -- an admin toggling
    # this in the console must take effect on this call, not up to
    # LICENSE_TTL_HOURS later when the token happens to be re-exchanged.
    # Column absent/NULL means never restricted -> default true, same as
    # /users/local-models only ever writing the key when disabling.
    claims["local_models_enabled"] = (rows[0][2] != "false")
    if web:
        claims["web_ip"] = (rows[0][4] or "") if len(rows[0]) > 4 else ""
        claims["web_seen_s"] = float(rows[0][5]) if len(rows[0]) > 5 and rows[0][5] is not None else None
        # A fully blocked network follows the person: the network guard only ever sees the (exempt) NAT here.
        if claims["web_ip"] and user_admin.network_blocked(db, claims["web_ip"]):
            raise HTTPException(403, _web_client.NETWORK_BLOCKED)
    return claims   # sub, email, tier, quota_class, jti, device_id?, org_id?, local_models_enabled


def _allowed_models(con, user_id: str) -> list:
    """The models this user may call. Models belong to a tenant (org):
        usable = enabled AND ( an explicit grant to this user
                               OR (open_to_all AND the model is in the user's own org) )
    open_to_all therefore means "everyone in the OWNING org", not everyone everywhere. A model
    with no owner (org_id null) keeps the old behaviour: shared across all orgs. An explicit
    per-user grant is always honoured, so access an admin already gave never silently vanishes.
    Row: key, display_name, kind, base_url, upstream_model, api_key, api_version,
         extra_headers, inputs, provider, org_id (text or None).
    New columns go at the END: callers unpack the first nine by position."""
    return con.run(
        """select m.key, m.display_name, m.kind, m.base_url, m.upstream_model,
                  m.api_key, m.api_version, m.extra_headers, m.inputs,
                  m.provider, m.org_id::text
             from kryex.gateway_models m
             join kryex.profiles p on p.user_id = cast(:uid as uuid)
            where """ + _quota.ALLOWED_SQL + """
            order by m.key""",
        uid=user_id, dorg=_DEFAULT_ORG)


def _open_model_secrets(con, model_key: str, api_key, extra_headers):
    """Model keys and header values are stored encrypted under the owning org's
    data key (crypto_vault.seal_value); plaintext rows pass through unchanged."""
    hdrs = extra_headers if isinstance(extra_headers, dict) else (json.loads(extra_headers) if extra_headers else {})
    # Never send a header a cloud metadata service needs (or one the gateway owns), even if one was saved earlier.
    from . import model_config as _mc
    hdrs = {k: v for k, v in (hdrs or {}).items() if not _mc.forbidden_header(k)}
    if not (_crypto_vault.is_sealed(api_key) or any(_crypto_vault.is_sealed(v) for v in hdrs.values())):
        return api_key, hdrs
    row = con.run("select org_id::text from kryex.gateway_models where key = :k", k=model_key)
    org = (row[0][0] if row and row[0][0] else None) or _crypto_vault.PLATFORM_ORG_ID
    try:
        return _crypto_vault.open_value(con, org, api_key), _crypto_vault.open_headers(con, org, hdrs)
    except _crypto_vault.VaultError:
        raise HTTPException(503, "this model's stored API key could not be decrypted; an admin needs to re-enter it")


def _model_limits(keys) -> dict:
    """context_window / max_output_tokens declared per model (migration 017).
    Read on its own connection and defensively: a database that has not run the
    migration yet, or any failure here, must never affect the model list itself
    -- the clients just fall back to treating the window as unknown, exactly as
    before."""
    try:
        with db() as con:
            rows = con.run(
                "select key, context_window, max_output_tokens "
                "from kryex.gateway_models where key = any(:ks)", ks=list(keys))
    except Exception:
        return {}
    out = {}
    for k, cw, mo in rows:
        d = {}
        if cw:
            d["context_window"] = int(cw)
        if mo:
            d["max_output_tokens"] = int(mo)
        if d:
            out[k] = d
    return out


def _pos_int(v):
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    return n if n > 0 else None


def model_limits_for(user: dict, model_key: str) -> dict:
    """{context_window, max_output_tokens} of one of the gateway's models as Kryex knows them, for fitting a Kryex Chat
    conversation into what that model takes (app/chat/engine.py): the admin's declared limits (migration 017), else the
    model's own provider list -- OpenRouter's public catalogue, Hopscotch's list, the numbers the own-key picker shows.
    A free-plan account on a free model: never above the free plan's window (FREE_CONTEXT_CAP, what _free_context_check
    enforces). A key that's missing = unknown. Never raises."""
    try:
        with db() as con:
            r = con.run("""select context_window, max_output_tokens, provider, base_url, upstream_model, org_id::text
                             from kryex.gateway_models where key = :k""", k=model_key)
            if not r:
                return {}
            cw, mo, prov, base, up, org = r[0]
            cap = 0
            if FREE_CONTEXT_CAP and _is_free_model(org):
                p = con.run("""select coalesce(org_id::text, ''), settings->'kryex_code'->>'context_window'
                                 from kryex.profiles where user_id = cast(:u as uuid)""", u=user["sub"])
                if p and p[0][0] == _policy.FREE_ORG:
                    # Not the shorter _free_window: Chat has no summary to fall back on, a long document would be cut.
                    cap = max(FREE_CONTEXT_CAP, _pos_int(p[0][1]) or 0)
    except Exception as e:
        log.info("model limits unknown for %s: %s", model_key, type(e).__name__)
        return {}
    cw, mo = _pos_int(cw), _pos_int(mo)
    try:
        if not (cw and mo):
            if _hopscotch.is_hopscotch(base) or prov == "hopscotch":
                e = _hopscotch.model(up) or {}
                cw, mo = cw or _pos_int(e.get("context_window")), mo or _pos_int(e.get("max_output_tokens"))
            elif "openrouter.ai" in str(base or "").lower() or prov == "openrouter":
                e = _effort.openrouter_lookup(_openrouter_catalogue(), up) or {}
                tp = e.get("top_provider") if isinstance(e.get("top_provider"), dict) else {}
                cw = cw or _pos_int(e.get("context_length")) or _pos_int(tp.get("context_length"))
                mo = mo or _pos_int(tp.get("max_completion_tokens"))
    except Exception:
        pass
    if cap:
        cw = min(cw or cap, cap)
    return {**({"context_window": cw} if cw else {}), **({"max_output_tokens": mo} if mo else {})}


def _usage_chunk(rid, created, model_key, tin, tout, cached=None, cache_write=None, cache_write_1h=None,
                 extra=None) -> bytes:
    """The final OpenAI-style streaming chunk that carries token usage
    (`choices: []` + `usage`). Clients only get it when they ask for it with
    stream_options.include_usage -- the desktop app does, and without it every
    Anthropic/Gemini-translated model reported 0 tokens in and out, so the
    app could neither show the context meter nor calibrate the model's window."""
    return ("data: " + json.dumps(
        {"id": rid, "object": "chat.completion.chunk", "created": created,
         "model": model_key, "choices": [],
         "usage": dict({"prompt_tokens": tin, "completion_tokens": tout, "total_tokens": tin + tout},
                       **({"prompt_tokens_details": dict(
                           {"cached_tokens": cached},
                           # An own-key call (Kryex Chat, app/chat/prices.py) also gets what was WRITTEN to the cache
                           # (OpenRouter's field name) and the 1-hour part of it, so its cost can be worked out.
                           **({"cache_write_tokens": int(cache_write or 0)} if cache_write is not None else {}),
                           **({"cache_write_1h_tokens": int(cache_write_1h or 0)} if cache_write_1h is not None else {}))}
                          if cached is not None or cache_write is not None else {}), **(extra or {}))}
    ) + "\n\n").encode()


# ── Endpoints ────────────────────────────────────────────────────────────────
@router.get("/v1/models")
def list_models(user: dict = Depends(license_user)):
    with db() as con:
        rows = _allowed_models(con, user["sub"])
        # Effort levels each model offers this person, with the highest they may use. One
        # extra query at most (the org/user cap), and only when some model has levels.
        specs = {r[0]: _effort_spec(r[2], r[9], r[3], r[4]) for r in rows}
        effort_pub = {}
        if any(specs.values()):
            # Fresh, never cached (two queries for the whole list): the picker must show an
            # admin's change the moment the app re-syncs.
            policy_levels = _effort.clean_levels(_policy.effort_levels_for(con, user["sub"]))
            free_levels = _effort.clean_levels(_policy.free_model_effort_levels(con))
            per_model = _policy.model_effort_settings(con, [k for k, v in specs.items() if v])
            for r in rows:
                spec = specs.get(r[0])
                if spec:
                    pm = per_model.get(r[0]) or {}
                    ml = _effort.clean_levels(pm.get("allowed") or [])
                    md = _effort.normalize_level(pm.get("default") or "")
                    allowed, default, reason = _effort_scope(spec, r[10], ml, md, policy_levels, free_levels)
                    effort_pub[r[0]] = _effort.public_spec(spec, allowed, default, reason)
        try:
            _cr = _free_credit.settings(con)
            credit_keys = set(_cr["models"]) if _cr["daily_usd"] > 0 else set()
        except Exception:
            _cr, credit_keys = {"daily_usd": 0.0}, set()
        # About how many everyday Chat replies a whole day's free credit buys on each credit model (its list price for
        # a typical reply), so the app can say plainly when a model uses free usage fast (Claude Sonnet: ~2 a day).
        credit_replies = {}
        for r in rows:
            if r[0] in credit_keys and _is_free_model(r[10]):
                try:
                    each = _free_credit.estimate(con, r[0], *_free_credit.TYPICAL_REPLY)
                    if each > 0:
                        credit_replies[r[0]] = max(1, int(float(_cr["daily_usd"]) / each))
                except Exception:
                    pass
    limits = _model_limits([r[0] for r in rows])
    if FREE_CONTEXT_CAP:
        own_cap = 0
        try:
            with db() as con:
                free_user = _user_org(con, user["sub"]) == _policy.FREE_ORG
                # A person Kryex gave more room (profiles.settings.kryex_code.context_window), e.g. a valued tester.
                oc = con.run("""select settings->'kryex_code'->>'context_window' from kryex.profiles
                                 where user_id = cast(:u as uuid)""", u=user["sub"])
                own_cap = int(oc[0][0]) if oc and str(oc[0][0] or "").isdigit() else 0
        except Exception:
            free_user = False
        if free_user:
            # Free users start on the everyday model (Kryex Code selects it when nothing is selected yet).
            default_key = _everyday({r[0] for r in rows})
            if default_key:
                limits.setdefault(default_key, {})["default"] = True
            # Free users: conversations compress before they grow huge (the app compresses relative to this window).
            for r in rows:
                if _is_free_model(r[10]):
                    cur = limits.setdefault(r[0], {})
                    cur["context_window"] = min(int(cur.get("context_window") or FREE_CONTEXT_CAP),    # never above what the model declares
                                                _free_window(r[0], own_cap))
    return {"object": "list",
            "data": [{"id": r[0], "object": "model", "owned_by": "kryex",
                      "display_name": r[1], **limits.get(r[0], {}),
                      **({"inputs": r[8]} if r[8] else {}),
                      **({"effort": effort_pub[r[0]]} if effort_pub.get(r[0]) else {}),
                      # Draws from Kryex's free credit (dollars a day) instead of a token limit.
                      **({"free_credit": True} if r[0] in credit_keys and _is_free_model(r[10]) else {}),
                      **({"free_credit_replies": credit_replies[r[0]]} if r[0] in credit_replies else {}),
                      # Whether Kryex Code can show this model's thinking as it works (the picker says so).
                      "thinking": {"visible": _shows_thinking(r[2], r[9], r[3], r[4])}} for r in rows]}


@router.get("/v1/usage/summary")
def usage_summary(days: int = 14, user: dict = Depends(license_user)):
    """Per-user usage history for the desktop app's own Usage settings page.
    Same tables and shape as admin_api.usage_summary, but scoped to the
    caller's own user_id via their license JWT instead of the admin token —
    the desktop app ships to every end user, so it must never be able to see
    (or even ask for) anyone else's data the way the admin endpoint can."""
    since = date.today() - timedelta(days=max(1, min(days, 90)))
    uid = user["sub"]
    with db() as con:
        daily = con.run(
            """select ts::date::text, model, sum(tokens_in+tokens_out), count(*),
                      sum(tokens_in), sum(tokens_out)
                 from kryex.gateway_usage
                where ts >= :s and user_id = cast(:uid as uuid)
                group by 1,2 order by 1,2""", s=since, uid=uid)
        recent = con.run(
            """select ts::text, model, tokens_in, tokens_out, duration_ms, status
                 from kryex.gateway_usage
                where user_id = cast(:uid as uuid)
                order by ts desc limit 50""", uid=uid)
        today_row = con.run(
            "select coalesce(tokens_used,0) from kryex.quota_counters "
            "where user_id = cast(:uid as uuid) and day = :d", uid=uid, d=date.today())
        all_time = con.run(
            """select model, sum(tokens_in), sum(tokens_out), count(*)
                 from kryex.gateway_usage where user_id = cast(:uid as uuid) group by model""", uid=uid)
        # What this user's prompts are made of, per model (averages over the window, measured calls only).
        # Separate and defensive: a database without migration 019 just has no overhead to show.
        try:
            overhead = con.run(
                """select model, count(*), avg(sys_prompt_tokens), avg(sys_tools_tokens),
                          avg(mcp_tools_tokens), avg(tokens_in)
                     from kryex.gateway_usage
                    where ts >= :s and user_id = cast(:uid as uuid) and status = 'ok'
                      and sys_prompt_tokens is not null
                    group by model""", s=since, uid=uid)
        except Exception:
            overhead = []
        covered = _covered_by_kryex(con, uid, since)
    return {
        "covered": covered,
        "tier": user.get("tier", "free"),
        "quota_class": int(user.get("quota_class") or 0),
        "tokens_today": today_row[0][0] if today_row else 0,
        "daily": [{"day": r[0], "model": r[1], "tokens": r[2], "requests": r[3],
                   "tokens_in": int(r[4] or 0), "tokens_out": int(r[5] or 0)}
                  for r in daily],
        "all_time": {r[0]: {"tokens_in": int(r[1] or 0), "tokens_out": int(r[2] or 0), "requests": int(r[3] or 0)}
                     for r in all_time},
        "overhead": {r[0]: {"measured": int(r[1]), "system_prompt": round(float(r[2] or 0)),
                            "system_tools": round(float(r[3] or 0)), "mcp_tools": round(float(r[4] or 0)),
                            "avg_input": round(float(r[5] or 0))} for r in overhead},
        "recent": [{"ts": r[0], "model": r[1], "tokens_in": r[2], "tokens_out": r[3],
                    "duration_ms": r[4], "status": r[5]} for r in recent],
    }


def _covered_by_kryex(con, uid: str, since) -> dict | None:
    """What the providers charged for this person's calls on Kryex's own free models -- shown to people on
    the free plan as "Kryex covered $X for you". Only money a provider reported (OpenRouter per request,
    Anthropic's bill split per call); calls whose provider reports nothing are counted, never priced.
    None for anyone in an organization: what their org's models cost is the org's business, not theirs."""
    try:
        org = con.run("select org_id::text from kryex.profiles where user_id = cast(:u as uuid)", u=uid)
        if not org or org[0][0] != _policy.FREE_ORG:
            return None
        if not con.run("""select 1 from information_schema.columns where table_schema = 'kryex'
                           and table_name = 'gateway_usage' and column_name = 'cost_usd'"""):
            return None
        on_bill = []
        if con.run("select to_regclass('kryex.provider_api_keys') is not null")[0][0]:
            on_bill = [m for (ms,) in con.run("select kryex_models from kryex.provider_api_keys where provider = 'anthropic'")
                       for m in (ms or [])]
        def agg(since_ts):
            by_model, tot, priced, pending, unreported = {}, 0.0, 0, 0, 0
            for mk, usd, n_priced, n_ok_unpriced in con.run(
                    """select g.model, sum(g.cost_usd), count(g.cost_usd),
                              count(*) filter (where g.cost_usd is null and g.status = 'ok')
                         from kryex.gateway_usage g join kryex.gateway_models gm on gm.key = g.model
                        where g.user_id = cast(:u as uuid) and g.ts >= :s
                          and (gm.org_id is null or gm.org_id = cast(:fo as uuid))
                        group by g.model""", u=uid, s=since_ts, fo=_policy.FREE_ORG):
                if usd is not None:
                    by_model[mk] = round(float(usd), 6)
                    tot += float(usd)
                priced += int(n_priced)
                if mk in on_bill:
                    pending += int(n_ok_unpriced)        # priced at the next hourly pull of Anthropic's bill
                else:
                    unreported += int(n_ok_unpriced)     # this provider doesn't report cost
            return {"usd": round(tot, 6), "priced_calls": priced, "pending_calls": pending,
                    "unreported_calls": unreported, "by_model": by_model}
        started = con.run("select min(ts) from kryex.gateway_usage where cost_usd is not null")[0][0]
        window = agg(since)
        all_time = agg(datetime(2000, 1, 1, tzinfo=timezone.utc))
        last_pull = None
        if con.run("select to_regclass('kryex.provider_cost_sync') is not null")[0][0]:
            r = con.run("select last_ok from kryex.provider_cost_sync where provider = 'anthropic'")
            last_pull = r[0][0].isoformat() if r and r[0][0] else None
        return {**window, "all_time_usd": all_time["usd"], "since": started.isoformat() if started else None,
                "bill_pulled_at": last_pull}
    except Exception as e:
        log.warning("covered-by-kryex skipped: %s", e)
        return None


@router.get("/v1/usage/limits")
def usage_limits(user: dict = Depends(license_user)):
    """The signed-in user's live limits: every model they may call with the limit that governs it and
    how much of it is used, the overall pool, the plan, and which models have a pending request for
    more. Read live on every call (the desktop's Usage page polls it), in two queries."""
    with db() as con:
        snap = _quota.limits_snapshot(con, user["sub"])
        credit = None
        try:
            credit = _free_credit.snapshot(con, user["sub"]) if snap is not None else None
            # Only for someone who can use a model in it (an organization's people on their own models never see it).
            if credit and not any(m["key"] in credit["models"] for m in snap["models"]):
                credit = None
        except Exception as e:
            log.info("free credit snapshot skipped: %s", e)
        # Kryex's free plan only (app/free_access.py, app/free_guard.py): why the free models are off, and which are
        # paused today. The state rides on the snapshot's one query; the circuit level is cached per instance.
        free_plan = snap is not None and snap.get("org_id") == _policy.FREE_ORG
        no_free = _free_access.message(snap.get("free_models") or {}) if free_plan else ""
        busy = {}
        try:
            if free_plan and not _free_guard.exempt(con, user["sub"]):     # a design partner's work account: never paused
                cfg = _free_guard.settings(con)
                lvl = _free_guard.level(con, cfg)
                if lvl:
                    busy = {"level": lvl, "until": _free_guard._midnight_text(),
                            "paused": [m["key"] for m in snap["models"]
                                       if _free_guard.paused(m["key"], lvl, cfg, _everyday({x["key"] for x in snap["models"]}))]}
        except Exception:
            busy = {}
        # Top-ups per limited model ("1 of 2 used today"), when the person's org tops up automatically.
        topups = {}
        if snap is not None:
            try:
                # The org and its top-up rules come with the snapshot (still one query for an org without top-ups).
                from . import auto_usage as _auto_usage
                rules = _auto_usage.with_partner_plan(
                    con, user["sub"], _auto_usage.clean_settings(snap.get("auto_more_usage"), snap.get("org_id") or ""))
                if rules["enabled"] or rules.get("partner_models"):
                    topups = _auto_usage.topup_statuses(
                        con, user["sub"], snap["org_id"],
                        {m["key"]: m for m in snap["models"] if m["limit"] and m["scope"] != "pool"}, rules=rules)
            except Exception:
                topups = {}
        # A personal account (the individual edition, e.g. Kryex's free-users org) has no admin to ask: the Usage page
        # offers their own key instead of "Ask for more", and shows no reset times (Deepak, 2026-11-26).
        # A boolean here on purpose: the 429's own_key is a dict (title / text / where) -- different shapes, don't unify.
        own_key = False
        if snap is not None:
            try:
                from . import editions as _editions
                own_key = _editions.for_org(con, snap.get("org_id") or "") == _editions.INDIVIDUAL
            except Exception:
                own_key = False
    if snap is None:
        raise HTTPException(404, "profile not found")

    def iso(d):
        return d.isoformat()

    pool = snap["pool"]
    return {
        "ok": True, "tier": snap["tier"], "tokens_today": snap["tokens_today"], "own_key": own_key,
        "server_time": iso(datetime.now(timezone.utc)),
        "pool": {"limit": pool["limit"], "used": pool["used"], "mode": pool["mode"], "hours": pool["hours"],
                 "source": pool["source"], "reset_at": iso(pool["reset_at"])},
        "models": [{"key": m["key"], "display_name": m["display_name"], "scope": m["scope"], "limit": m["limit"],
                    "used": m["used"], "hours": m["hours"], "mode": m["mode"], "reset_at": iso(m["reset_at"]),
                    "started": m["used"] > 0, **({"topups": topups[m["key"]]} if m["key"] in topups else {}),
                    # In the free credit: dollars, shown once for all of them in `credit` (no token bar).
                    **({"scope": "credit", "limit": 0, "used": 0, "started": False}
                       if credit and m["key"] in credit["models"] else {})}
                   for m in snap["models"]],
        **({"credit": credit} if credit else {}),
        "pending": snap["pending"],
        # The account doesn't include Kryex's free models: why, and how to keep working (the Usage page shows it).
        **({"free_models_off": no_free} if no_free else {}),
        **({"free_plan_busy": busy} if busy else {}),
    }


REQUEST_KINDS = ("access", "more_usage")
NOTE_MAX = 500


@router.post("/v1/access-request")
def request_access(body: dict, user: dict = Depends(license_user)):
    """The person asks their admin for something about a model:
        {model_key, kind?, note?}
        kind 'access'      let me use a model I can't use yet
        kind 'more_usage'  I need more of a model I already use (Kryex Code sends this from the
                           limit-reached sheet and the 70% strip)
    An older Kryex Code sends no kind: a request for a model the person can ALREADY use is then a
    request for more usage (that is the only place it asked from), anything else is for access.
    Idempotent per (person, model, kind): asking again while one is open changes nothing (the DB's
    partial unique index), so the admin is never notified twice -- the answer says created=false
    and the open request's id. A note sent with a repeat fills in an open request's empty note.

    Answer: {ok, created, status, id, kind}."""
    model_key = str(body.get("model_key") or "").strip()
    if not model_key:
        raise HTTPException(422, "model_key required")
    kind = body.get("kind")
    if kind is not None and kind not in REQUEST_KINDS:
        raise HTTPException(422, "kind must be 'access' or 'more_usage'")
    note = str(body.get("note") or "").replace(chr(13), "").strip()[:NOTE_MAX]
    uid = user["sub"]
    with db() as con:
        if not con.run(
                """select 1 from kryex.gateway_models m
                    join kryex.profiles p on p.user_id = cast(:u as uuid)
                   where m.key = :k
                     and (m.org_id is null
                          or m.org_id = coalesce(p.org_id, cast(:dorg as uuid))
                          or exists (select 1 from kryex.user_model_access a
                                      where a.model_key = m.key and a.user_id = p.user_id))""",
                k=model_key, u=uid, dorg=_DEFAULT_ORG):
            raise HTTPException(404, f"Unknown model '{model_key}'")
        allowed = _allowed_models(con, uid)
        has_access = any(r[0] == model_key for r in allowed)
        # An account without Kryex's free models (app/free_access.py) can't ask for more of them, or be topped up:
        # the same 403 free_models_off a call gets, with the reason and how to keep working.
        if any(r[0] == model_key and _is_free_model(r[10]) for r in allowed):
            _free_access.gate(con, uid, "")
        if kind is None or (kind == "more_usage" and not has_access):
            # (more of a model they can't use at all is, in fact, a request for access to it)
            kind = "more_usage" if has_access else "access"
        new_schema = _quota.has_more_usage_schema(con)
        if new_schema:
            row = con.run(
                """insert into kryex.access_requests(user_id, model_key, kind, note)
                   values (:u, :m, :k, :n)
                   on conflict (user_id, model_key, kind) where status = 'pending' do nothing
                   returning id""",
                u=uid, m=model_key, k=kind, n=note)
        else:
            row = con.run(
                """insert into kryex.access_requests(user_id, model_key)
                   values (:u, :m)
                   on conflict (user_id, model_key) where status = 'pending' do nothing
                   returning id""",
                u=uid, m=model_key)
        if row:
            rid = row[0][0]
            # More of a model they use: answered on the spot when their org's rules allow it (app/auto_usage.py);
            # otherwise it goes to the admin below, exactly as before.
            if kind == "more_usage" and has_access and new_schema:
                try:
                    from . import auto_usage as _auto_usage
                    o = con.run("select coalesce(org_id, cast(:d as uuid))::text from kryex.profiles where user_id = cast(:u as uuid)",
                                u=uid, d=_DEFAULT_ORG)
                    g = _auto_usage.try_grant(con, uid, o[0][0] if o else _DEFAULT_ORG, model_key, rid)
                except Exception:
                    g = None
                if g:
                    return {"ok": True, "created": True, "status": "granted", "id": rid, "kind": kind, "auto": True, **g}
            try:
                org = con.run("select coalesce(org_id, cast(:d as uuid))::text, email from kryex.profiles where user_id = cast(:u as uuid)",
                              u=uid, d=_DEFAULT_ORG)
                usage = None
                if kind == "more_usage" and has_access:
                    st = _quota.states(con, uid, [model_key])[model_key]
                    usage = {"used": st["used"], "limit": st["limit"], "scope": st["scope"],
                             "reset_at": st["reset_at"]}
                _notify.new_model_request(con, uid, (org[0][1] if org else "") or user.get("email", ""),
                                          org[0][0] if org else _DEFAULT_ORG, model_key, rid,
                                          kind=kind if new_schema else None, note=note, usage=usage)
            except Exception:
                pass
            return {"ok": True, "created": True, "status": "pending", "id": rid, "kind": kind}
        if new_schema:
            existing = con.run(
                """select id, status, note from kryex.access_requests
                    where user_id=:u and model_key=:m and kind=:k and status = 'pending'
                    order by created_at desc limit 1""", u=uid, m=model_key, k=kind)
            if existing and note and not existing[0][2]:
                con.run("update kryex.access_requests set note = :n where id = :i and status = 'pending'",
                        n=note, i=existing[0][0])
        else:
            existing = con.run(
                """select id, status from kryex.access_requests
                    where user_id=:u and model_key=:m order by created_at desc limit 1""",
                u=uid, m=model_key)
    return {"ok": True, "created": False,
            "status": existing[0][1] if existing else "pending",
            "id": existing[0][0] if existing else None, "kind": kind}


@router.post("/v1/chat/completions")
async def chat_completions(request: Request, user: dict = Depends(license_user)):
    body = await request.json()
    if not isinstance(body, dict):
        raise HTTPException(400, "The request body must be a JSON object.")
    # Everything below talks to the database and the model's provider with blocking calls (a whole non-streamed answer
    # can take minutes): run it on a worker thread so one slow call never stalls every other request on this instance.
    return await run_in_threadpool(_chat_completions, request, body, user)


def _chat_completions(request: Request, body: dict, user: dict):
    model_key = str(body.get("model") or "")
    user_id   = user["sub"]
    surface   = _client_filter.surface_of_body(body)    # read before kryex_* fields are dropped below
    call_kind = str(body.get("kryex_call") or "")        # read before _strip_effort drops every kryex_* field
    from_chat = bool(body.get("kryex_from_chat"))        # Kryex Chat's own engine (a desktop session with no folder says "chat" too)
    brain_ctx = None
    if model_key.startswith("own:"):
        return _own_key_call(request, body, user, surface)

    with db() as con:
        allowed = _allowed_models(con, user_id)
        # A free user's background work (compression, titles, suggestions, sub-agents -- "kryex_call" from Kryex Code)
        # runs on the everyday model; the conversation itself stays on the model they picked.
        if str(body.get("kryex_call") or "") in ("side", "subagent"):
            model_key = _free_side_model(con, user_id, model_key, allowed, kind=str(body.get("kryex_call")),
                                         images=_body_has_images(body))
            body = dict(body, model=model_key)
        rows = [r for r in allowed if r[0] == model_key]
        moved = ""                                  # "<switched-off model> -> <the one answering>" (FALLBACK_HEADER)
        if not rows:
            # One of Kryex's own models that was switched off: another one answers, under every check it always has.
            stand = _turned_off_stand_in(con, model_key, allowed, _body_has_images(body))
            if stand:
                log.warning(json.dumps({"kx_event": "model_off_stand_in", "message": f"{model_key} is switched off; {stand} answers"}))
                moved, model_key, body = f"{model_key} -> {stand}", stand, dict(body, model=stand)
                rows = [r for r in allowed if r[0] == model_key]
        if not rows:
            # 403, not 404: the model EXISTS — the caller just isn't granted
            # it (revoked, or never granted). 404 read as "unknown model" and
            # the client surfaced it as a mystery error instead of an access
            # issue. A structured `code` lets the client show a precise
            # "request access" affordance rather than guessing from the text.
            free_person = _is_free_person(con, user_id)
            raise HTTPException(403, detail={
                "code": "model_access_denied",
                "message": ("This model isn't available on your account. Pick another one, or add your own key or connect "
                            "OpenRouter to use it."
                            if free_person else
                            f"You don't have access to '{model_key}'. "
                            "Request access from your admin, or pick another model."),
                "model": model_key, **({"free_person": True} if free_person else {}),
            })
        (_, _, kind, base_url, upstream_model, api_key, api_version, extra_headers, _inputs,
         provider, model_org) = rows[0]
        _policy_check_in(con, user, request.headers.get("x-kryex-policy") or "")
        # Kryex's own free models: not for an account whose free models are off, nor from a blocked IP
        # (app/free_access.py). Org members and the person's own models are never affected.
        if _is_free_model(model_org):
            free_ip = _free_caller_ip(request, user)
            _free_access.gate(con, user_id, free_ip)
            # Pace, floods and the free plan's daily circuit breaker (app/free_guard.py): 429 with a plain message.
            names = {r[0]: r[1] for r in allowed if _is_free_model(r[10])}
            _free_guard.check_call(con, user_id, model_key, free_ip, _everyday(names), names)
            _free_context_check(con, user_id, body)
        api_key, extra_headers = _open_model_secrets(con, model_key, api_key, extra_headers)

        # Which limit governs this model (most specific wins): the admin's per-user override, the
        # org's default for the model, else the overall pool. Checked live, not from the JWT, so an
        # admin change takes effect immediately. See app/quota.py.
        st = _quota.states(con, user_id, [model_key])[model_key]
        quota_info = {"used": st["used"], "limit": st["limit"],
                      "source": {"override": "override", "model": "model", "pool": "tier"}[st["scope"]],
                      "reset_at": st["reset_at"].isoformat()}
        # Kryex's free credit (app/free_credit.py): a model in it is governed by dollars, not tokens -- its token limit
        # doesn't apply, and the app gets the credit left with every answer (kryex_quota.credit, after this call's cost).
        credit = None
        credit_rule = _free_credit.rule_for(con, model_key) if _is_free_model(model_org) else None
        if credit_rule:
            credit = _free_credit.state(con, user_id, credit_rule)
            st = dict(st, limit=0)
            quota_info = dict(quota_info, limit=0, credit=credit)
        blocked = None
        if st["limit"] and st["used"] >= st["limit"]:
            # A design partner's plan tops up on its own the moment the limit is reached (app/auto_usage.py), and the
            # call goes on; anyone else -- or a plan whose top-ups are used up -- gets the 429 below as before.
            try:
                from . import auto_usage as _auto_usage
                if _auto_usage.auto_topup(con, user_id, model_key):
                    st = _quota.states(con, user_id, [model_key])[model_key]
                    quota_info = {"used": st["used"], "limit": st["limit"],
                                  "source": {"override": "override", "model": "model", "pool": "tier"}[st["scope"]],
                                  "reset_at": st["reset_at"].isoformat()}
            except Exception as e:
                log.info("automatic top-up skipped: %s", e)
        if st["limit"] and st["used"] >= st["limit"]:
            names = {r[0]: r[1] for r in _allowed_models(con, user_id)}
            blocked = _quota.blocked_response(con, user_id, model_key, names, list(names), st)
            _limit_reached_extras(con, user, model_key, model_org, st, blocked, names)
        if credit and _free_credit.spent(credit):
            blocked = _free_credit.blocked_body(credit, model_key, rows[0][1])
        _free_budget_watch(con)

        # Effort level (effort_caps.py). Reasoning fields from the client never reach the upstream
        # as-is; a requested level is clamped to what the model supports and the free/org caps,
        # then translated for this model. Nothing requested = no DB work and the upstream body
        # is exactly what it was before effort levels existed.
        # "kryex_thinking": "show" -- a Kryex Code that shows thinking asks for readable thinking
        # (Claude summaries, Gemini thought summaries) streamed as reasoning_content. Older apps
        # never send it, so their requests are exactly what they were.
        show_thinking = str(body.get("kryex_thinking") or "") == "show"
        # The organization's Kryex Code rules, enforced here (app/brain.py): denied tools hidden, the rules block first
        # in the system prompt, and every tool call in the answer checked before any app can act on it.
        if not blocked:
            try:
                body, brain_ctx = _brain.prepare(con, body, user, model_key)
            except Exception as e:
                # Fail CLOSED: prepare already falls back to the lockdown rules; reaching here means even that couldn't
                # be applied, so nothing is sent upstream unchecked.
                log.warning("brain check couldn't apply the rules (call refused): %s", e)
                raise HTTPException(status_code=503, detail={
                    "code": "rules_unavailable",
                    "message": "Your organization's rules couldn't be checked, so this request wasn't sent. Try again."})
        body, requested = _strip_effort(body)
        if _is_free_model(model_org):
            body, requested = _short_answer(body, requested, kind, call_kind)
        effort = None
        if not blocked:
            effort = _resolve_effort(con, user_id, model_key, requested, kind, provider, base_url,
                                     upstream_model, model_org)
    if blocked:
        return JSONResponse(status_code=429, content=blocked)

    t0 = time.time()
    bd = _prompt_breakdown(body)          # what the prompt is made of, for the console's usage view
    # ...and which app it came from (web machine or desktop app; Chat/Code when the app said): app/client_filter.py.
    bd = {**(bd or {}), "client": _client_filter.client_of_claims(user), "surface": surface, "from_chat": from_chat}
    try:
        if kind == "anthropic":
            resp = _proxy_anthropic(body, base_url, upstream_model, api_key, api_version,
                                    user_id, model_key, t0, quota_info, extra_headers=extra_headers, breakdown=bd,
                                    effort=effort, show_thinking=show_thinking, call_kind=call_kind)
        elif kind == "gemini":
            resp = _proxy_gemini(body, base_url, upstream_model, api_key,
                                 user_id, model_key, t0, quota_info, extra_headers=extra_headers, breakdown=bd,
                                 effort=effort, show_thinking=show_thinking)
        else:
            resp = _proxy_openai(body, base_url, upstream_model, api_key,
                                 user_id, model_key, t0, quota_info, extra_headers=extra_headers,
                                 azure=(kind == "azure-openai"), api_version=api_version, breakdown=bd,
                                 effort=effort, kryex_paid=_is_free_model(model_org))
        resp = _brain_gate(resp, brain_ctx)
        return _with_fallback_header(resp, moved) if moved else resp
    except HTTPException as e:
        # Claude (Kryex's own) couldn't take the call at all -- nothing has been sent to the app yet: answer it with the
        # free fallback model instead of an error (2026-11-19: two whole hours of failed first messages).
        # The fallback answer goes through the same brain check as any answer (its tool calls are judged too).
        fb = _free_fallback(request, body, user, user_id, model_key, model_org, kind, e, requested, bd, show_thinking,
                            brain_ctx=brain_ctx, call_kind=call_kind)
        if fb is not None:
            return fb
        # The provider refused for Kryex's own account (usage / credit limits): the person can't fix that, so the error
        # says what still works right now on another provider, for the app to offer.
        if e.status_code == 502 and _CAPACITY_MARK in str(e.detail):
            alts = _working_alternatives(user_id, model_key, base_url)
            raise HTTPException(502, f"{e.detail} | kryex_alternatives: {json.dumps(alts)}")
        if e.status_code == 502 and (_account_refused(e) or _upstream_code(e) in _FALLBACK_NEVER):
            # The provider refused Kryex's KEY (expired, revoked) or the request itself: the same call fails the same way
            # every time. Every Kryex Code sends a 502 again up to ten times before it says anything (2026-12-26: 38 failed
            # calls from one person's few messages); a 424 it sends once, and shows the same words. Staff get the
            # model-incident email.
            raise HTTPException(424, e.detail)
        raise


def system_completion(user_id: str, model_key: str, system: str, prompt: str, max_tokens: int,
                      kind: str = "memory_daily") -> tuple[str, str]:
    """(answer text, "" | why it wasn't made). A call Kryex makes for itself on a person's behalf with no request
    behind it (a scheduled job: the daily memory pass). Kryex's own model only -- never a person's own key -- and only
    when the person could make the same call themselves right now: a model they may use (their organization's rules),
    their free models not off, under the model's token limit. Routed and recorded like their own calls, with what it cost
    (it shows in their usage as Kryex's background work, client "server"); no tools, so the brain check has nothing to
    judge. Kryex's work is never paid from the person's free usage: it doesn't wait for it and takes nothing off it
    (_record). Otherwise the busiest people, whose free usage is gone, would be the ones it skips."""
    if str(model_key or "").startswith("own:"):
        return "", "own_key"
    with db() as con:
        rows = [r for r in _allowed_models(con, user_id) if r[0] == model_key]
        if not rows:
            return "", "not_allowed"
        (_, _, kind_, base_url, upstream_model, api_key, api_version, extra_headers, _inputs,
         provider, model_org) = rows[0]
        if _is_free_model(model_org):
            try:
                _free_access.gate(con, user_id, "")
            except HTTPException:
                return "", "free_models_off"
        st = _quota.states(con, user_id, [model_key])[model_key]
        rule = _free_credit.rule_for(con, model_key) if _is_free_model(model_org) else None
        if rule:                                    # in the free usage: a token limit doesn't govern it
            st = dict(st, limit=0)
        elif st["limit"] and st["used"] >= st["limit"]:
            return "", "limit"
        quota_info = {"used": st["used"], "limit": st["limit"],
                      "source": {"override": "override", "model": "model", "pool": "tier"}[st["scope"]],
                      "reset_at": st["reset_at"].isoformat()}
        api_key, extra_headers = _open_model_secrets(con, model_key, api_key, extra_headers)
        body, effort = {"model": model_key, "stream": False, "max_tokens": int(max_tokens),
                        "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}]}, None
        if kind_ == "anthropic":
            body, level = _short_answer(body, "", kind_, "side")
            effort = _resolve_effort(con, user_id, model_key, level, kind_, provider, base_url, upstream_model, model_org)
    bd = {"client": "server", "surface": "chat", "kind": kind}
    t0 = time.time()
    try:
        if kind_ == "anthropic":
            resp = _proxy_anthropic(body, base_url, upstream_model, api_key, api_version, user_id, model_key, t0,
                                    quota_info, extra_headers=extra_headers, breakdown=bd, effort=effort, call_kind="side")
        elif kind_ == "gemini":
            resp = _proxy_gemini(body, base_url, upstream_model, api_key, user_id, model_key, t0, quota_info,
                                 extra_headers=extra_headers, breakdown=bd)
        else:
            resp = _proxy_openai(body, base_url, upstream_model, api_key, user_id, model_key, t0, quota_info,
                                 extra_headers=extra_headers, azure=(kind_ == "azure-openai"), api_version=api_version,
                                 breakdown=bd, kryex_paid=_is_free_model(model_org))
    except HTTPException as e:
        return "", f"upstream_{e.status_code}"
    except Exception as e:
        log.warning("system completion failed: %s", type(e).__name__)
        return "", "upstream_error"
    j = resp
    if isinstance(resp, JSONResponse):
        if resp.status_code != 200:
            return "", f"upstream_{resp.status_code}"
        try:
            j = json.loads(bytes(resp.body).decode("utf-8") or "{}")
        except Exception:
            return "", "upstream_error"
    if not isinstance(j, dict) or not isinstance(j.get("choices"), list) or not j["choices"]:
        return "", "upstream_error"
    return str((j["choices"][0].get("message") or {}).get("content") or "").strip(), ""


def _own_key_call(request: Request, body: dict, user: dict, surface):
    """A model from the person's OWN API key saved to their Kryex account ("own:<key id>:<model>": Settings > Models'
    account models, e.g. Connect OpenRouter on the web), called like any model by Kryex Code on another computer and by
    the web's Code tab. Their provider bills them: no Kryex limit, never Kryex's free fallback, never counted as Kryex
    usage. The organization's rules apply exactly as for any model (the policy check-in, the brain's prepare and
    gate); effort as asked, within what the model takes; prompt caching as in Kryex Chat (app/chat/ownkey.complete).
    The usage carries OpenRouter's own cost, or the list-price figure (kryex_calc_cost_usd / kryex_calc_source).
    Refusals are the desktop's codes in the body: personal_keys_off 403, own_key_missing 404, own_key_unreadable 409,
    own_key_rejected 401, own_key_no_credit 402 (_own_key_error)."""
    from .chat import ownkey as _ownkey
    # An app that knows the failure card and the free stand-in asks with kryex_own_fallback: "free" (Kryex Code since
    # 2026-11-25). Older apps get exactly the answers they always had: no stand-in, no extra fields in an error body.
    new_app = str(body.get("kryex_own_fallback") or "") == "free"
    try:
        with db() as con:
            spec = _ownkey.resolve(con, user, str(body.get("model") or ""), None)
            _policy_check_in(con, user, request.headers.get("x-kryex-policy") or "")
        return _ownkey.complete(request, body, user, spec, client=_client_filter.client_of_claims(user),
                                surface=surface, code=True, fallback=new_app)
    except HTTPException as e:
        failure = _own_failure_card(e, str(body.get("model") or ""), user) if new_app else None
        if not failure:
            raise
        return JSONResponse(status_code=e.status_code, content={"detail": e.detail, "kryex_failure": failure},
                            headers=getattr(e, "headers", None) or None)


def _own_failure_card(e: HTTPException, model_id: str, user: dict, provider: str = ""):
    """The failure card (app/chat/failures.describe) for an own-key call that failed, or None when it isn't one (a
    Kryex refusal such as personal keys turned off keeps its own answer)."""
    try:
        from .chat import failures as _failures
        from .chat import ownkey as _ownkey
        d = e.detail if isinstance(e.detail, dict) else {}
        code = str(d.get("code") or "")
        if getattr(e, "kryex_status", None) is None and code != "own_model_not_chat":
            return None
        parts = model_id.split(":", 2)
        if len(parts) != 3:
            return None
        kid, upstream = parts[1], parts[2]
        provider, picked = str(provider or "").lower(), []
        if parts[0] == "byo":                    # a key kept on the person's computer: "byo:<provider>:<model>"
            provider, kid = provider or kid.lower(), ""
        else:
            with db() as con:
                if not provider:                 # the caller knows it (Chat's own_spec); else the saved key says
                    rows = con.run("select provider from kryex.user_api_keys where id = cast(:k as uuid) "
                                   "and user_id = cast(:u as uuid)", k=kid, u=user["sub"])
                    provider = rows[0][0] if rows else ""
                picked = _ownkey._key_models(con, user["sub"], kid) if provider == "openrouter" else []
        status, said = _failures.exc_upstream(e)
        cat = (_openrouter_catalogue() or {}) if provider == "openrouter" else {}
        alts = getattr(e, "kryex_alternatives", None)
        if alts is None and provider == "openrouter":
            alts = _failures.free_alternatives(cat, picked, exclude=(upstream,), needs_tools=True)
        alts = [dict(a, id=f"own:{kid}:{a['model']}") for a in (alts or []) if a.get("picked")] if kid else []
        return _failures.describe(status, said, provider, upstream, _ownkey._display_name(provider, upstream),
                                  paid=(not _failures.is_free_model(upstream, cat.get(upstream)))
                                  if provider == "openrouter" else None,
                                  tried=getattr(e, "kryex_tried", None), alternatives=alts,
                                  reason=str(d.get("message") or "") if code == "own_model_not_chat" else "")
    except Exception as ex:
        log.warning("own key failure card: %s", ex)
        return None


def _own_usage_extra(breakdown, model_key, upstream_model, base_url, usage) -> dict:
    """For an own-key call from Code (breakdown "kryex_calc", set by ownkey.complete): a call its provider didn't price
    (anything but OpenRouter's usage.cost) gets the list-price figure, so the app can show its "≈" cost. {} otherwise.
    Never raises."""
    if not (breakdown or {}).get("kryex_calc") or not _is_own_key(model_key) or not isinstance(usage, dict):
        return {}
    if usage.get("cost") is not None:
        return {}
    try:
        from .chat import prices as _prices
        c = _prices.calculated(_own_provider(model_key), upstream_model, usage, base_url=base_url or "")
    except Exception:
        return {}
    return {"kryex_calc_cost_usd": c, "kryex_calc_source": "list_price"} if c is not None else {}


# ── What a call to a model Kryex pays for may carry ──────────────────────────
# The OpenAI-compatible path used to forward the client's body as-is. On a model Kryex pays for that let a caller ask
# the provider for things billed to Kryex but invisible to the token count: n=50 answers, OpenRouter's paid web-search
# plugin or a fallback list of pricier models, OpenAI's priority tier, storing the conversation on Kryex's account.
# Only the fields a chat needs go up (everything Kryex Code sends is here); the org's own models are left as they were.
_PAID_FIELDS = frozenset({
    "model", "messages", "stream", "stream_options", "tools", "tool_choice", "parallel_tool_calls",
    "max_tokens", "max_completion_tokens", "temperature", "top_p", "stop", "seed", "presence_penalty",
    "frequency_penalty", "response_format", "logprobs", "top_logprobs", "user", "session_id", "prompt_cache_key",
})


def _paid_body(body: dict) -> dict:
    return {k: v for k, v in body.items() if k in _PAID_FIELDS}


def _prompt_tokens_estimate(body: dict) -> int:
    """The prompt's text size in tokens (characters / 4, the desktop's own estimator): message text plus tool
    definitions. Images are left out (a picture's base64 is not its token cost). Never raises."""
    try:
        n = 0
        for m in body.get("messages") or []:
            if not isinstance(m, dict):
                continue
            n += _text_len(m.get("content"))
            for tc in m.get("tool_calls") or []:
                if isinstance(tc, dict):
                    n += len(json.dumps(tc.get("function") or {}))
        if body.get("tools"):
            n += len(json.dumps(body.get("tools")))
        return n // 4
    except Exception:
        return 0


# How far over the free plan's context window a prompt may be before it is refused: the app compresses relative to the
# window with the same estimator, so a normal conversation never gets near this. Background work (a compression call
# carries the whole conversation) gets more room.
_CONTEXT_SLACK, _CONTEXT_SLACK_SIDE = 1.3, 2.5


def _free_context_check(con, user_id: str, body: dict) -> None:
    """A free-plan account on Kryex's free models: the context window the model list advertises (FREE_CONTEXT_CAP, or
    the person's own context_window Kryex set) is also enforced here -- before, an edited client could send a prompt
    the size of the model's full window. Refused with the provider's own "prompt is too long" wording, which Kryex Code
    answers by compressing and retrying. Org members are never affected. Never raises anything but that 400."""
    if not FREE_CONTEXT_CAP:
        return
    try:
        r = con.run("""select coalesce(org_id::text, ''), settings->'kryex_code'->>'context_window' from kryex.profiles
                        where user_id = cast(:u as uuid)""", u=user_id)
        if not r or r[0][0] != _policy.FREE_ORG:
            return
        own = int(r[0][1]) if str(r[0][1] or "").isdigit() else 0
        cap = max(FREE_CONTEXT_CAP, own)
        side = str(body.get("kryex_call") or "") in ("side", "subagent")
        est = _prompt_tokens_estimate(body)
    except Exception as e:
        log.info("free context check skipped: %s", e)
        return
    if est > cap * (_CONTEXT_SLACK_SIDE if side else _CONTEXT_SLACK):
        raise HTTPException(400, f"Upstream error 400: prompt is too long: about {est} tokens, but the maximum context "
                                 f"length on Kryex's free plan is {cap} tokens. Compress the conversation and try again.")


# ── Effort levels ────────────────────────────────────────────────────────────
# The desktop adds top-level "reasoning_effort": "<canonical level>" (off/low/medium/high/xhigh/
# max/on) only when the person picked one. effort_caps.py (a byte-identical copy of the
# desktop's) knows which models take which levels and how to ask each provider for them.
# Kryex's own free models (org_id null or the free org) are held to medium; an org's own models
# are only held to the org/user policy (orgs/profiles settings->kryex_code->max_effort).
_EFFORT_FIELDS = ("reasoning_effort", "reasoning", "thinking", "output_config", "thinking_config",
                  "extra_body", "include_reasoning")
_EFFORT_REJECT_TTL = 6 * 3600           # a level a provider refused is not sent again for 6h
_EFFORT_REJECTED: dict = {}             # (model_key, level) -> expires_at
_KEEPALIVE_EVERY = 10.0                 # seconds between SSE keepalive comments while a model thinks
_KEEPALIVE = b": keepalive\n\n"         # an SSE comment: clients skip lines not starting with "data:"

_OPENROUTER_URL = "https://openrouter.ai/api/v1/models"
_OPENROUTER_TTL = 6 * 3600
_OPENROUTER = {"data": {}, "at": 0.0, "busy": False}    # {id: entry} from OpenRouter's public list
_OPENROUTER_LOCK = threading.Lock()


def _policy_check_in(con, user: dict, header: str) -> None:
    """Kryex Code 0.2.45+ says which signed policy it enforces (X-Kryex-Policy); a changed, stale or missing one stops
    Kryex models and company connections for that app (403 policy_check_failed), tells the org's admins and, when the
    org says so, revokes the device. A tripwire on top of the brain check -- see policy.check_in."""
    try:
        failure = _policy.check_in(con, user, header)
    except Exception as e:
        log.warning("policy check-in skipped: %s", e)
        return
    if failure:
        raise HTTPException(403, detail=_policy.check_in_failed(con, user, failure))


def _brain_gate(resp, ctx):
    """The answer, checked by the brain (app/brain.py) when this person's policy restricts anything. A dict, a
    StreamingResponse, or an answer already wrapped as a JSONResponse (checked inside, status and headers kept). A
    JSONResponse whose body isn't an answer object (an error body) carries no tool calls and passes as it is."""
    if ctx is None:
        return resp
    if isinstance(resp, JSONResponse):
        try:
            data = json.loads(bytes(resp.body or b"{}"))
        except Exception:
            data = None
        if isinstance(data, dict):
            out = _brain_gate(data, ctx)
            hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
            return JSONResponse(content=out, status_code=resp.status_code, headers=hdrs)
        return resp
    if isinstance(resp, dict):
        try:
            out = _brain.gate_json(resp, ctx)
        except Exception as e:
            log.warning("brain check failed on an answer (tool calls withheld): %s", e)
            out = _brain.safe_json(resp)
        finally:
            _brain.record(ctx)
        return out
    if isinstance(resp, StreamingResponse):
        resp.body_iterator = _brain.agate_stream(resp.body_iterator, ctx)
    return resp


def _strip_effort(body: dict):
    """(the body without any reasoning-ish field or kryex_* key, the level asked for or '')."""
    level = _effort.normalize_level(body.get("reasoning_effort"))
    if not level and isinstance(body.get("reasoning"), dict):
        level = _effort.normalize_level(body["reasoning"].get("effort"))
    clean = {k: v for k, v in body.items()
             if k not in _EFFORT_FIELDS and not str(k).startswith("kryex_")}
    return clean, level


# A background call that wants a few words back (a chat's name, a suggestion, a memory note). Claude 5.5 thinks before it
# answers unless told not to, out of the same max_tokens: the 24 tokens a name gets could be gone before its first word. So
# it is asked without thinking, with some room for when the levels a person may use leave Off out; only what is written is
# paid for. A long one (a whole conversation being summarised) keeps the model's own way.
_SHORT_ANSWER, _SHORT_ROOM = 4096, 1024


def _short_answer(body: dict, level: str, kind: str, call_kind: str) -> tuple[dict, str]:
    """(body, effort level) of a call: "off" and some room when it is a background one that names no level and wants a short
    answer from Claude, whichever way it got there (asked for, or standing in for another model); else as they were."""
    if call_kind != "side" or level or kind != "anthropic":
        return body, level
    try:
        n = int(body.get("max_tokens") or 0)
    except (TypeError, ValueError):
        n = 0
    return (dict(body, max_tokens=max(n, _SHORT_ROOM)), "off") if 0 < n <= _SHORT_ANSWER else (body, level)


def _refresh_openrouter() -> None:
    try:
        r = requests.get(_OPENROUTER_URL, timeout=10)
        r.raise_for_status()
        data = {str(m["id"]): m for m in (r.json().get("data") or [])
                if isinstance(m, dict) and m.get("id")}
        if data:
            _OPENROUTER["data"] = data
        _OPENROUTER["at"] = time.time()
    except Exception as e:
        # Keep the old catalogue; try again in 10 minutes rather than on every call.
        log.warning("openrouter catalogue refresh failed: %s: %s", e.__class__.__name__, e)
        _OPENROUTER["at"] = time.time() - _OPENROUTER_TTL + 600
    finally:
        _OPENROUTER["busy"] = False


def _openrouter_catalogue() -> dict:
    """What is cached right now. Never blocks: a stale or cold cache starts a background refresh
    and this call gets the old data (cold = {} = no effort control for OpenRouter models yet)."""
    if time.time() - _OPENROUTER["at"] > _OPENROUTER_TTL:
        with _OPENROUTER_LOCK:
            start = not _OPENROUTER["busy"]
            _OPENROUTER["busy"] = True
        if start:
            try:
                threading.Thread(target=_refresh_openrouter, name="openrouter-catalogue", daemon=True).start()
            except Exception:
                _OPENROUTER["busy"] = False
    return _OPENROUTER["data"]


def _effort_spec(kind, provider, base_url, upstream_model):
    """This gateway model's effort spec, or None (no control we trust). Never raises."""
    try:
        meta = None
        if "openrouter.ai" in str(base_url or "").lower() or provider == "openrouter":
            meta = _effort.openrouter_lookup(_openrouter_catalogue(), upstream_model)
        return _effort.spec_for_gateway(kind, provider or "", base_url or "", upstream_model or "", meta)
    except Exception:
        return None


def _shows_thinking(kind, provider, base_url, upstream_model) -> bool:
    """effort_caps.shows_thinking for a gateway model: the kind decides the wire (anthropic / gemini
    stream readable thinking when asked); an openai kind is judged by the service behind it. Never raises."""
    try:
        k = str(kind or "").lower()
        meta = None
        if "openrouter.ai" in str(base_url or "").lower() or provider == "openrouter":
            meta = _effort.openrouter_lookup(_openrouter_catalogue(), upstream_model)
        route = k if k in ("anthropic", "gemini", "azure-openai") else (provider or "custom")
        return _effort.shows_thinking(route, upstream_model or "", meta, base_url or "")
    except Exception:
        return False


# Kryex's free users: background work runs on the everyday model, and conversations are compressed sooner (the window
# the app is told is capped), which cuts what every call resends without anyone noticing.
FREE_SIDE_MODEL = os.environ.get("KRYEX_FREE_SIDE_MODEL", "kryex/claude-haiku-5-5")
FREE_CONTEXT_CAP = int(os.environ.get("KRYEX_FREE_CONTEXT_CAP", "250000") or 0)
# Claude Haiku 5.5 costs five times as much once a prompt is over 100,000 tokens (app/chat/prices.py). Told this window
# the apps compress at about 95,000: a long session keeps the low price, so the same daily free usage lasts several
# times longer. What the app is told only -- _free_context_check still refuses nothing below FREE_CONTEXT_CAP.
#   KRYEX_FREE_CONTEXT_CAPS = "kryex/claude-haiku-5-5=130000" (default); "" = FREE_CONTEXT_CAP for every model
FREE_CONTEXT_CAPS = {k.strip(): int(v) for k, _, v in
                     (x.partition("=") for x in os.environ.get("KRYEX_FREE_CONTEXT_CAPS",
                                                               "kryex/claude-haiku-5-5=130000").split(","))
                     if v.strip().isdigit()}


def _free_window(model_key: str, own: int = 0) -> int:
    """The context window a free-plan account is told for one of Kryex's models; `own`: more room Kryex gave them."""
    return max(min(FREE_CONTEXT_CAP, FREE_CONTEXT_CAPS.get(model_key) or FREE_CONTEXT_CAP), own)


def _user_org(con, user_id: str) -> str:
    o = con.run("select coalesce(org_id, cast(:d as uuid))::text from kryex.profiles where user_id = cast(:u as uuid)",
                u=user_id, d=_DEFAULT_ORG)
    return o[0][0] if o else _DEFAULT_ORG


# When the everyday model can't take a free user's one-off background call (not granted to them, its limit spent,
# paused by the free plan's circuit breaker), the next of these that can, in order; then the model they picked.
# Only for "side" calls (compression, titles, suggestions): plain text in, text out, so any capable model does the job.
# Sub-agents use tools and stay on the everyday model or the picked one.
FREE_SIDE_FALLBACKS = [k.strip() for k in os.environ.get(
    "KRYEX_FREE_SIDE_FALLBACKS", "kryex/claude-haiku-5-5,kryex/claude-sonnet-5-5").split(",") if k.strip()]


def _everyday(keys) -> str:
    """The everyday model among `keys` (Kryex's models that are on, or that a person may use): the configured one, or
    while that one is switched off the first of FREE_SIDE_FALLBACKS there is. "" when there is none. Without this, switching
    the configured model off left new sign-ins with no model, and a busy day would have paused every model there is."""
    return next((k for k in [FREE_SIDE_MODEL] + FREE_SIDE_FALLBACKS if k in keys), "") if FREE_SIDE_MODEL else ""


def _side_usable(con, user_id: str, keys: list, everyday: str = "") -> set:
    """Which of `keys` this free user's call can run on right now: limit (or, for a model in the free usage, its
    dollars) not spent, not paused today. Never raises (on any doubt a key counts as usable -- the normal checks that
    follow still apply to whatever is chosen)."""
    ok = set(keys)
    try:
        exempt = _free_guard.exempt(con, user_id)
    except Exception:
        exempt = False
    if exempt:
        # A design partner's work account: never paused, and its plan tops a spent limit up by itself when the call
        # arrives (cheaper than moving the call to a bigger model) -- so everything counts as usable.
        return ok
    try:
        st = _quota.states(con, user_id, list(keys))
        ok = {k for k in keys if not (st.get(k, {}).get("limit") and st[k].get("used", 0) >= st[k]["limit"])}
        # A model in the free usage is governed by its dollars, never by its token limit (as in _chat_completions): with
        # them spent it can't take a background call, so the call stays on the model the person picked.
        rules = {k: _free_credit.rule_for(con, k) for k in keys}
        if any(rules.values()):
            spent = _free_credit.spent(_free_credit.state(con, user_id, next(r for r in rules.values() if r)))
            ok = {k for k in keys if (not spent if rules[k] else k in ok)}
    except Exception:
        pass
    try:
        cfg = _free_guard.settings(con)
        lvl = _free_guard.level(con, cfg)
        if lvl:
            ok = {k for k in ok if not _free_guard.paused(k, lvl, cfg, everyday or FREE_SIDE_MODEL)}
    except Exception:
        pass
    return ok


def _reads_images(inputs) -> bool:
    """A model's `inputs` column says it reads images ("image+pdf"). Empty = not declared: treated as text-only here."""
    return "image" in str(inputs or "").lower()


def _body_has_images(body: dict) -> bool:
    """True when any message carries an image or file part (only models that take images may answer it)."""
    try:
        for m in body.get("messages") or []:
            c = m.get("content") if isinstance(m, dict) else None
            if isinstance(c, list) and any(isinstance(p, dict) and p.get("type") not in ("text", None) for p in c):
                return True
    except Exception:
        return True
    return False


def _free_side_model(con, user_id: str, model_key: str, allowed, kind: str = "side", images: bool = False) -> str:
    """The model a free user's background call runs on. Only in the free org and only when the picked model is one of
    Kryex's free models (an org's or the person's own models are never re-routed). The everyday model (Haiku) when it
    can take the call; for one-off "side" calls, otherwise the first FREE_SIDE_FALLBACKS model that can; otherwise the
    picked model -- exactly what the call asked for, so a background call is never refused because of this."""
    try:
        everyday = _everyday({r[0] for r in allowed if _is_free_model(r[10])})
        if not everyday or model_key == everyday:
            return model_key
        picked = next((r for r in allowed if r[0] == model_key), None)
        if not picked or not _is_free_model(picked[10]):
            return model_key
        if _user_org(con, user_id) != _policy.FREE_ORG:
            return model_key
        # A call that carries images may only fall back to a model that reads them. The everyday model itself is
        # chosen exactly as before (it reads images: image+pdf).
        free_keys = {r[0] for r in allowed if _is_free_model(r[10])
                     and (r[0] == everyday or not images or _reads_images(r[8]))}
        order = [everyday] + (FREE_SIDE_FALLBACKS if kind == "side" else [])
        cands = []
        for k in order:
            if k == model_key:
                break                     # the picked model itself: nothing after it is cheaper to try
            if k in free_keys and k not in cands:
                cands.append(k)
        if not cands:
            return model_key
        usable = _side_usable(con, user_id, cands + [model_key], everyday)
        for k in cands:
            if k in usable:
                return k
        return model_key
    except Exception:
        return model_key


def _turned_off_stand_in(con, model_key: str, allowed: list, images: bool = False) -> str:
    """The model that answers a call for one of Kryex's own free models that was switched off for everyone: a chat saved on
    it, or an app whose model list hasn't refreshed yet, still asks for it, and "you don't have access, ask your admin" is
    the wrong answer to that. The everyday model, else the first other model of Kryex's this person has. "" for anything
    else (a model that isn't Kryex's own, one that is on but not theirs, no other model): refused as before. Never raises."""
    try:
        row = con.run("select enabled, org_id::text from kryex.gateway_models where key = :k", k=model_key)
        if not row or row[0][0] or not _is_free_model(row[0][1]):
            return ""
        theirs = {r[0]: r for r in allowed if _is_free_model(r[10]) and (not images or _reads_images(r[8]))}
        return next((k for k in [FREE_SIDE_MODEL] + FREE_SIDE_FALLBACKS + sorted(theirs) if k in theirs), "")
    except Exception:
        return ""


def turned_off_switch(user: dict, model_key: str) -> str:
    """_turned_off_stand_in for a signed-in person's model key ("" when the model is still theirs). For Kryex Chat, which
    says so and moves the chat before its first call."""
    with db() as con:
        allowed = _allowed_models(con, user["sub"])
        return "" if any(r[0] == model_key for r in allowed) else _turned_off_stand_in(con, model_key, allowed)


def turned_off_key(app_id: str) -> str:
    """The key of a switched-off Kryex model from the id the apps give it ("kryex-<name>"), or "". Never raises."""
    try:
        with db() as con:
            r = con.run("""select key from kryex.gateway_models
                            where not enabled and (org_id is null or org_id = cast(:f as uuid))
                              and 'kryex-' || replace(substr(key, strpos(key, '/') + 1), '/', '-') = :m
                            order by key limit 1""", f=_policy.FREE_ORG, m=app_id)
        return r[0][0] if r else ""
    except Exception:
        return ""


def is_kryex_model(model_key: str) -> bool:
    """One of Kryex's own free models, whether it is on or off: not an organization's, not a person's own key. Never raises."""
    try:
        with db() as con:
            r = con.run("select org_id::text from kryex.gateway_models where key = :k", k=model_key)
        return bool(r) and _is_free_model(r[0][0])
    except Exception:
        return False


def model_name(model_key: str) -> str:
    """A Kryex model's display name, whether it is on or off ("" when there is none). Never raises."""
    try:
        with db() as con:
            r = con.run("select display_name from kryex.gateway_models where key = :k", k=model_key)
        return str(r[0][0] or "") if r else ""
    except Exception:
        return ""


def _limit_reached_extras(con, user: dict, model_key: str, model_org, st: dict, blocked: dict, names: dict) -> None:
    """A spent limit: the 429 also says where the person stands on top-ups ("1 of 2 used"), and on Kryex's own models
    they get ONE email per model per window -- what they can still use right now, how to ask for more, when it restores,
    and a short guide to which model to use for what. Never raises."""
    try:
        from . import auto_usage as _auto_usage
        uid = user["sub"]
        o = con.run("select coalesce(org_id, cast(:d as uuid))::text, email from kryex.profiles where user_id = cast(:u as uuid)",
                    u=uid, d=_DEFAULT_ORG)
        org_id, email = (o[0][0], o[0][1] or "") if o else (_DEFAULT_ORG, "")
        tu = _auto_usage.topup_status(con, uid, org_id, model_key, st)
        if tu:
            blocked["topups"] = tu
        if not _is_free_model(model_org):
            return
        # A personal account on Kryex's models: their own API key keeps them going with no Kryex limit.
        from . import editions as _editions
        own_key = _editions.for_org(con, org_id) == _editions.INDIVIDUAL
        if own_key:
            blocked["own_key"] = {k: v for k, v in _quota.OWN_KEY.items() if k != "detail"}
            # No reset time in a personal account's words: their own key is the way on, not waiting (Deepak,
            # 2026-11-26). "quota exhausted" stays, so every app still reads it as a Kryex limit, not one to retry.
            import re
            words = re.sub(r"\s*Resets at [^.]*\.", "", blocked.get("detail") or "")
            blocked["detail"] = f'{words.rstrip()} {_quota.OWN_KEY["detail"]}'.strip()
        guide = []
        for k, s2 in _quota.states(con, uid, list(names)).items():
            lim = int(s2.get("limit") or 0)
            guide.append({"name": names.get(k, k), "limit": lim, "unlimited": not lim,
                          "left": max(0, lim - int(s2.get("used") or 0)) if lim else None, "current": k == model_key})
        guide.sort(key=lambda g: (g["current"], -(g["limit"] or 10**15)))
        _notify.limit_reached(email or user.get("email") or "", {
            "model": names.get(model_key, model_key), "limit": int(st.get("limit") or 0),
            "reset_at": st["reset_at"].isoformat() if hasattr(st.get("reset_at"), "isoformat") else str(st.get("reset_at") or ""),
            "alternatives": [{"name": a["display_name"], "left": a.get("remaining"), "unlimited": bool(a.get("unlimited"))}
                             for a in (blocked.get("alternatives") or [])],
            "topups": tu, "models": guide[:6], "own_key": own_key},
            ref=f"limit-{model_key}-{str(st.get('reset_at'))[:13]}")
    except Exception as e:
        log.info("limit-reached extras for %s skipped: %s", model_key, e)


_BUDGET_CHECK = {"at": 0.0}
_BUDGET_EVERY_S = 120


def _free_budget_watch(con) -> None:
    """Kryex staff hear when the free users' daily budget (auto_more_usage.daily_usd on the free org) passes 80% and
    when it is spent -- once each per UTC day (the email log dedupes), checked at most every 2 minutes per instance."""
    now = time.time()
    if now - _BUDGET_CHECK["at"] < _BUDGET_EVERY_S:
        return
    _BUDGET_CHECK["at"] = now
    try:
        from . import auto_usage as _auto_usage
        rules = _auto_usage.org_settings(con, _policy.FREE_ORG)
        budget = rules.get("daily_usd") or 0
        if not budget:
            return
        spent = _auto_usage.spent_today_usd(con, _policy.FREE_ORG)
        level = 100 if spent >= budget else 80 if spent >= budget * _auto_usage.BUDGET_ALERT_AT else 0
        if not level:
            return
        from .feedback_api import NOTIFY_TO
        day = datetime.now(timezone.utc).date().isoformat()
        for addr in NOTIFY_TO:
            _notify.send_async("budget_alert", addr, {"spent": round(spent, 2), "budget": budget, "level": level, "day": day},
                               ref=f"free-budget-{day}-{level}")
    except Exception as e:
        log.info("free budget watch skipped: %s", e)


def _is_free_model(model_org) -> bool:
    """Kryex's own free models: no owner, or the free-users org."""
    return not model_org or str(model_org) == _policy.FREE_ORG


def _is_free_person(con, user_id: str) -> bool:
    """In the free-users organization: there is no admin of theirs to ask for anything."""
    try:
        r = con.run("select coalesce(org_id::text, '') from kryex.profiles where user_id = cast(:u as uuid)", u=user_id)
        return bool(r) and str(r[0][0] or "") == _policy.FREE_ORG
    except Exception:
        return False


def _effort_inputs(con, user_id: str, model_key: str) -> tuple:
    """(org+person allowed levels, per-model allowed levels, per-model default, free-model levels) for one call,
    read FRESH in one round trip -- no cache, so an admin's change applies to the very next
    request on every server instance (a person left on High whose admin just allowed only
    Low gets Low on their next call). Never raises: any failure means "no restriction known"."""
    with_model = _policy.has_model_effort_columns(con)
    try:
        rows = con.run(
            """select o.settings->'kryex_code'->'effort_levels',
                      p.settings->'kryex_code'->'effort_levels',
                      (select f.settings->'kryex_code'->'effort_levels' from kryex.orgs f where f.id = cast(:forg as uuid))"""
            + (""", m.effort_levels, m.effort_default""" if with_model else "") + """
                 from kryex.profiles p
                 left join kryex.orgs o on o.id = coalesce(p.org_id, cast(:dorg as uuid))"""
            + (""" left join kryex.gateway_models m on m.key = :k""" if with_model else "") + """
                where p.user_id = cast(:u as uuid)""",
            u=user_id, dorg=_policy.DEFAULT_ORG, forg=_policy.FREE_ORG, **({"k": model_key} if with_model else {}))
    except Exception:
        return [], [], "", []
    if not rows:
        return [], [], "", []
    r = rows[0]
    policy_levels = _effort.clean_levels(_policy.merge_effort_levels(r[0], r[1]))
    free_levels = _effort.clean_levels(_policy.valid_effort_levels(r[2]))
    if not with_model:
        return policy_levels, [], "", free_levels
    return (policy_levels, _effort.clean_levels(_policy.valid_model_effort_levels(r[3] or [])),
            _effort.normalize_level(r[4] or ""), free_levels)


def _effort_scope(spec, model_org, model_levels, model_default, policy_levels, free_levels=None) -> tuple:
    """(allowed, default, reason) for one person on one model.
    allowed: the model's levels narrowed by the per-model setting (Kryex's free models: Off/Low/
    Medium unless Kryex staff set otherwise) and by the org/person policy. default: the per-model
    default, else the model's own default lowered to Medium if it's above (models configured in
    Kryex Admin run at Medium unless an admin says otherwise) -- always moved inside `allowed`. reason: who narrowed it ("free"/"model"/"org").
    free_levels: what Kryex staff set on the free-users org's Code policy (policy.free_model_effort_levels) -- the
    free models' starting levels. It used to be ignored: staff saved "all levels" there, the app kept showing
    Off/Low/Medium even after a restart, and nothing said why (a user's report, 2026-10-29)."""
    free = _is_free_model(model_org)
    base = model_levels or ((list(free_levels) if free_levels else list(_effort.FREE_LEVELS)) if free else [])
    allowed = _effort.allowed_levels(spec, base, policy_levels)
    # Medium only ever brings a higher default DOWN; it never switches thinking on for a model
    # that doesn't think by default (Gemini 2.5 Flash, Opus 4.6-4.8 stay as they are).
    own = spec.get("default") or ""
    preferred = model_default or ("medium" if own in _effort.RANK and _effort.RANK[own] > _effort.RANK["medium"] else own)
    default = _effort.default_level(spec, allowed, preferred)
    reason = ""
    if allowed != list(spec["levels"]):
        by_model = _effort.allowed_levels(spec, base)
        if policy_levels and allowed != by_model:
            reason = "org"
        else:
            reason = "model" if model_levels else "free"
    return allowed, default, reason


def _effort_wire(kind: str, spec, level: str) -> dict:
    if not spec or not level:
        return {}
    if kind == "anthropic":
        return _effort.wire_anthropic(spec, level)
    if kind == "gemini":
        return _effort.wire_gemini(spec, level)
    return _effort.wire_openai_body(spec, level)


def _resolve_effort(con, user_id, model_key, requested, kind, provider, base_url, upstream_model, model_org):
    """{"key", "applied", "fields", "report"} -- what to send upstream for this call -- or None
    to send nothing (exactly the body as it was before effort levels existed).
    A requested level is moved into what this person may use. With no level requested, the
    default is sent only when it differs from what the model would do anyway. Never raises."""
    try:
        spec = _effort_spec(kind, provider, base_url, upstream_model)
        report = {"requested": requested or None, "applied": None, "capped_by": None}
        if not spec:
            if not requested:
                return None
            report["capped_by"] = "model"
            return {"key": model_key, "applied": "", "fields": {}, "report": report}
        policy_levels, model_levels, model_default, free_levels = _effort_inputs(con, user_id, model_key)
        allowed, default, reason = _effort_scope(spec, model_org, model_levels, model_default, policy_levels, free_levels)
        if requested:
            applied = _effort.pick(allowed, requested)
            if applied != requested:
                in_model = _effort.pick(list(spec["levels"]), requested)
                report["capped_by"] = (reason or "model") if applied != in_model else "model"
        else:
            applied = default
            if not applied or applied == spec.get("default"):
                return None                      # the model's own default is what they get anyway
        if applied and _effort_was_rejected(model_key, applied):
            if not requested:
                return None
            applied, report["capped_by"] = "", "model"
        report["applied"] = applied or None
        return {"key": model_key, "applied": applied, "fields": _effort_wire(kind, spec, applied),
                "report": report}
    except Exception:
        log.exception("effort: could not resolve %r for %s; sending none", requested, model_key)
        return None


# ── effort for the person's OWN key (app/chat/ownkey.py; gateway._own_key_call) ──────────────────────────────────
# Their provider bills them, so Kryex's rules for the models Kryex pays for never apply: not the free models' levels
# (an own key has no model org, which _is_free_model would read as "Kryex's free model"), not "run at Medium". The
# model's own levels, narrowed only by the organization's and the person's own effort settings; no pick sends nothing
# (the model's own default, exactly as when the app calls the provider directly) unless the organization's levels
# leave that default out.
def _own_effort_scope(spec, policy_levels) -> tuple:
    allowed = _effort.allowed_levels(spec, policy_levels or [])
    default = _effort.default_level(spec, allowed, spec.get("default") or "")
    reason = "org" if allowed != list(spec["levels"]) else ""
    return allowed, default, reason


def own_effort_public(kind, provider, base_url, upstream_model, policy_levels) -> dict | None:
    """The Effort row for an own-key model (the Chat model list): every level the real model has, the ones this person
    may use when their organization narrows them, and the level they get with no pick. None: no Effort row."""
    try:
        spec = _effort_spec(kind, provider, base_url, upstream_model)
        if not spec:
            return None
        allowed, default, reason = _own_effort_scope(spec, policy_levels)
        return _effort.public_spec(spec, allowed, default, reason)
    except Exception:
        return None


def _resolve_own_effort(con, user_id, model_key, requested, kind, provider, base_url, upstream_model):
    """_resolve_effort for an own key: same {"key", "applied", "fields", "report"} or None. Never raises."""
    try:
        spec = _effort_spec(kind, provider, base_url, upstream_model)
        report = {"requested": requested or None, "applied": None, "capped_by": None}
        if not spec:
            if not requested:
                return None
            report["capped_by"] = "model"
            return {"key": model_key, "applied": "", "fields": {}, "report": report}
        allowed, default, reason = _own_effort_scope(spec, _effort_inputs(con, user_id, model_key)[0])
        if requested:
            applied = _effort.pick(allowed, requested)
            if applied != requested:
                in_model = _effort.pick(list(spec["levels"]), requested)
                report["capped_by"] = (reason or "model") if applied != in_model else "model"
        else:
            applied = default
            if not applied or applied == spec.get("default"):
                return None                      # the model's own default: send nothing
            report["capped_by"] = reason or None
        if applied and _effort_was_rejected(model_key, applied):
            if not requested:
                return None
            applied, report["capped_by"] = "", "model"
        report["applied"] = applied or None
        return {"key": model_key, "applied": applied, "fields": _effort_wire(kind, spec, applied), "report": report}
    except Exception:
        log.exception("effort: could not resolve %r for own key %s; sending none", requested, model_key)
        return None


def _effort_was_rejected(model_key: str, level: str) -> bool:
    exp = _EFFORT_REJECTED.get((model_key, level))
    return bool(exp and exp > time.time())


def _effort_refused(effort, r) -> bool:
    """The upstream said no to the effort fields we sent (and only then)."""
    return bool(effort and effort.get("fields")) and r.status_code in (400, 422) \
        and _effort.is_effort_rejection(r.text or "")


def _note_effort_refused(effort, r) -> None:
    """Remember the refusal (so later calls skip straight to sending nothing) and say so in
    kryex_effort. The caller retries once without effort; model health only hears about it
    if that retry fails too."""
    _EFFORT_REJECTED[(effort["key"], effort["applied"])] = time.time() + _EFFORT_REJECT_TTL
    effort["report"].update(applied=None, capped_by="model")
    log.warning("effort: %s refused level %s (HTTP %s); retrying without it, remembered for 6h: %s",
                effort["key"], effort["applied"], r.status_code, (r.text or "")[:200])
    try:
        r.close()
    except Exception:
        pass


def _effort_event(effort) -> bytes:
    return ("data: " + json.dumps({"kryex_effort": effort["report"]}) + "\n\n").encode()


# ── Accounting ───────────────────────────────────────────────────────────────
def _cached_tokens(u):
    """Prompt tokens the provider says it served from cache (OpenAI-style usage.prompt_tokens_details), else None."""
    try:
        v = ((u or {}).get("prompt_tokens_details") or {}).get("cached_tokens")
        return int(v) if v is not None else None
    except Exception:
        return None


def _is_openrouter(base_url) -> bool:
    return "openrouter.ai" in str(base_url or "").lower()


def _hopscotch_usage(u, upstream_model, api_key=""):
    """Hopscotch's usage in OpenAI's shape (its Anthropic hosts leave the cache out of prompt_tokens), with usage.cost:
    the call at the model's Hopscotch rates -- exactly what Hopscotch charges (checked against its own /v1/usage
    charges for 26 models, 2026-11-25). Never raises."""
    try:
        n = _hopscotch.normalize_usage(u)
        if isinstance(n, dict) and n.get("cost") is None:
            c = _hopscotch.cost(upstream_model, n)
            if c is not None:
                n["cost"] = c
        return n
    except Exception:
        return u


def _reported_cost(u, base_url):
    """(USD, source) when the upstream itself says what this call was charged, else (None, None).

    OpenRouter: usage.cost on every response (credits, 1 credit = 1 USD), already net of prompt-cache discounts.
    Hopscotch: usage.cost set by _hopscotch_usage from Hopscotch's own per-model rates (what it bills, to the
    millionth). Nothing is ever estimated from token counts -- no figure is better than a wrong one when it is real
    money."""
    if _hopscotch.is_hopscotch(base_url):
        try:
            v = (u or {}).get("cost")
            if v is None or isinstance(v, bool):
                return None, None
            v = float(v)
            return (v, "hopscotch") if 0 <= v <= 10_000 else (None, None)
        except (TypeError, ValueError):
            return None, None
    if not _is_openrouter(base_url):
        return None, None
    try:
        v = (u or {}).get("cost")
        if v is None or isinstance(v, bool):
            return None, None
        v = float(v)
        if v != v or v < 0 or v > 10_000:          # NaN, negative or absurd: not a charge we trust
            return None, None
        return v, "openrouter"
    except (TypeError, ValueError):
        return None, None


def _openrouter_cache_write(u):
    """Tokens OpenRouter says were WRITTEN to the prompt cache (only for models that bill writes)."""
    try:
        v = ((u or {}).get("prompt_tokens_details") or {}).get("cache_write_tokens")
        return int(v) if v is not None else None
    except Exception:
        return None


_PRIVATE_USAGE_KEYS = ("cost", "cost_details", "is_byok")


def _is_own_key(model_key) -> bool:
    """A call with the person's OWN key (Kryex Chat, app/chat/ownkey.py): what the provider charged is THEIR bill, so
    it stays in the usage the client sees (the app shows each reply's cost)."""
    return str(model_key or "").startswith("own:")


def _client_usage(u: dict) -> dict:
    """The usage object minus what Kryex was charged: that is Kryex's bill, not the person's."""
    return {k: v for k, v in (u or {}).items() if k not in _PRIVATE_USAGE_KEYS}


def _upstream_failed(user_id, model_key, t0, breakdown, status, text):
    """Book a failed upstream call and let the model-call doctor classify it
    (incidents + staff alerts for Kryex-managed models; app/model_health.py)."""
    if _is_own_key(model_key):
        # Why it failed, for Kryex Admin > Own models (migration 095): status, kind and the provider's own words.
        try:
            kind = _model_health.classify(status, text or "")
        except Exception:
            kind = ""
        said = " ".join(str(text or "").split())
        breakdown = {**(breakdown or {}), "error": f"HTTP {status}{(' ' + kind) if kind else ''}: {said}"[:300]}
    _record(user_id, model_key, 0, 0, t0, "upstream_error", bd=breakdown)
    if _is_own_key(model_key):
        # The person's own key: their provider account, nothing Kryex runs -- never a Kryex model incident or a staff
        # alert (a person out of OpenRouter credit filed "billing" incidents against "own:openrouter:..." models).
        log.info("own key call failed: model=%s status=%s kind=%s", model_key, status,
                 _model_health.classify(status, text or ""))
        return
    _model_health.note_failure(db, model_key, user_id, status, text)


def _quota_out(quota_info, cost=None, model_key="", tin=0, tout=0, cached=None, cache_write=None, cache_write_1h=None):
    """The kryex_quota block a client gets when an answer ends: the token snapshot as before, and for a model in the
    free credit the credit left once this call is paid for -- the same figure _record charges (the provider's billed
    cost, else the model's list price)."""
    if not quota_info or not isinstance(quota_info.get("credit"), dict):
        return quota_info
    c = cost
    if c is None:
        try:
            with db() as con:
                c = _free_credit.estimate(con, model_key, tin, tout, cached, cache_write, cache_write_1h)
        except Exception:
            c = 0.0
    return dict(quota_info, credit=_free_credit.after(quota_info["credit"], c))


def _record(user_id, model_key, tin, tout, t0, status="ok", bd=None, cached=None, cache_write=None,
            cost=None, cost_source=None, cache_write_1h=None):
    # A call with the person's OWN key (Kryex Chat, app/chat/ownkey.py): their provider bills them; nothing is charged
    # to Kryex limits or counted as Kryex usage -- it goes to own-key usage instead (what it cost, where it came from).
    if str(model_key or "").startswith("own:"):
        from . import own_key_usage as _oku
        _oku.record_server_call(user_id, model_key, int(tin or 0), int(tout or 0), int((time.time() - t0) * 1000),
                                status, bd, cached=cached, cache_write=cache_write, cost=cost, cost_source=cost_source)
        return
    try:
        with db() as con:
            ms = int((time.time()-t0)*1000)
            done = False
            # A model in the free credit: what this call costs the person (the provider's billed figure, else the
            # list price) -- the SAME figure goes on the call's row and comes off their free usage. Before 2026-12-01
            # a call with no billed cost (Anthropic's Claude) was charged but its row kept no cost, so the Usage page
            # showed "Claude Haiku 5.5 $0.00" while the free usage went down.
            rule = _free_credit.rule_for(con, model_key)
            charge_cost = None
            if rule and (tin or tout or cost):
                charge_cost = cost if cost is not None else _free_credit.estimate(con, model_key, tin, tout, cached, cache_write,
                                                                                  cache_write_1h)
            row_cost, row_source = cost, cost_source
            if row_cost is None and charge_cost is not None:
                row_cost, row_source = round(float(charge_cost), 10), "list_price"
            # Which app made the call (and, when it said, Chat or Code): migration 086, app/client_filter.py. The chat
            # handler puts them in the breakdown it already passes to every _record call.
            via_client, via_surface = (bd or {}).get("client"), (bd or {}).get("surface")
            if via_client:
                try:
                    tc = (cached or 0) if (cache_write is not None and cost is None and cache_write_1h is None) else cached
                    con.run("""insert into kryex.gateway_usage
                                 (user_id, model, tokens_in, tokens_out, duration_ms, status,
                                  sys_prompt_tokens, sys_tools_tokens, mcp_tools_tokens, tokens_cached, tokens_cache_write,
                                  tokens_cache_write_1h, cost_usd, cost_source, client, surface)
                               values (:u,:m,:i,:o,:ms,:s,:sp,:st,:mt,:tc,:tw,:w1,:cu,:cs,:cl,:sf)""",
                            u=user_id, m=model_key, i=tin, o=tout, ms=ms, s=status,
                            sp=(bd or {}).get("sys"), st=(bd or {}).get("tools"), mt=(bd or {}).get("mcp"),
                            tc=tc, tw=cache_write, w1=cache_write_1h, cu=row_cost, cs=row_source,
                            cl=via_client, sf=via_surface)
                    done = True
                except Exception:
                    pass   # migration 086 not applied yet: record the call exactly as before below
            if not done and (row_cost is not None or cache_write_1h is not None):
                try:
                    con.run("""insert into kryex.gateway_usage
                                 (user_id, model, tokens_in, tokens_out, duration_ms, status,
                                  sys_prompt_tokens, sys_tools_tokens, mcp_tools_tokens, tokens_cached, tokens_cache_write,
                                  tokens_cache_write_1h, cost_usd, cost_source)
                               values (:u,:m,:i,:o,:ms,:s,:sp,:st,:mt,:tc,:tw,:w1,:cu,:cs)""",
                            u=user_id, m=model_key, i=tin, o=tout, ms=ms, s=status,
                            sp=(bd or {}).get("sys"), st=(bd or {}).get("tools"), mt=(bd or {}).get("mcp"),
                            tc=cached, tw=cache_write, w1=cache_write_1h, cu=row_cost, cs=row_source)
                    done = True
                except Exception:
                    pass   # migrations 055/056 not applied yet: record the call in an older shape below
            if not done and cache_write is not None:
                try:
                    con.run("""insert into kryex.gateway_usage
                                 (user_id, model, tokens_in, tokens_out, duration_ms, status,
                                  sys_prompt_tokens, sys_tools_tokens, mcp_tools_tokens, tokens_cached, tokens_cache_write)
                               values (:u,:m,:i,:o,:ms,:s,:sp,:st,:mt,:tc,:tw)""",
                            u=user_id, m=model_key, i=tin, o=tout, ms=ms, s=status,
                            sp=(bd or {}).get("sys"), st=(bd or {}).get("tools"), mt=(bd or {}).get("mcp"),
                            tc=cached or 0, tw=cache_write)
                    done = True
                except Exception:
                    pass   # migration 038 not applied yet: record without the write count below
            if not done and cached is not None:
                try:
                    con.run("""insert into kryex.gateway_usage
                                 (user_id, model, tokens_in, tokens_out, duration_ms, status,
                                  sys_prompt_tokens, sys_tools_tokens, mcp_tools_tokens, tokens_cached)
                               values (:u,:m,:i,:o,:ms,:s,:sp,:st,:mt,:tc)""",
                            u=user_id, m=model_key, i=tin, o=tout, ms=ms, s=status,
                            sp=(bd or {}).get("sys"), st=(bd or {}).get("tools"), mt=(bd or {}).get("mcp"), tc=cached)
                    done = True
                except Exception:
                    pass   # migration 022 not applied yet: record the call in the previous shape below
            if not done:
                try:
                    con.run("""insert into kryex.gateway_usage
                                 (user_id, model, tokens_in, tokens_out, duration_ms, status,
                                  sys_prompt_tokens, sys_tools_tokens, mcp_tools_tokens)
                               values (:u,:m,:i,:o,:ms,:s,:sp,:st,:mt)""",
                            u=user_id, m=model_key, i=tin, o=tout, ms=ms, s=status,
                            sp=(bd or {}).get("sys"), st=(bd or {}).get("tools"), mt=(bd or {}).get("mcp"))
                except Exception:
                    # Migration 019 not applied yet: record the call exactly as before rather than lose it.
                    con.run("""insert into kryex.gateway_usage
                                 (user_id, model, tokens_in, tokens_out, duration_ms, status)
                               values (:u,:m,:i,:o,:ms,:s)""",
                            u=user_id, m=model_key, i=tin, o=tout, ms=ms, s=status)
            con.run("""insert into kryex.quota_counters(user_id, day, tokens_used)
                       values (:u,:d,:t)
                       on conflict (user_id, day)
                       do update set tokens_used = kryex.quota_counters.tokens_used + :t""",
                    u=user_id, d=date.today(), t=tin+tout)
            # Charge whichever layer governs this model: the user's override, the model's org
            # default, or the overall pool -- never two of them (app/quota.py).
            if rule:
                # A model in the free credit costs the person its dollars (the provider's billed figure, else the list
                # price) and never tokens from a limit (app/free_credit.py). A call that produced nothing costs nothing.
                if charge_cost is not None and (bd or {}).get("client") != "server":     # Kryex's own work: system_completion
                    _free_credit.charge(con, user_id, charge_cost, rule)
            else:
                _quota.charge(con, user_id, model_key, tin + tout)
    except Exception as e:
        # Accounting must never break a completion -- but a call that wasn't booked is free usage nobody sees: say so.
        log.warning("usage NOT recorded user=%s model=%s in=%s out=%s status=%s: %s: %s",
                    user_id, model_key, tin, tout, status, e.__class__.__name__, e)
    if status == "ok":
        _model_health.note_success(db, model_key)


_ATTACHMENT_TOKENS = 1500          # about what one picture or PDF page weighs as a prompt


def _est_prompt(body: dict) -> int:
    """What a prompt weighs when the reply was cut off before the provider said: its text (characters / 4) and tools, and
    about 1,500 for each picture or file. Never a file's base64 read as text: until 2026-12-26 one phone photo and a press
    on Stop counted as a million tokens and took the person's whole free usage for the day."""
    n = _prompt_tokens_estimate(body)
    try:
        for m in body.get("messages") or []:
            c = m.get("content") if isinstance(m, dict) else None
            if isinstance(c, list):
                n += _ATTACHMENT_TOKENS * sum(1 for p in c if isinstance(p, dict) and p.get("type") not in (None, "text"))
    except Exception:
        pass
    return max(1, n)


def _est_sent_before(body: dict) -> int:
    """How much of that prompt an earlier call of this conversation had already sent (everything before the last answer in
    it): Claude has it cached and it costs a tenth."""
    msgs = [m for m in body.get("messages") or [] if isinstance(m, dict)]
    last = max((i for i, m in enumerate(msgs) if m.get("role") == "assistant"), default=0)
    return _est_prompt(dict(body, messages=msgs[:last])) if last else 0


# The desktop's governed ("MCP") tools: a small fixed set the org's admin controls. Everything else in the
# tools array counts as "system tools". Mirrors kryex_mcp.py on the desktop.
_GOVERNED_TOOL_NAMES = {"list_governed_connections", "query_database", "request_database_access", "request_browser_access"}


def _text_len(content) -> int:
    if isinstance(content, str):
        return len(content)
    if isinstance(content, list):
        return sum(len(part.get("text") or "") for part in content
                   if isinstance(part, dict) and part.get("type") in (None, "text"))
    return 0


def _prompt_breakdown(body):
    """Estimate what this request's prompt is made of, in tokens (characters / 4, the same estimator the
    desktop's own breakdown uses): {"sys": system prompt, "tools": system tools, "mcp": governed tools}.
    Tool definitions are measured in the shape the desktop measures them (name, description, input_schema),
    not the OpenAI wrapper. Never raises: a request must never fail because we could not measure it."""
    try:
        msgs = body.get("messages") or []
        sys_chars = sum(_text_len(m.get("content")) for m in msgs
                        if isinstance(m, dict) and m.get("role") in ("system", "developer"))
        defs = []
        for t in body.get("tools") or []:
            if not isinstance(t, dict):
                continue
            f = t.get("function") if isinstance(t.get("function"), dict) else t
            defs.append({"name": f.get("name") or "", "description": f.get("description") or "",
                         "input_schema": f.get("parameters") or f.get("input_schema") or {}})
        mcp = [d for d in defs if d["name"] in _GOVERNED_TOOL_NAMES]
        core = [d for d in defs if d["name"] not in _GOVERNED_TOOL_NAMES]
        return {"sys": sys_chars // 4,
                "tools": len(json.dumps(core)) // 4 if core else 0,
                "mcp": len(json.dumps(mcp)) // 4 if mcp else 0}
    except Exception:
        return None


# Phrases providers use when a prompt is bigger than the model's context window
# (Anthropic, OpenAI/Azure, Gemini, Mistral, vLLM). Same list the desktop app uses.
_TOKEN_LIMIT_PHRASES = (
    "prompt is too long", "context_length_exceeded", "maximum context length",
    "too many tokens", "input is too long", "request body is too large",
    "exceeds the model's", "exceeds the maximum", "reduce the length",
    "too many input tokens", "token limit", "tokens, however",
)


# A provider refusing because of KRYEX's account with it (usage / credit / billing limits), not the request: nothing the
# person can fix. Marked so the app says "temporarily unavailable on Kryex's side" (older apps already read the 402 as
# "unavailable right now, pick another model") and the gateway can name models that still work.
_CAPACITY_MARK = "provider capacity"

# When one of Kryex's own free models can't take a call at all (Kryex's provider account refused it, the provider is
# overloaded or unreachable: a 502 raised before anything was streamed), the call is answered by the first of these
# stand-ins the person can use instead -- same request, the person's own allowance for it (its token limit, or their
# free usage for a model in it), recorded under it. A stand-in on the SAME provider is skipped when that provider refused
# Kryex's account itself (out of credit, key refused): it would fail the same way. Off when empty.
# Since 2026-12-26 Kryex's own models are Claude Haiku and Claude Sonnet only (Deepak), so Haiku stands in: for Sonnet, and
# for an own-key call nothing else could answer. Sonnet is NOT a stand-in for Haiku: it costs about 20 times as much of
# the person's free usage, and a chat stays on the model that answered. Both are Anthropic's: nothing here can answer when
# Kryex's Anthropic account itself is refused (add a model from another provider to this list for that).
#   KRYEX_FREE_FALLBACKS  comma-separated keys, in order (the older KRYEX_FREE_FALLBACK, when set, goes first)
_FALLBACKS_DEFAULT = "kryex/claude-haiku-5-5"
FREE_FALLBACKS = [k for k in dict.fromkeys(
    x.strip() for x in ([os.environ.get("KRYEX_FREE_FALLBACK", "")]
                        + os.environ.get("KRYEX_FREE_FALLBACKS", _FALLBACKS_DEFAULT).split(","))) if k]
FREE_FALLBACK = FREE_FALLBACKS[0] if FREE_FALLBACKS else ""
FALLBACK_HEADER = "X-Kryex-Fallback"
# Upstream answers that are the REQUEST's own problem (bad input, too big, unknown model): never re-sent elsewhere.
_FALLBACK_NEVER = (400, 404, 413, 422)


def _upstream_code(err: HTTPException) -> int:
    """The provider's own status inside a gateway error ("Upstream error 400: ..."), 0 when there is none."""
    m = re.match(r"Upstream error (\d{3})", str(err.detail or ""))
    return int(m.group(1)) if m else 0


def _provider_side(err: HTTPException) -> bool:
    """A 502 that is the provider's side, not the request's: Kryex's account refused (capacity), the provider is
    overloaded / failing (5xx), rate-limited Kryex's shared account (429), refused Kryex's key, or was unreachable."""
    d = str(err.detail or "")
    if _CAPACITY_MARK in d or d.startswith("Upstream unreachable"):
        return True
    return _upstream_code(err) not in (0, *_FALLBACK_NEVER)


def _with_fallback_header(resp, mark: str):
    """An answer carrying "<asked for> -> <answered>" (FALLBACK_HEADER): the app says which model really answered."""
    if isinstance(resp, (dict, list)):                    # a non-streamed answer is returned as data: give it a header
        return JSONResponse(content=resp, headers={FALLBACK_HEADER: mark})
    try:
        resp.headers[FALLBACK_HEADER] = mark
    except Exception:
        pass
    return resp


def _host_of(base_url: str) -> str:
    from urllib.parse import urlparse
    return (urlparse(base_url or "").hostname or "").lower()


def _account_refused(err: HTTPException) -> bool:
    """The provider refused KRYEX's account itself (out of credit / spend cap, or Kryex's key refused): every model on
    that provider fails the same way, so a stand-in must come from another one."""
    return _CAPACITY_MARK in str(err.detail or "") or _upstream_code(err) in (401, 403)


def _fallback_ready(con, request, body: dict, user: dict, user_id: str, fk: str, allowed: list, spent: list | None = None,
                    count: bool = True):
    """(prepared stand-in, "") when this person can use `fk` right now, else (None, why not). Never raises.
    spent: filled with the person's free usage when that is what's in the way (_free_fallback says so instead of an error).
    count=False: the request was already counted against the free plan's pace, under the model that couldn't take it."""
    row = next((r for r in allowed if r[0] == fk), None)
    if not row or not _is_free_model(row[10]):
        return None, "not theirs"
    (_, _, fkind, fbase, fup, fkey, fver, fextra, finputs, fprov, forg) = row
    if _body_has_images(body) and not _reads_images(finputs):
        return None, "can't read images"
    st = _quota.states(con, user_id, [fk])[fk]
    quota_info = {"used": st["used"], "limit": st["limit"],
                  "source": {"override": "override", "model": "model", "pool": "tier"}[st["scope"]],
                  "reset_at": st["reset_at"].isoformat()}
    rule = _free_credit.rule_for(con, fk)
    if rule:                                        # in the free usage: dollars govern it, not its token limit
        credit = _free_credit.state(con, user_id, rule)
        if _free_credit.spent(credit):
            if spent is not None:
                spent.append(credit)
            return None, "free usage used"
        quota_info = dict(quota_info, limit=0, credit=credit)
    elif st["limit"] and st["used"] >= st["limit"]:
        return None, "limit spent"
    try:
        names = {r[0]: r[1] for r in allowed if _is_free_model(r[10])}
        _free_guard.check_call(con, user_id, fk, _free_caller_ip(request, user), _everyday(names), names, count=count)
    except HTTPException:
        return None, "free plan guard"
    fkey, fextra = _open_model_secrets(con, fk, fkey, fextra)
    return {"key": fk, "kind": fkind, "base": fbase, "up": fup, "api_key": fkey, "ver": fver, "extra": fextra,
            "quota": quota_info, "prov": fprov, "org": forg}, ""


def _answer_with(fb: dict, fk: str, fbody: dict, user_id: str, t0: float, fbd: dict, feffort, show_thinking: bool,
                 call_kind: str = ""):
    """One call to a ready stand-in (_fallback_ready's dict): recorded and charged as that model."""
    if fb["kind"] == "anthropic":
        return _proxy_anthropic(fbody, fb["base"], fb["up"], fb["api_key"], fb["ver"], user_id, fk, t0, fb["quota"],
                                extra_headers=fb["extra"], breakdown=fbd, effort=feffort, show_thinking=show_thinking,
                                call_kind=call_kind)
    if fb["kind"] == "gemini":
        return _proxy_gemini(fbody, fb["base"], fb["up"], fb["api_key"], user_id, fk, t0, fb["quota"],
                             extra_headers=fb["extra"], breakdown=fbd, effort=feffort, show_thinking=show_thinking)
    return _proxy_openai(fbody, fb["base"], fb["up"], fb["api_key"], user_id, fk, t0, fb["quota"],
                         extra_headers=fb["extra"], azure=(fb["kind"] == "azure-openai"), api_version=fb["ver"],
                         breakdown=fbd, effort=feffort, kryex_paid=True)


# The standard chat-completions fields a Kryex model is sent when it answers for the person's own-key call (that body may
# carry provider-specific extras, e.g. OpenRouter's, that Kryex's providers refuse).
_STAND_IN_FIELDS = ("messages", "tools", "tool_choice", "stream", "stream_options", "max_tokens", "max_completion_tokens",
                    "temperature", "top_p", "stop", "response_format", "parallel_tool_calls", "seed")


def own_key_kryex_stand_in(request, body: dict, user: dict, requested, bd: dict, show_thinking: bool, call_kind: str = ""):
    """An own-key OpenRouter call nothing on OpenRouter could answer (today's free OpenRouter requests used up, or every
    free stand-in failed too): one of Kryex's own free models answers instead, when the person can use one right now --
    the same checks as any Kryex stand-in (_fallback_ready: theirs, their free usage / its limit not spent, the free
    plan's guard, it reads the call's images), in FREE_FALLBACKS order, recorded and charged as that model (the person's
    daily free usage). Deepak, 2026-12-01: "switch to Kryex's own free models if they have usage left, instead of failing
    again and again". (answer, model key, display name) or None. Never raises."""
    user_id = user["sub"]
    try:
        if not FREE_FALLBACKS:
            return None
        with db() as con:
            allowed = _allowed_models(con, user_id)
        names = {r[0]: r[1] for r in allowed}
        fbody0 = {k: body[k] for k in _STAND_IN_FIELDS if k in body}
        notes = []
        for fk in FREE_FALLBACKS:
            with db() as con:
                fb, why = _fallback_ready(con, request, fbody0, user, user_id, fk, allowed)
                if fb:
                    fbody, level = _short_answer(fbody0, requested, fb["kind"], call_kind)
                    feffort = _resolve_effort(con, user_id, fk, level, fb["kind"], fb["prov"], fb["base"], fb["up"], fb["org"])
            if not fb:
                notes.append(f"{fk}: {why}")
                continue
            try:
                resp = _answer_with(fb, fk, dict(fbody, model=fk), user_id, time.time(),
                                    {**(bd or {}), "fallback_from": "own_key"}, feffort, show_thinking, call_kind)
            except HTTPException as e2:
                notes.append(f"{fk}: failed too ({e2.status_code})")
                continue
            log.warning(json.dumps({"severity": "WARNING", "kx_event": "own_key_kryex_stand_in",
                                    "message": f"own-key call nothing on OpenRouter could answer: answered with {fk}"}))
            return resp, fk, names.get(fk) or fk
        log.info("own-key Kryex stand-in: none usable (%s)", "; ".join(notes)[:400])
        return None
    except Exception as e:
        log.warning("own-key Kryex stand-in not used: %s", str(e)[:200])
        return None


def _free_fallback(request, body: dict, user: dict, user_id: str, model_key: str, model_org, kind: str,
                   err: HTTPException, requested, bd: dict, show_thinking: bool, brain_ctx=None, call_kind: str = ""):
    """The call answered by the first usable stand-in in FREE_FALLBACKS, or None (then the original error goes back
    exactly as before).

    Only for Kryex's own free models (never an org's or the person's own models: those are theirs to run), only for a
    502 (the provider side; a 400 is the request's own problem, a 429 the person's own limit), and only with a stand-in
    the person can use right now: theirs, its limit / their free usage not spent, the free plan's guard lets it through,
    it can read the call's images, and -- when the provider refused Kryex's account itself -- on another provider. A
    stand-in that fails too hands over to the next; if none answers, the original error is what the app sees. Each
    stand-in is checked only when the one before it couldn't answer. Never raises.

    When the provider refused Kryex's account and the stand-ins were only closed because the person's free usage is spent,
    the answer is the free-usage 429 (own key / Connect OpenRouter), not the provider's 502: every app retries a 502 again
    and again, and nothing changes by retrying (2026-12-26: 38 refused calls in two bursts from one person when Kryex's
    key for Qwen3 Coder expired). A passing failure (a 5xx) stays a 502: there the app's own retry does help."""
    try:
        if err.status_code != 502 or not FREE_FALLBACKS or not _provider_side(err) or not _is_free_model(model_org):
            return None
        account = _account_refused(err)
        notes, spent, failed_too = [], [], False
        with db() as con:
            allowed = _allowed_models(con, user_id)
        failing = next((r for r in allowed if r[0] == model_key), None)
        failing_host = _host_of(failing[3]) if failing else ""
        cands = [k for k in FREE_FALLBACKS if k != model_key]
        # another provider first; the same provider only when it is up but this one model failed (5xx, unreachable)
        hosts = {r[0]: _host_of(r[3]) for r in allowed}
        other = [k for k in cands if not failing_host or hosts.get(k) != failing_host]
        same = [k for k in cands if k not in other]
        for k in same if account else ():
            notes.append(f"{k}: same provider, it refused Kryex's account")
        for fk in other + ([] if account else same):
            with db() as con:
                fb, why = _fallback_ready(con, request, body, user, user_id, fk, allowed, spent, count=False)
                if fb:
                    fbody, level = _short_answer(body, requested, fb["kind"], call_kind)
                    feffort = _resolve_effort(con, user_id, fk, level, fb["kind"], fb["prov"], fb["base"], fb["up"], fb["org"])
            if not fb:
                notes.append(f"{fk}: {why}")
                continue
            log.warning(json.dumps({"severity": "WARNING", "kx_event": "free_model_fallback",
                                    "message": f"{model_key} couldn't take the call ({str(err.detail)[:160]}); "
                                               f"answered with {fk}"}))
            fbody = dict(fbody, model=fk)
            t0 = time.time()
            fbd = {**(bd or {}), "fallback_from": model_key}
            try:
                resp = _answer_with(fb, fk, fbody, user_id, t0, fbd, feffort, show_thinking, call_kind)
            except HTTPException as e2:
                notes.append(f"{fk}: failed too ({e2.status_code})")
                failed_too = True
                continue
            # The brain check BEFORE wrapping: a smaller model is exactly where a stripped or made-up tool name shows up.
            return _with_fallback_header(_brain_gate(resp, brain_ctx), f"{model_key} -> {fk}")
        # Nobody could stand in: say why in the log, so the next outage is diagnosed from one line.
        log.warning(json.dumps({"severity": "WARNING", "kx_event": "free_model_fallback_none",
                                "message": f"{model_key} couldn't take the call and no stand-in could: " + "; ".join(notes)[:600]}))
        if account and spent and not failed_too:
            name = next((r[1] for r in allowed if r[0] == model_key), "") or model_key
            return JSONResponse(status_code=429, content=_free_credit.blocked_body(spent[0], model_key, name, unavailable=True))
        return None
    except Exception as e:
        log.warning("free fallback for %s not used: %s", model_key, str(e)[:200])
        return None


def _is_capacity_refusal(status: int, low: str) -> bool:
    # Same judgement as the model-call doctor's "billing" kind, so the incident it files and this message agree. Or the
    # provider closed Kryex's account: no chat is at fault, and starting a new one can't help.
    return status in (400, 402, 403, 429) and (_model_health.ORG_OFF in low or _model_health.classify(status, low) == "billing")


def _working_alternatives(user_id: str, model_key: str, base_url: str) -> list:
    """Models this person can use right now on a DIFFERENT provider than the one that refused (by host), leaving out any
    with a fresh capacity incident. [{key, name}], at most four. Never raises."""
    try:
        from urllib.parse import urlparse
        host = (urlparse(base_url or "").hostname or "").lower()
        with db() as con:
            allowed = _allowed_models(con, user_id)
            bad = {r[0] for r in con.run("""select model_key from kryex.model_incidents
                                              where status = 'open' and kind = 'billing'
                                                and last_seen > now() - interval '2 hours'""")}
        out = []
        for r in allowed:
            if r[0] == model_key or r[0] in bad:
                continue
            if (urlparse(r[3] or "").hostname or "").lower() == host:
                continue
            out.append({"key": r[0], "name": r[1]})
        return out[:4]
    except Exception:
        return []


# The person's own key (model key "own:<provider>:<model>"), refused by THEIR provider account. Codes agreed with the
# desktop (it never retries these, never reads them as a Kryex licence problem, never shrinks-and-retries on them).
_OWN_PROVIDER_NAMES = {"openrouter": "OpenRouter", "anthropic": "Anthropic", "openai": "OpenAI", "gemini": "Google",
                       "google": "Google", "xai": "xAI", "deepseek": "DeepSeek", "mistral": "Mistral", "groq": "Groq",
                       "together": "Together AI", "fireworks": "Fireworks", "moonshot": "Moonshot", "zai": "Z.ai",
                       "qwen": "Qwen", "cerebras": "Cerebras", "perplexity": "Perplexity", "hopscotch": "Hopscotch"}
_OWN_CREDIT_LINKS = {"openrouter": "openrouter.ai/settings/credits", "anthropic": "console.anthropic.com/settings/billing",
                     "openai": "platform.openai.com/settings/organization/billing"}
_OWN_KEY_REFUSED = ("invalid api key", "invalid_api_key", "incorrect api key", "invalid x-api-key", "api key not valid",
                    "no auth credentials", "user not found", "key not found", "unauthorized", "authentication",
                    "revoked", "disabled", "expired")


def _own_provider(model_key: str) -> str:
    parts = str(model_key or "").split(":")
    return parts[1].lower() if len(parts) >= 3 else ""


def _own_key_error(status: int, text: str, model_key: str) -> HTTPException:
    """The exception below, carrying the provider's own status and words (kryex_status / kryex_said) for the failure
    card (app/chat/failures.py) and the free-model fallback (ownkey.complete). Never shown raw."""
    e = _own_key_error_plain(status, text, model_key)
    e.kryex_status, e.kryex_said = int(status or 0), str(text or "")[:2000]
    return e


def _own_key_error_plain(status: int, text: str, model_key: str) -> HTTPException:
    """The person's provider refused their own key's call: their account, their words. A prompt too big for the model
    stays the client's 400 (it compresses); a refused key -> 401 own_key_rejected; no credit / spending limit -> 402
    own_key_no_credit; anything else a 502 that names their provider and keeps its words -- never "Kryex's account"."""
    low = (text or "").lower()
    prov = _own_provider(model_key)
    name = _OWN_PROVIDER_NAMES.get(prov, "your provider")
    if status in (400, 413) and (any(t in low for t in _TOKEN_LIMIT_PHRASES) or ("context" in low and "exceed" in low)):
        return HTTPException(400, f"Upstream error {status}: {text[:600]}")
    if status == 402 and _own_in_flight(low):
        # Credit held by the person's other replies still running (OpenRouter's in-flight budget), still refused after
        # the retries in _proxy_openai: a pause, never "out of credit" -- a 429 the app waits on and sends again.
        return HTTPException(429, detail={"code": "own_key_credit_held", "provider": prov or None,
                                          "message": f"{name} is holding your credit for other replies that are still "
                                                     f"running. Trying again in a moment usually works."})
    if status == 402 or _model_health.classify(status, low) == "billing":
        if prov == "openrouter":
            msg = ("Your OpenRouter account needs more credit for this reply. Add credit on OpenRouter "
                   "(openrouter.ai/settings/credits), then try again.")
        else:
            where = _OWN_CREDIT_LINKS.get(prov)
            msg = (f"Your {name} account needs more credit for this reply (or its spending limit is reached). "
                   f"Add credit with {name}" + (f" ({where})" if where else "") + ", then try again.")
        return HTTPException(402, detail={"code": "own_key_no_credit", "message": msg, "provider": prov or None})
    if status in (401, 403) and (status == 401 or any(t in low for t in _OWN_KEY_REFUSED)):
        return HTTPException(401, detail={"code": "own_key_rejected", "provider": prov or None,
                                          "message": f"{name} refused your API key: it may have been revoked or have "
                                                     f"expired. Reconnect it in Settings \u203a Models, then try again."})
    return HTTPException(502, f"Upstream error {status}: {name} couldn't answer with your key: {text[:300]}")


# OpenRouter: "This request requires more credits, or fewer max_tokens. You requested up to 64000 tokens, but can only
# afford 2381." -- a reply sent without max_tokens is priced at the model's whole output. One retry at what the
# account can pay for (a little under it) answers instead of failing; too little for a real reply -> the 402 above.
_OWN_AFFORD_MIN = 1024
# OpenRouter refuses a paid call in three more ways that are about the size of the hold, not an empty account
# (production, 2026-11-29: one person's Claude Haiku calls got all three in five minutes and every one of them went to
# a free stand-in, although their key could pay for a normal reply):
#   * "This request would exceed your available credits given your current in-flight requests. Retry after in-flight
#     requests settle" (reason in_flight_budget_exhausted) -- other replies still running hold the credit: wait a
#     moment and send again with a smaller hold;
#   * "This request's maximum cost exceeds your available credits. Add credits, or lower max_tokens or prompt size"
#     (weight_exceeds_budget) -- no figure given: the same call asking for a quarter of the output;
#   * "can only afford N" again after the first retry (the figure moves with the holds of other replies).
# At most _OWN_CREDIT_RETRIES more sends, then the refusal goes back as before (ownkey.complete decides on a stand-in).
_OWN_CREDIT_RETRIES = 2
_OWN_IN_FLIGHT_WAIT_S = (2.0, 5.0)
_IN_FLIGHT_RX = None


def _own_in_flight(text: str) -> bool:
    """OpenRouter's "credit held by other replies still running" refusal (a pause, not an empty account)."""
    import re
    global _IN_FLIGHT_RX
    if _IN_FLIGHT_RX is None:
        _IN_FLIGHT_RX = re.compile(r"in[-_ ]flight (?:requests|budget)", re.I)
    return bool(_IN_FLIGHT_RX.search(text or ""))


def _affordable_tokens(r) -> int:
    import re
    if getattr(r, "status_code", 0) != 402:
        return 0
    m = re.search(r"can only afford (\d+)", r.text or "")
    if not m:
        return 0
    n = int(m.group(1)) * 95 // 100
    return n if n >= _OWN_AFFORD_MIN else 0


def _asked_output(body: dict, upstream_model: str) -> int:
    """The output the call holds credit for: its max_tokens / max_completion_tokens, else what OpenRouter prices a call
    without one at (the model's own largest reply, from its catalogue entry). 0 when unknown."""
    for k in ("max_tokens", "max_completion_tokens"):
        try:
            v = int(body.get(k) or 0)
        except (TypeError, ValueError):
            v = 0
        if v > 0:
            return v
    try:
        e = (_openrouter_catalogue() or {}).get(upstream_model) or {}
        tp = e.get("top_provider") if isinstance(e.get("top_provider"), dict) else {}
        return int(tp.get("max_completion_tokens") or e.get("context_length") or 0)
    except Exception:
        return 0


def _own_credit_retry(r, body: dict, upstream_model: str, attempt: int):
    """How to send an own-key call OpenRouter refused for the size of its credit hold once more: (max output tokens, or 0
    to keep it; seconds to wait first), or None when it can't pay at all (a figure too small for a real reply, no
    credit, a prompt the credit doesn't cover) -- then the refusal stands. attempt: 0 for the first retry."""
    if getattr(r, "status_code", 0) != 402:
        return None
    text = r.text or ""
    low = text.lower()
    asked = _asked_output(body, upstream_model)
    fit = _affordable_tokens(r)
    if fit:
        return (fit, 0.0) if not asked or fit < asked else None
    if _own_in_flight(low):
        half = asked // 2 if asked else 0
        return (half if half >= _OWN_AFFORD_MIN else 0,
                _OWN_IN_FLIGHT_WAIT_S[min(attempt, len(_OWN_IN_FLIGHT_WAIT_S) - 1)])
    if "weight_exceeds_budget" in low or "maximum cost exceeds your available credits" in low:
        quarter = asked // 4 if asked else 0
        return (quarter, 0.0) if quarter >= _OWN_AFFORD_MIN else None
    return None


def _with_max_tokens(body: dict, n: int) -> dict:
    b = dict(body)
    if "max_completion_tokens" in b and "max_tokens" not in b:
        b["max_completion_tokens"] = min(int(b.get("max_completion_tokens") or n), n)
    else:
        b["max_tokens"] = min(int(b.get("max_tokens") or n), n)
    return b


def _upstream_error(r, model_key: str = "") -> HTTPException:
    """The error to raise for a non-200 upstream reply.

    A prompt that is too big for the model is the CLIENT's to fix (compress and
    retry, and learn the model's real window), so it goes back as a 400 that keeps
    the provider's wording -- exactly what a directly-configured model would give
    the app. Everything else stays a 502: to the client a 502 means "the server
    side had a problem, wait and retry", which is wrong for a size rejection (the
    app retried it ten times and never compressed)."""
    text = r.text or ""
    low = text.lower()
    if _is_own_key(model_key):
        return _own_key_error(r.status_code, text, model_key)
    if r.status_code in (400, 413) and (any(p in low for p in _TOKEN_LIMIT_PHRASES)
                                        or ("context" in low and "exceed" in low)):
        return HTTPException(400, f"Upstream error {r.status_code}: {text[:600]}")
    if _is_capacity_refusal(r.status_code, low):
        return HTTPException(502, f"Upstream error 402: {_CAPACITY_MARK} (Kryex's account with this model's provider): {text[:300]}")
    return HTTPException(502, f"Upstream error {r.status_code}: {text[:300]}")


# ── OpenAI-compatible upstream: pure passthrough ─────────────────────────────
def _stream_text_chars(ev: dict) -> int:
    """Characters of answer in one streamed chunk (text, thinking, tool-call arguments): what an output estimate is
    made of when the provider never reports usage (the client hung up, or the provider doesn't send it)."""
    n = 0
    for ch in ev.get("choices") or []:
        d = (ch or {}).get("delta") or {}
        if not isinstance(d, dict):
            continue
        for k in ("content", "reasoning_content", "reasoning"):
            v = d.get(k)
            if isinstance(v, str):
                n += len(v)
        for tc in d.get("tool_calls") or []:
            f = (tc or {}).get("function") or {}
            if isinstance(f, dict):
                n += len(str(f.get("arguments") or "")) + len(str(f.get("name") or ""))
    return n


def _usage_option_refused(r) -> bool:
    """A provider that rejects stream_options (older Azure api-versions, a few self-hosted servers): 400/422 naming it."""
    try:
        return r.status_code in (400, 422) and "stream_options" in (r.text or "")
    except Exception:
        return False


def _proxy_openai(body, base_url, upstream_model, api_key, user_id, model_key, t0,
                  quota_info=None, extra_headers=None, azure=False, api_version="", breakdown=None,
                  effort=None, kryex_paid=False):
    # Every call answered right after it, whoever built the conversation (app/tool_history.py): one broken pair and
    # the provider refuses the whole request, every time. The same body when it is already valid.
    body = _tool_history.repair_body(body, f"openai {model_key}")
    up_body = _paid_body(body) if kryex_paid else dict(body)
    up_body["model"] = upstream_model
    if kryex_paid and _hopscotch.is_hopscotch(base_url):
        # A Kryex model served through Hopscotch (Kryex Pass: everyone on Kryex's one key): the same request shaping
        # an own Hopscotch key gets in ownkey._hopscotch_call -- the model family's cache breakpoints or shared
        # prompt_cache_key (every person's chats reuse the cached instructions), plain content for hosts that need it,
        # reasoning off for a GPT-5.5+/6 step with tools (the only way that endpoint takes tools).
        up_body = _hopscotch.prepare_body(up_body, upstream_model, conversation=str(body.get("kryex_session") or ""),
                                          tail=str(body.get("kryex_call") or "") != "side")
    stream = bool(up_body.get("stream"))
    # Every stream asks the provider for its token count: without it the call was booked as prompt-only (a client
    # that leaves include_usage out paid nothing for the answer). The usage chunk goes to a client that didn't ask
    # for it only when it also carries answer text.
    client_wants_usage = bool((body.get("stream_options") or {}).get("include_usage")) if isinstance(body.get("stream_options"), dict) else False
    asked_usage = False
    if stream and not client_wants_usage:
        up_body["stream_options"] = {**(up_body.get("stream_options") if isinstance(up_body.get("stream_options"), dict) else {}),
                                     "include_usage": True}
        asked_usage = True
    plain_body = up_body                      # what goes up if the effort fields are refused
    if effort and effort["fields"]:
        up_body = {**up_body, **effort["fields"]}
    base = base_url.rstrip("/")
    if azure:
        # Azure OpenAI: the model is a DEPLOYMENT in the URL, the key goes in `api-key`, and an
        # api-version is required. base_url may be the bare resource endpoint or a full
        # ".../deployments/<name>" path (same two shapes the desktop app accepts).
        ver = api_version or "2024-06-01"
        url = (f"{base}?api-version={ver}" if "/deployments/" in base
               else f"{base}/openai/deployments/{upstream_model}/chat/completions?api-version={ver}")
        headers = {"api-key": api_key, "Content-Type": "application/json"}
    else:
        url = f"{base}/chat/completions"
        headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    headers.update(extra_headers or {})      # custom headers (APIM, corporate gateways)
    hs = _hopscotch.is_hopscotch(base_url)
    # Hopscotch: one kept-alive connection (a new one costs ~0.65 s before the first word); the model list (prices)
    # read in the background when it's older than 6 h, so the reply's cost is there by the time it ends.
    _post = _hopscotch.SESSION.post if hs else requests.post
    if hs:
        _hopscotch.warm(api_key)
        if _hopscotch.uses_responses(upstream_model, tools=bool(up_body.get("tools")), key=api_key):
            # GPT-6 Astra / 6.1 Sol / 6.2 take tools only on Hopscotch's Responses API: the same request in its shape,
            # the answer read back in this endpoint's (app/chat/hopscotch.py) -- everything below is unchanged.
            _post = _hopscotch.responses_post
    try:
        r = _post(url, headers=headers,
                          json=up_body, stream=stream, timeout=_UPSTREAM_TIMEOUT, allow_redirects=False)
        if asked_usage and _usage_option_refused(r):
            # This provider won't take stream_options: send what the client sent (output is estimated instead).
            asked_usage = False
            up_body = {k: v for k, v in up_body.items() if k != "stream_options"}
            plain_body = {k: v for k, v in plain_body.items() if k != "stream_options"}
            r.close()
            r = _post(url, headers=headers,
                              json=up_body, stream=stream, timeout=_UPSTREAM_TIMEOUT, allow_redirects=False)
        if _effort_refused(effort, r):
            _note_effort_refused(effort, r)
            r.close()
            r = _post(url, headers=headers,
                              json=plain_body, stream=stream, timeout=_UPSTREAM_TIMEOUT, allow_redirects=False)
        # The person's own key, refused for the size of the credit hold (see _own_credit_retry): the same model on the
        # same key again with a smaller hold -- before anything else answers for it (ownkey.complete's stand-ins).
        tries = 0
        while _is_own_key(model_key) and tries < _OWN_CREDIT_RETRIES:
            plan = _own_credit_retry(r, up_body, upstream_model, tries)
            if not plan:
                break
            n, wait = plan
            tries += 1
            log.info("own key: %s refused for its credit hold (%s), sent again%s%s (retry %s/%s)", model_key,
                     "in-flight" if wait else "afford", f" at {n} output tokens" if n else "",
                     f" after {wait:.0f}s" if wait else "", tries, _OWN_CREDIT_RETRIES)
            r.close()
            if wait:
                time.sleep(wait)
            if n:
                up_body = _with_max_tokens(up_body, n)
            r = _post(url, headers=headers, json=up_body, stream=stream,
                      timeout=_UPSTREAM_TIMEOUT, allow_redirects=False)
    except requests.RequestException as e:
        _upstream_failed(user_id, model_key, t0, breakdown, 0, f"unreachable: {e.__class__.__name__}: {e}")
        raise HTTPException(502, f"Upstream unreachable: {e.__class__.__name__}")
    if r.status_code != 200:
        _upstream_failed(user_id, model_key, t0, breakdown, r.status_code, r.text or "")
        raise _upstream_error(r, model_key)

    if not stream:
        data = r.json()
        if hs and isinstance(data.get("usage"), dict):
            data["usage"] = _hopscotch_usage(data["usage"], upstream_model, api_key)
        u = data.get("usage") or {}
        cost, cost_src = _reported_cost(u, base_url)
        _record(user_id, model_key,
                int(u.get("prompt_tokens") or _est_prompt(body)),
                int(u.get("completion_tokens") or 0), t0, bd=breakdown, cached=_cached_tokens(u),
                cache_write=_openrouter_cache_write(u), cost=cost, cost_source=cost_src)
        if isinstance(data.get("usage"), dict) and not _is_own_key(model_key):
            data["usage"] = _client_usage(data["usage"])
        elif isinstance(data.get("usage"), dict):
            data["usage"].update(_own_usage_extra(breakdown, model_key, upstream_model, base_url, data["usage"]))
        data["model"] = model_key         # clients see the Kryex id, not upstream
        if quota_info:
            data["kryex_quota"] = _quota_out(quota_info, cost, model_key, int(u.get("prompt_tokens") or 0),
                                             int(u.get("completion_tokens") or 0), _cached_tokens(u))
        if effort:
            data["kryex_effort"] = effort["report"]
        return data

    def pump():
        tin = tout = 0
        out_chars = 0
        cached = None
        cache_write = None
        cost = cost_src = None
        done_seen = False
        ended = False                         # the provider's stream came to its own end (else the person left)
        try:
            for line in r.iter_lines(decode_unicode=False):
                if not line:
                    yield b"\n"
                    continue
                if hs and line.startswith(b":x-hopscotch"):
                    continue                  # Hopscotch's own usage comment: the usage chunk below says the same
                if hs and line.startswith(b"data: ") and b'"usage"' in line:
                    try:
                        _ev = json.loads(line[6:])
                        if isinstance(_ev.get("usage"), dict):
                            _ev["usage"] = _hopscotch_usage(_ev["usage"], upstream_model, api_key)
                            line = b"data: " + json.dumps(_ev).encode()
                    except Exception:
                        pass
                if line.startswith(b"data: ") and b'"choices"' in line:
                    try:
                        out_chars += _stream_text_chars(json.loads(line[6:]))
                    except Exception:
                        pass
                # Track usage from the final chunk when the provider sends it.
                if line.startswith(b"data: ") and b'"usage"' in line:
                    try:
                        ev = json.loads(line[6:])
                        if asked_usage and not ev.get("choices") and isinstance(ev.get("usage"), dict):
                            hide = True               # the gateway asked for this chunk, the client didn't
                        else:
                            hide = False
                        u = ev.get("usage") or {}
                        tin  = int(u.get("prompt_tokens") or tin)
                        tout = int(u.get("completion_tokens") or tout)
                        _c = _cached_tokens(u)
                        if _c is not None:
                            cached = _c
                        _w = _openrouter_cache_write(u)
                        if _w is not None:
                            cache_write = _w
                        _cu, _cs = _reported_cost(u, base_url)
                        if _cu is not None:
                            cost, cost_src = _cu, _cs
                        if hide:
                            continue
                        if isinstance(ev.get("usage"), dict) and any(k in ev["usage"] for k in _PRIVATE_USAGE_KEYS) \
                                and not _is_own_key(model_key):
                            ev["usage"] = _client_usage(ev["usage"])
                            line = b"data: " + json.dumps(ev).encode()
                        _x = _own_usage_extra(breakdown, model_key, upstream_model, base_url, ev.get("usage"))
                        if _x:
                            ev["usage"].update(_x)
                            line = b"data: " + json.dumps(ev).encode()
                    except Exception:
                        pass
                # Inject the pre-call quota snapshot right before [DONE] so
                # the client (Kryex extension only — an extra unknown key is
                # harmless to any spec-compliant OpenAI client) can show an
                # "approaching your limit" warning without a second round
                # trip. Must land BEFORE [DONE]: clients stop reading the
                # instant they see it.
                if line.strip() == b"data: [DONE]":
                    done_seen = True
                    if quota_info:
                        yield ("data: " + json.dumps({"kryex_quota": _quota_out(quota_info, cost, model_key, tin, tout, cached,
                                                                               cache_write)}) + "\n\n").encode()
                    if effort:
                        yield _effort_event(effort)
                yield line + b"\n"
            ended = True
            if not done_seen:
                # Some providers (AWS Bedrock's OpenAI-compatible endpoint is one) simply stop after the usage chunk
                # and never send the `data: [DONE]` terminator. A spec-compliant client waits for it, so the gateway
                # supplies it: quota snapshot first, then the terminator.
                if quota_info:
                    yield ("data: " + json.dumps({"kryex_quota": _quota_out(quota_info, cost, model_key, tin, tout, cached,
                                                                           cache_write)}) + "\n\n").encode()
                if effort:
                    yield _effort_event(effort)
                yield b"data: [DONE]\n\n"
        finally:
            # The client hung up, or the provider never sent usage: book what was streamed (characters / 4) rather than
            # nothing -- before, an answer cut off before its last chunk cost the person zero output tokens. A provider
            # that closed the stream without a word and without a count gave nothing: nothing is charged.
            if tin == 0 and (out_chars or not ended):
                tin = _est_prompt(body)
            if tout == 0 and out_chars:
                tout = max(1, out_chars // 4)
            try:
                r.close()                     # stop reading: the provider stops generating for a client that left
            except Exception:
                pass
            _record(user_id, model_key, tin, tout, t0, bd=breakdown, cached=cached,
                    cache_write=cache_write, cost=cost, cost_source=cost_src)
    return StreamingResponse(pump(), media_type="text/event-stream")


# ── OpenAI <-> Anthropic tool-calling translation ─────────────────────────────
# Kryex's wire format to the extension is always OpenAI-compatible, even for
# Anthropic-backed models like kryex/opus-4.5 — _proxy_anthropic exists to
# translate both directions live. Tool calling was never wired through here
# at all (neither direction): the model never saw `tools`, so it could only
# hallucinate prose describing what it WOULD do instead of actually calling
# anything, and any tool_use block a client somehow ended up with had no
# translation path back into OpenAI's tool_calls shape either. Confirmed live
# against production before writing this fix — see the code review that
# reproduced it with a real request.
# Desktop tools whose input is shown live while the model writes it.
_EAGER_INPUT_TOOLS = frozenset({"create_artifact"})
# Kryex Chat's other tools that carry a whole file. Held back until they are complete, a long one is minutes of silence:
# the person presses Stop, and what was written by then is on Kryex's bill and in nobody's books. Chat checks every
# call's arguments before it runs one (engine.py CUT_CALL / BAD_CALL); the desktop's own tools stay as they are.
_CHAT_EAGER_INPUT_TOOLS = _EAGER_INPUT_TOOLS | {"edit_artifact", "write_file", "create_document"}


def _openai_tools_to_anthropic(tools):
    out = []
    for t in tools or []:
        fn = t.get("function") or t
        out.append({
            "name": fn.get("name"),
            "description": fn.get("description") or "",
            "input_schema": fn.get("parameters") or {"type": "object", "properties": {}},
        })
    return out


def _openai_tool_choice_to_anthropic(tool_choice):
    if not tool_choice or tool_choice == "auto":
        return None   # Anthropic defaults to auto — no need to set explicitly
    if tool_choice == "required":
        return {"type": "any"}
    if tool_choice == "none":
        return {"type": "none"}
    if isinstance(tool_choice, dict):
        fn = (tool_choice.get("function") or {}).get("name")
        if fn:
            return {"type": "tool", "name": fn}
    return None


def _picture_format(b64: str) -> str:
    """The media type a picture really has, by its first bytes: one of the four Claude reads, or ""."""
    try:
        head = base64.b64decode("".join(b64[:64].split())[:32])
    except Exception:
        return ""
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    return "image/webp" if head[:4] == b"RIFF" and head[8:12] == b"WEBP" else ""


def _claude_picture(media: str, data: str) -> dict:
    """One picture the way Claude takes it: labelled as what it really is (a WebP saved as .jpg is refused under that
    name), or, in a format it can't read (SVG, BMP, HEIC), a line that says so. Refused, it fails this message and every
    one after it, because it stays in the conversation (37 requests of 6 people, October and November 2026)."""
    real = _picture_format(data)
    if real:
        return {"type": "image", "source": {"type": "base64", "media_type": real, "data": data}}
    return {"type": "text", "text": f"[A picture was attached here in a format you can't see ({media or 'unknown'}). If it "
                                    "matters, say so and ask for it as PNG or JPEG.]"}


_FILE_AT_RE = re.compile(r"messages\.(\d+)\.content\.(\d+)(?:\.tool_result)?(?:\.content\.(\d+))?")
_FILE_GONE = {"type": "text", "text": "[A picture or PDF that was here is left out: it is too large, damaged or locked, so "
                                      "you can't see it. If it matters, say so and ask for another copy.]"}


def _without_refused_file(msgs: list, said: str) -> list | None:
    """The same messages without the picture or PDF Claude refused in its 400 (too large, damaged, password-protected), a
    line in its place; None when the refusal isn't about one. It stays in the conversation, so without this every later
    message is refused the same way. With more than 20 pictures Claude wants all of them small: the newest 20 stay."""
    low = said.lower()
    kinds = (["image"] if "image" in low else []) + (["document"] if "pdf" in low or "document" in low else [])
    if not kinds:
        return None
    spots = []                                   # (message, block, block inside a tool result | None), oldest first
    for i, m in enumerate(msgs):
        for j, b in enumerate(m["content"] if isinstance(m.get("content"), list) else []):
            inside = b.get("content") if isinstance(b, dict) and b.get("type") == "tool_result" else None
            spots += [(i, j, k) for k, x in (enumerate(inside) if isinstance(inside, list) else [(None, b)])
                      if isinstance(x, dict) and x.get("type") in kinds]
    at = _FILE_AT_RE.search(said)
    named = (int(at[1]), int(at[2]), int(at[3]) if at[3] else None) if at else None
    gone = (spots[:-20] if "many-image" in low else []) or ([named] if named in spots else spots)
    out = list(msgs)
    for i, j, k in gone:
        c = list(out[i]["content"])
        c[j] = _FILE_GONE if k is None else dict(c[j], content=[_FILE_GONE if n == k else x for n, x in enumerate(c[j]["content"])])
        out[i] = dict(out[i], content=c)
    return out if gone else None


def _openai_part_to_anthropic(part):
    """One OpenAI content part -> one Anthropic content block (None = drop).

    Real incident (2026-10-14, Claude Haiku 5.5): a browser screenshot reached
    Anthropic as OpenAI's {"type": "image_url"} and every call failed with
    "Input tag 'image_url' ... does not match any of the expected tags". Before
    Kryex learned the model takes images it sent a text placeholder instead, so
    the agent said it couldn't see the screenshot. Images and PDFs are now
    translated into Anthropic's own blocks."""
    if isinstance(part, str):
        return {"type": "text", "text": part} if part else None
    if not isinstance(part, dict):
        return None
    t = part.get("type")
    if t == "text":
        txt = part.get("text") or ""
        return {"type": "text", "text": txt} if txt else None
    if t == "image_url":
        url = (part.get("image_url") or {}).get("url") if isinstance(part.get("image_url"), dict) else part.get("image_url")
        if not isinstance(url, str) or not url:
            return None
        if url.startswith("data:") and ";base64," in url:
            return _claude_picture(*url[5:].split(";base64,", 1))
        if url.startswith("http://") or url.startswith("https://"):
            return {"type": "image", "source": {"type": "url", "url": url}}
        return None
    if t == "file":
        f = part.get("file") or {}
        data = f.get("file_data") or ""
        if isinstance(data, str) and data.startswith("data:") and ";base64," in data:
            media, b64 = data[5:].split(";base64,", 1)
            block = {"type": "document", "source": {"type": "base64", "media_type": media or "application/pdf", "data": b64}}
            if f.get("filename"):
                block["title"] = str(f["filename"])[:200]
            return block
        return None
    src = part.get("source")
    if t == "image" and isinstance(src, dict) and src.get("type") == "base64" and isinstance(src.get("data"), str):
        pic = _claude_picture(str(src.get("media_type") or ""), src["data"])
        return part if (pic.get("source") or {}).get("media_type") == src.get("media_type") else pic
    if t in ("image", "document", "tool_result", "tool_use"):
        return part                              # already Anthropic-shaped
    return None


def _openai_content_to_anthropic(content):
    """A message's content (string or list of OpenAI parts) -> Anthropic content."""
    if content is None or isinstance(content, str):
        return content or ""
    if isinstance(content, list):
        blocks = [b for b in (_openai_part_to_anthropic(p) for p in content) if b]
        return blocks or ""
    return json.dumps(content)


def _openai_messages_to_anthropic(messages):
    """Translate an OpenAI-format message list (system/user/assistant/tool,
    assistant.tool_calls, tool.tool_call_id) into Anthropic's Messages format
    (system string + user/assistant turns with tool_use/tool_result content
    blocks). A `tool` message becomes a tool_result block folded into the
    PRECEDING user turn if one is already open for that purpose (Anthropic
    requires tool_results to ride along with — not as a separate turn from —
    other user content), otherwise a new user turn is started."""
    msgs, system = [], []
    for m in messages or []:
        role = m.get("role")
        content = m.get("content")
        if role == "system":
            system.append(content if isinstance(content, str) else json.dumps(content))
            continue
        if role == "tool":
            tc = content if isinstance(content, str) else _openai_content_to_anthropic(content)
            block = {
                "type": "tool_result",
                "tool_use_id": m.get("tool_call_id") or "",
                "content": "" if tc is None or (isinstance(tc, str) and not tc.strip()) else tc,    # blank text is refused
            }
            if msgs and msgs[-1]["role"] == "user" and msgs[-1].get("_tool_result_turn"):
                msgs[-1]["content"].append(block)
            else:
                msgs.append({"role": "user", "content": [block], "_tool_result_turn": True})
            continue
        if role == "assistant":
            blocks = []
            if content and not (isinstance(content, str) and not content.strip()):
                blocks.append({"type": "text", "text": content if isinstance(content, str) else json.dumps(content)})
            for tc in m.get("tool_calls") or []:
                fn = tc.get("function") or {}
                try:
                    args = json.loads(fn.get("arguments") or "{}")
                except Exception:
                    args = {}
                blocks.append({
                    "type": "tool_use",
                    "id": tc.get("id") or "",
                    # Claude refuses other characters here too, and models of other makers invent names ("functions.search")
                    "name": re.sub(r"[^a-zA-Z0-9_-]", "_", str(fn.get("name") or "tool"))[:128],
                    "input": args if isinstance(args, dict) else {},      # some models write [] or null; Claude wants an object
                })
            msgs.append({"role": "assistant", "content": blocks or [{"type": "text", "text": ""}]})
            continue
        # Plain user turn (text, images, PDFs) in Anthropic's own blocks. A user
        # turn right after another (e.g. the screenshot that follows a tool
        # result) is merged into it: tool results and the image they announce
        # belong to the same turn.
        conv = _openai_content_to_anthropic(content)
        if msgs and msgs[-1]["role"] == "user":
            prev = msgs[-1]["content"]
            prev_blocks = prev if isinstance(prev, list) else ([{"type": "text", "text": prev}] if prev else [])
            new_blocks = conv if isinstance(conv, list) else ([{"type": "text", "text": conv}] if conv else [])
            msgs[-1]["content"] = prev_blocks + new_blocks
            continue
        msgs.append({"role": "user", "content": conv})
    # Strip the internal marker before handing off to the upstream call.
    for m in msgs:
        m.pop("_tool_result_turn", None)
    return msgs, system


# ── Anthropic-style upstream: OpenAI <-> Messages translation ────────────────
# ── Prompt caching for Anthropic-style upstreams (Claude on Azure AI Foundry, or Anthropic's own API) ──────────────
# An agent re-sends its whole growing prompt (system, tools, every earlier turn) on every call. Without cache breakpoints
# each call pays full price for all of it AND counts all of it against the provider's "uncached input tokens per minute"
# limit (a real run was stopped by exactly that: 150,000 uncached tokens per minute, ~58k per call). Measured against the
# production Opus 4.5 deployment: the same 16,012-token request twice without breakpoints = 16,012 fresh tokens each time;
# with them = 15,697 written once, then 15,697 READ from cache and 327 fresh; over a 4-turn tool conversation only 1-3 fresh
# input tokens per turn plus what the turn added. Cache reads cost a tenth of a fresh token.
# Three breakpoints (the limit is four): end of the tools, end of the system prompt, end of the last message. The provider
# looks back over the earlier blocks by itself, so each turn finds the previous turn's entry.
# Safety: `KRYEX_ANTHROPIC_CACHE=0` turns it off; and if an upstream rejects the request BECAUSE of cache_control the call is
# repeated once without it, so an upstream that does not support it degrades to exactly the old behaviour.
ANTHROPIC_PROMPT_CACHE = os.environ.get("KRYEX_ANTHROPIC_CACHE", "1") != "0"
_CACHE_MARK = {"type": "ephemeral"}
# Lifetime of the STABLE prefix (tools + system prompt) on Anthropic's own API. The default 5 minutes is refreshed on every
# hit, but an agent session routinely pauses longer than that (the user reads a diff, answers an approval, goes for tea),
# and every pause then re-writes the whole ~20k-token prefix at 1.25x. A 1-hour write costs 2x once and survives those
# pauses. The moving tail (the last message) stays on the cheaper 5-minute TTL: it changes every call anyway. Anthropic
# requires longer-TTL breakpoints before shorter ones, which tools -> system -> messages already satisfies.
# KRYEX_ANTHROPIC_PREFIX_TTL=5m restores the old behaviour without a release.
ANTHROPIC_PREFIX_TTL = (os.environ.get("KRYEX_ANTHROPIC_PREFIX_TTL", "1h") or "").strip().lower()
# Lifetime of the conversation itself (the last-message breakpoint). On 5 minutes, any pause longer than that (seen live
# 2026-10-14: 7 minutes idle on Sonnet) re-wrote the WHOLE conversation, 90k-270k tokens, at 1.25x. On 1 hour, only the
# few hundred tokens each call adds pay the 2x rate. Used only together with the 1-hour prefix (Anthropic requires
# longer lifetimes first). KRYEX_ANTHROPIC_TAIL_TTL=5m restores the old behaviour without a release.
ANTHROPIC_TAIL_TTL = (os.environ.get("KRYEX_ANTHROPIC_TAIL_TTL", "1h") or "").strip().lower()


def _with_prompt_cache(up: dict, prefix_ttl: str | None = None, tail_ttl: str | None = None) -> dict:
    """A copy of an Anthropic Messages request with cache breakpoints added. The input is never modified.
    prefix_ttl ("1h") applies to the tools and system breakpoints; tail_ttl ("1h") to the last-message breakpoint, and
    only when the prefix is also 1h (a longer lifetime may never follow a shorter one). None = default 5 minutes.
    tail_ttl "off": no last-message breakpoint at all -- for one-off requests (compression, titles) whose conversation
    part is never sent again, so writing it to the cache (1.25x-2x) would be paid and never read."""
    out = dict(up)
    no_tail = tail_ttl == "off"
    long_prefix = bool(prefix_ttl and prefix_ttl != "5m")
    pmark = dict(_CACHE_MARK, ttl=prefix_ttl) if long_prefix else dict(_CACHE_MARK)
    tmark = dict(_CACHE_MARK, ttl=tail_ttl) if (long_prefix and tail_ttl == prefix_ttl) else dict(_CACHE_MARK)
    tools = out.get("tools")
    if isinstance(tools, list) and tools and isinstance(tools[-1], dict):
        tools = list(tools)
        tools[-1] = dict(tools[-1], cache_control=dict(pmark))
        out["tools"] = tools
    system = out.get("system")
    if isinstance(system, str) and system.strip():
        out["system"] = [{"type": "text", "text": system, "cache_control": dict(pmark)}]
    elif isinstance(system, list) and system and isinstance(system[-1], dict) and system[-1].get("type") == "text" and system[-1].get("text"):
        system = list(system)
        system[-1] = dict(system[-1], cache_control=dict(pmark))
        out["system"] = system
    msgs = out.get("messages")
    if not no_tail and isinstance(msgs, list) and msgs and isinstance(msgs[-1], dict):
        last = dict(msgs[-1])
        content = last.get("content")
        if isinstance(content, str):
            if content.strip():
                last["content"] = [{"type": "text", "text": content, "cache_control": dict(tmark)}]
        elif isinstance(content, list) and content:
            blocks = list(content)
            # the last block that may carry a breakpoint (not an empty text block, not a thinking block)
            for i in range(len(blocks) - 1, -1, -1):
                b = blocks[i]
                if not isinstance(b, dict) or b.get("type") in ("thinking", "redacted_thinking"):
                    continue
                if b.get("type") == "text" and not (b.get("text") or "").strip():
                    continue
                blocks[i] = dict(b, cache_control=dict(tmark))
                break
            last["content"] = blocks
        msgs = list(msgs)
        msgs[-1] = last
        out["messages"] = msgs
    return out


def _anthropic_usage(u: dict):
    """(total prompt tokens, output tokens, cached prompt tokens) from an Anthropic usage block. `input_tokens` there is only
    the FRESH part; the cached read and the cache write are reported separately, so all three are added to get the real
    prompt size (what quotas, the context meter and the desktop's window calibration all need)."""
    u = u or {}
    fresh = int(u.get("input_tokens") or 0)
    read = int(u.get("cache_read_input_tokens") or 0)
    wrote = int(u.get("cache_creation_input_tokens") or 0)
    return fresh + read + wrote, int(u.get("output_tokens") or 0), read


def _anthropic_cache_write(u: dict) -> int:
    """Tokens WRITTEN to the cache in this call (1.25x base price at 5 minutes, 2x at 1 hour): needed to know real spend."""
    u = u or {}
    return int(u.get("cache_creation_input_tokens") or 0)


def _anthropic_cache_write_1h(u: dict):
    """Of the cache writes, how many were 1-hour writes (billed at 2x, the rest are 5-minute writes at 1.25x).
    None when the upstream doesn't break writes down, so the split is never guessed."""
    cc = (u or {}).get("cache_creation")
    if not isinstance(cc, dict):
        return None
    try:
        return int(cc.get("ephemeral_1h_input_tokens") or 0)
    except (TypeError, ValueError):
        return None


def _log_anthropic_cache(model_key: str, total: int, cached: int, wrote: int, out_tokens: int) -> None:
    """One line per Claude call so cache behaviour can be checked from the server log (grep "anthropic-cache:")."""
    try:
        fresh = max(0, total - cached - wrote)
        hit = (100.0 * cached / total) if total else 0.0
        log.info("anthropic-cache: model=%s prompt=%d read=%d written=%d fresh=%d hit=%.0f%% out=%d",
                 model_key, total, cached, wrote, fresh, hit, out_tokens)
    except Exception:
        pass


# The model declined (Anthropic stop_reason "refusal", Gemini's safety stops). Sent as the reply's text with
# finish_reason "content_filter", so a client that only reads text still sees what happened instead of nothing.
_REFUSAL_TEXT = "The model declined this request."

# Gemini finishReason values that mean "blocked by a safety / policy filter".
_GEMINI_REFUSAL_FINISH = frozenset({"SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII", "IMAGE_SAFETY"})


def _refusal_detail(stop_details) -> dict:
    """Anthropic's stop_details (category: cyber, bio, ...; may be null) as kryex_refusal for the app."""
    sd = stop_details if isinstance(stop_details, dict) else {}
    return {"category": sd.get("category") or None, "explanation": sd.get("explanation") or None}


def _log_refusal(model_key: str, detail: dict, out_tokens: int) -> None:
    """One line per declined call (grep "model-declined:")."""
    try:
        log.info("model-declined: model=%s category=%s out=%d", model_key,
                 (detail or {}).get("category") or "-", int(out_tokens or 0))
    except Exception:
        pass


_RETRYABLE_STATUS = (429, 500, 502, 503, 504, 529)   # rate limited / overloaded / a passing failure on their side
_MAX_UPSTREAM_RETRIES = 2


def _post_with_backoff(url, headers, payload, stream):
    """POST to the upstream, retrying 429/529 and a 5xx up to twice with the server's retry-after (capped at 8s).
    Everything else is returned as-is; a request that never got an answer raises like a plain requests.post."""
    for attempt in range(_MAX_UPSTREAM_RETRIES + 1):
        r = requests.post(url, headers=headers, json=payload, stream=stream, timeout=_UPSTREAM_TIMEOUT, allow_redirects=False)
        if r.status_code not in _RETRYABLE_STATUS or attempt == _MAX_UPSTREAM_RETRIES:
            return r
        if r.status_code == 429 and _is_capacity_refusal(429, (r.text or "").lower()):
            return r                          # Kryex's monthly spend cap: a 429 too, but it stays until the cap moves
        try:
            wait = float((getattr(r, "headers", None) or {}).get("retry-after") or 0)
        except (TypeError, ValueError):
            wait = 0.0
        wait = min(8.0, max(1.0, wait or (2.0 * (attempt + 1))))
        try:
            r.close()
        except Exception:
            pass
        time.sleep(wait)
    return r


# The most each of Kryex's two Claude models can write in one reply (Anthropic's models page, read 2026-12-26). A higher
# max_tokens costs nothing by itself, and doesn't count against the rate limits. Haiku 4.5 is for people's own keys: it has
# no effort levels, so the effort table doesn't know it.
_CLAUDE_MAX_OUT = {"claude-haiku-5-5": 128000, "claude-sonnet-5-5": 128000,
                   "claude-haiku-4-5": 64000, "claude-haiku-4-5-20251001": 64000}


# Refused with a 400 on Claude 5.5 unless it is the default (Haiku 4.5 still takes one): left out, the reply just comes.
_NO_TEMPERATURE = ("claude-haiku-5-5", "claude-sonnet-5-5")


def _claude_max_out(upstream_model: str) -> int:
    """How much a Claude model may write when the caller names no max_tokens (Kryex Chat never does; Anthropic's API needs
    one): the model's own limit. It was 4,096 for everyone until 2026-12-26, thinking included: a long page or file was cut
    off in the middle, lost, and written again and again until the person's free usage was gone. Only what is really
    written is paid for. A Claude too old for the effort table keeps 4,096, the most it takes."""
    return _CLAUDE_MAX_OUT.get(upstream_model) or int((_effort.anthropic_spec(upstream_model) or {}).get("max_out") or 4096)


def _proxy_anthropic(body, base_url, upstream_model, api_key, api_version,
                     user_id, model_key, t0, quota_info=None, extra_headers=None, breakdown=None,
                     effort=None, show_thinking=False, call_kind=""):
    msgs, system = _openai_messages_to_anthropic(body.get("messages"))
    # Checked in Anthropic's own terms after the translation (app/tool_history.py): every tool_use answered in the
    # next message, results first in it, never a conversation that starts with a tool result, no empty text blocks.
    msgs = _tool_history.repair_anthropic(msgs, f"anthropic {model_key}")
    if not msgs or msgs[-1]["role"] == "assistant":
        # Claude answers a person: it refuses a request with no message at all, and (since 4.6) one that ends on its own turn.
        msgs = msgs + [{"role": "user", "content": [{"type": "text", "text": "[Continue.]"}]}]
    # An app still sized for another model (one that was switched off) may ask for more than this one writes: refused as is.
    most = _claude_max_out(upstream_model)
    asked = int(body.get("max_tokens") or most)
    up = {"model": upstream_model,
          "max_tokens": min(asked, most) if upstream_model in _CLAUDE_MAX_OUT else asked,
          "messages": msgs,
          "stream": bool(body.get("stream"))}
    if any(s.strip() for s in system):
        up["system"] = "\n".join(system)
    if body.get("temperature") is not None and upstream_model not in _NO_TEMPERATURE:
        up["temperature"] = body["temperature"]
    if body.get("tools"):
        up["tools"] = _openai_tools_to_anthropic(body["tools"])
        # Kryex Artifacts stream into the desktop pane as they are written.
        # Without eager_input_streaming Anthropic buffers a tool's large
        # string parameter (the page's whole HTML) until it is complete, so
        # the page only appeared at the end. Documented as stable on the
        # Claude API, Google Cloud and Microsoft Foundry; other Anthropic-
        # compatible upstreams keep standard buffered streaming.
        _bu = (base_url or "").lower()
        if up["stream"] and ("anthropic.com" in _bu or ".azure." in _bu or "aiplatform.googleapis.com" in _bu):
            eager = _CHAT_EAGER_INPUT_TOOLS if (breakdown or {}).get("from_chat") else _EAGER_INPUT_TOOLS
            up["tools"] = [dict(t, eager_input_streaming=True) if t.get("name") in eager else t for t in up["tools"]]
        choice = _openai_tool_choice_to_anthropic(body.get("tool_choice"))
        if choice:
            up["tool_choice"] = choice
    plain_up = up                             # what goes up if the effort fields are refused
    if effort and effort["fields"]:
        # thinking / output_config. Thinking on Claude 4.7+ and 5.x rejects a non-default
        # temperature, so none is sent alongside an effort field.
        up = dict(up, **effort["fields"])
        up.pop("temperature", None)
    # Readable thinking (effort_caps.anthropic_thinking_display): only for a streamed call from an
    # app that shows it; display changes what comes back, not what the model does or costs.
    no_display_up = up
    if show_thinking and up["stream"]:
        _disp = _effort.anthropic_thinking_display(upstream_model, _effort.anthropic_spec(upstream_model),
                                                   (effort or {}).get("applied") or "", up.get("thinking"))
        if _disp:
            up = dict(up, **_disp)
            up.pop("temperature", None)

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
    headers.update(extra_headers or {})      # custom headers (APIM, corporate gateways)

    # The 1-hour prefix only on Anthropic's own API (Azure/Bedrock deployments keep the default until verified there).
    prefix_ttl = ANTHROPIC_PREFIX_TTL if ("anthropic.com" in url and ANTHROPIC_PREFIX_TTL == "1h") else None
    # Kryex Code's one-off background calls (compression, titles, suggestions: kryex_call "side") are never continued,
    # so their conversation part is not cached: a compression request carries the whole conversation, and writing it at
    # the 1h rate (2x) was paid on every compression and never read. Tools and system keep their breakpoints.
    tail_ttl = "off" if (call_kind or str(body.get("kryex_call") or "")) == "side" else ANTHROPIC_TAIL_TTL

    def send(up):
        payload = _with_prompt_cache(up, prefix_ttl, tail_ttl) if ANTHROPIC_PROMPT_CACHE else up
        r = _post_with_backoff(url, headers, payload, up["stream"])
        if r.status_code == 400 and payload is not up and prefix_ttl and "ttl" in (r.text or "").lower():
            # The longer lifetime is refused: keep caching, default lifetime.
            payload = _with_prompt_cache(up)
            r = _post_with_backoff(url, headers, payload, up["stream"])
        if r.status_code == 400 and payload is not up and "cache" in (r.text or "").lower():
            # This upstream refuses cache breakpoints: send the plain request, exactly as before caching existed.
            r = _post_with_backoff(url, headers, up, up["stream"])
        return r

    try:
        r = send(up)
        if _effort_refused(effort, r):
            # The model refused the effort fields: once more without them (and with the
            # caller's temperature back), and remember not to send that level again.
            _note_effort_refused(effort, r)
            up = plain_up
            r = send(up)
        if r.status_code == 400 and up is not no_display_up and up is not plain_up and "display" in (r.text or "").lower():
            # This upstream doesn't take display: the same request without it (thinking just isn't shown).
            up = no_display_up
            r = send(up)
        for _ in range(4):                       # a picture or PDF it can't take: the reply goes on without it
            kept = _without_refused_file(up["messages"], r.text or "") if r.status_code == 400 else None
            if not kept:
                break
            log.warning("anthropic: %s refused a picture or PDF, sent again without it: %s", model_key, (r.text or "")[:200])
            up = dict(up, messages=kept)
            r = send(up)
    except requests.RequestException as e:
        _upstream_failed(user_id, model_key, t0, breakdown, 0, f"unreachable: {e.__class__.__name__}: {e}")
        raise HTTPException(502, f"Upstream unreachable: {e.__class__.__name__}")
    if r.status_code != 200:
        _upstream_failed(user_id, model_key, t0, breakdown, r.status_code, r.text or "")
        raise _upstream_error(r, model_key)

    created = int(datetime.now(timezone.utc).timestamp())
    rid = f"chatcmpl-kryex-{created}"

    # Anthropic's stop_reason -> OpenAI's finish_reason. "tool_use" is the
    # one that mattered: hardcoding "stop" here (the old behavior) told the
    # client the turn was simply over, even when the model was actually
    # trying to call a tool — the client had no signal to go look for one.
    # "refusal" (the model or its safety classifiers declined: HTTP 200, often zero output tokens)
    # is OpenAI's "content_filter". Mapping it to "stop" made a decline look like an empty reply,
    # which the desktop retried three times, resending the whole prompt each time (2026-11-18).
    _FINISH_MAP = {"tool_use": "tool_calls", "max_tokens": "length", "model_context_window_exceeded": "length",
                  "end_turn": "stop", "stop_sequence": "stop", "refusal": "content_filter"}

    if not up["stream"]:
        data = r.json()
        refused = data.get("stop_reason") == "refusal"
        if data.get("stop_reason") not in _FINISH_MAP:
            log.warning("anthropic-stop: model=%s unmapped stop_reason=%r (sent as stop)", model_key, data.get("stop_reason"))
        text = "".join(b.get("text", "") for b in data.get("content", [])
                       if b.get("type") == "text")
        tool_calls = [{
            "id": b.get("id") or "", "type": "function",
            "function": {"name": b.get("name") or "", "arguments": json.dumps(b.get("input") or {})},
        } for b in data.get("content", []) if b.get("type") == "tool_use"]
        if refused:
            # The declined partial is discarded (never a tool call to run); the reply says what happened.
            text, tool_calls = _REFUSAL_TEXT, []
        tin, tout, cached = _anthropic_usage(data.get("usage"))
        wrote = _anthropic_cache_write(data.get("usage"))
        _record(user_id, model_key, tin, tout, t0, bd=breakdown, cached=cached, cache_write=wrote,
                cache_write_1h=_anthropic_cache_write_1h(data.get("usage")))
        _log_anthropic_cache(model_key, tin, cached, wrote, tout)
        message = {"role": "assistant", "content": text}
        if tool_calls:
            message["tool_calls"] = tool_calls
        out = {"id": rid, "object": "chat.completion", "created": created,
                "model": model_key,
                "choices": [{"index": 0,
                             "finish_reason": _FINISH_MAP.get(data.get("stop_reason"), "stop"),
                             "message": message}],
                "usage": {"prompt_tokens": tin, "completion_tokens": tout,
                          "total_tokens": tin + tout,
                          "prompt_tokens_details": {"cached_tokens": cached}}}
        if _is_own_key(model_key):
            _w1 = _anthropic_cache_write_1h(data.get("usage"))
            out["usage"]["prompt_tokens_details"].update({"cache_write_tokens": int(wrote or 0),
                                                          "cache_write_1h_tokens": int(_w1 or 0)})
            out["usage"].update(_own_usage_extra(breakdown, model_key, upstream_model, base_url, out["usage"]))
        if refused:
            out["kryex_refusal"] = _refusal_detail(data.get("stop_details"))
            _log_refusal(model_key, out["kryex_refusal"], tout)
        if quota_info:
            out["kryex_quota"] = _quota_out(quota_info, None, model_key, tin, tout, cached, wrote,
                                            _anthropic_cache_write_1h(data.get("usage")))
        if effort:
            out["kryex_effort"] = effort["report"]
        return out

    def chunk(delta, finish=None, extra=None):
        return ("data: " + json.dumps(
            {"id": rid, "object": "chat.completion.chunk", "created": created,
             "model": model_key,
             "choices": [{"index": 0, "delta": delta, "finish_reason": finish}], **(extra or {})}
        ) + "\n\n").encode()

    def events():
        """Anthropic's events, one dict each. It answers 200 first and may still fail: an "error" event (overloaded), a
        dropped line, or a stream that simply ends early. Before the reply has begun nobody has seen anything, so the same
        request is sent again, at most twice; once it has begun the error ends the reply, as the last event."""
        nonlocal r
        tries, begun = 0, False
        while True:
            err, whole = None, False
            try:
                r.encoding = "utf-8"        # SSE is UTF-8 by definition; some hosts leave the charset off and
                for line in r.iter_lines(decode_unicode=True):   # requests would read them as Latin-1 (garbled Hindi, –)
                    if not line or not line.startswith("data:"):
                        continue
                    try:
                        ev = json.loads(line[5:].strip())
                    except Exception:
                        continue
                    if not isinstance(ev, dict):
                        continue
                    if ev.get("type") == "error":
                        err = ev.get("error") if isinstance(ev.get("error"), dict) else {"message": str(ev.get("error"))}
                        break
                    begun = begun or ev.get("type") in ("content_block_start", "content_block_delta")
                    # The stop reason comes after the last word: the whole reply is here, and a line that drops now is no
                    # failure.
                    whole = whole or ev.get("type") == "message_stop" or bool(
                        ev.get("type") == "message_delta" and (ev.get("delta") or {}).get("stop_reason"))
                    yield ev
                    if ev.get("type") == "message_stop":
                        return
            except requests.RequestException as e:
                err = {"type": "connection_lost", "message": f"{e.__class__.__name__}: {e}"}
            if whole:
                return
            err = err or {"type": "connection_lost", "message": "the stream ended before the reply did"}
            again = None
            if not begun and tries < _MAX_UPSTREAM_RETRIES:
                tries += 1
                try:
                    r.close()
                    time.sleep(2.0 * tries)
                    again = send(up)
                except requests.RequestException:
                    again = None
            if again is None or again.status_code != 200:
                yield {"type": "error", "error": err}
                return
            log.warning("anthropic-stream: model=%s failed before its reply began (%s), sent again (%d)", model_key,
                     str(err.get("type") or "error")[:60], tries)
            r = again

    def pump():
        broke = None                      # the provider's own error in the middle of the reply (events() above)
        tin = tout = cached = wrote = 0
        stop_details = None
        text_seen = False                 # visible answer text streamed (not thinking / tool input)
        out_chars = 0                     # answer + thinking + tool input seen so far (for an estimate if cut off)
        wrote_1h = None
        stop_reason = "end_turn"
        # index (Anthropic's content-block index) -> {"tool_call_index": N}.
        # Anthropic emits potentially several content blocks (text and/or
        # multiple tool_use calls) per turn, each with its own index in
        # content_block_start/delta/stop — OpenAI's tool_calls array is
        # ALSO index-addressed, so this just remaps one index space to the
        # other as blocks open, rather than assuming a single tool call.
        block_kind = {}
        next_tool_idx = [0]
        # While Claude thinks, the upstream sends only pings and thinking deltas, neither of
        # which the client sees; the desktop gives up after 75s of silence. An SSE comment
        # every ~10s keeps the stream visibly alive (clients skip lines not starting "data:").
        last_keepalive = time.time()
        try:
            yield chunk({"role": "assistant"})
            for ev in events():
                et = ev.get("type")
                if et == "error":
                    broke = ev.get("error") or {}
                    break
                _d = ev.get("delta") or {}
                if et == "content_block_delta" and isinstance(_d, dict):
                    out_chars += len(str(_d.get("text") or _d.get("thinking") or _d.get("partial_json") or ""))
                if (show_thinking and et == "content_block_delta" and _d.get("type") == "thinking_delta"
                        and _d.get("thinking")):
                    # Readable thinking for an app that shows it, in order with the reply.
                    last_keepalive = time.time()
                    yield chunk({"reasoning_content": _d["thinking"]})
                    continue
                if et == "ping" or (et == "content_block_delta"
                                    and _d.get("type") in ("thinking_delta", "signature_delta")):
                    if time.time() - last_keepalive >= _KEEPALIVE_EVERY:
                        last_keepalive = time.time()
                        yield _KEEPALIVE
                    continue
                if et == "content_block_start":
                    idx = ev.get("index")
                    cb = ev.get("content_block") or {}
                    if cb.get("type") == "tool_use":
                        tool_idx = next_tool_idx[0]
                        next_tool_idx[0] += 1
                        block_kind[idx] = tool_idx
                        yield chunk({"tool_calls": [{
                            "index": tool_idx, "id": cb.get("id") or "",
                            "type": "function",
                            "function": {"name": cb.get("name") or "", "arguments": ""},
                        }]})
                elif et == "content_block_delta":
                    idx = ev.get("index")
                    delta = ev.get("delta") or {}
                    if delta.get("type") == "input_json_delta" and idx in block_kind:
                        yield chunk({"tool_calls": [{
                            "index": block_kind[idx],
                            "function": {"arguments": delta.get("partial_json") or ""},
                        }]})
                    else:
                        txt = delta.get("text") or ""
                        if txt:
                            text_seen = True
                            yield chunk({"content": txt})
                elif et == "message_start":
                    _mu = (ev.get("message") or {}).get("usage")
                    tin, _o, cached = _anthropic_usage(_mu)
                    wrote = _anthropic_cache_write(_mu)
                    wrote_1h = _anthropic_cache_write_1h(_mu)
                elif et == "message_delta":
                    _du = ev.get("usage") or {}
                    tout = int(_du.get("output_tokens") or tout)
                    if _du.get("input_tokens") is not None or _du.get("cache_read_input_tokens") is not None:
                        _t2, _o2, _c2 = _anthropic_usage(_du)        # the final, cumulative numbers, when the upstream sends them
                        if _t2:
                            tin, cached = _t2, _c2
                            wrote = _anthropic_cache_write(_du) or wrote
                            _w1 = _anthropic_cache_write_1h(_du)
                            if _w1 is not None and (_w1 or wrote_1h is None):
                                wrote_1h = _w1
                    sr = (ev.get("delta") or {}).get("stop_reason")
                    if sr:
                        stop_reason = sr
                    if isinstance((ev.get("delta") or {}).get("stop_details"), dict):
                        stop_details = ev["delta"]["stop_details"]
            if stop_reason not in _FINISH_MAP:
                log.warning("anthropic-stop: model=%s unmapped stop_reason=%r (sent as stop)", model_key, stop_reason)
            if broke is not None:
                # Not a finished reply. "length" is how every app already reads one that was cut off: a file half written
                # is never saved, the model is asked to send it again. With nothing written at all, "stop": an empty
                # reply, which the apps ask again. kryex_cut tells Chat it was the provider, not the length.
                yield chunk({}, finish="length" if out_chars or next_tool_idx[0] else "stop",
                            extra={"kryex_cut": "provider"})
            elif stop_reason == "refusal":
                # Text already streamed can't be taken back; the reply ends by saying it was declined,
                # and content_filter tells the client not to run any tool call that started streaming.
                _ref = _refusal_detail(stop_details)
                _log_refusal(model_key, _ref, tout)
                yield chunk({"content": ("\n\n" if text_seen else "") + _REFUSAL_TEXT})
                yield chunk({}, finish="content_filter", extra={"kryex_refusal": _ref})
            else:
                yield chunk({}, finish=_FINISH_MAP.get(stop_reason, "stop"))
            if (body.get("stream_options") or {}).get("include_usage"):
                _own = _is_own_key(model_key)
                _x = _own_usage_extra(breakdown, model_key, upstream_model, base_url, {
                    "prompt_tokens": tin, "completion_tokens": tout,
                    "prompt_tokens_details": {"cached_tokens": cached or 0, "cache_write_tokens": wrote or 0,
                                              "cache_write_1h_tokens": wrote_1h or 0}}) if _own else {}
                yield _usage_chunk(rid, created, model_key, tin, tout, cached,
                                   **({"cache_write": wrote, "cache_write_1h": wrote_1h} if _own else {}), extra=_x)
            if quota_info:
                spent = (tin, tout, cached, wrote, wrote_1h) if broke is None else ()      # broke: nothing charged, see below
                yield ("data: " + json.dumps({"kryex_quota": _quota_out(quota_info, None, model_key, *spent)}) + "\n\n").encode()
            if effort:
                yield _effort_event(effort)
            yield b"data: [DONE]\n\n"
        finally:
            # Cut off before message_delta (the client hung up): the output so far, estimated, instead of nothing.
            if tout == 0 and out_chars:
                tout = max(1, out_chars // 4)
            if tin == 0:
                # Before Anthropic's first event, which carries the exact count: an estimate, what was sent before cached.
                tin = _est_prompt(body)
                cached = min(tin, _est_sent_before(body))
            try:
                r.close()
            except Exception:
                pass
            if broke is not None and not _is_own_key(model_key):
                # Failed on Kryex's side: booked as a failed call, and nothing comes off the person's free usage.
                _upstream_failed(user_id, model_key, t0, breakdown,
                                 529 if "overloaded" in str(broke.get("type")) else 0,
                                 f"in the middle of a reply: {broke.get('type') or 'error'}: {str(broke.get('message') or '')[:300]}")
            else:
                _record(user_id, model_key, tin, tout, t0, bd=breakdown, cached=cached, cache_write=wrote,
                        cache_write_1h=wrote_1h)
                _log_anthropic_cache(model_key, tin, cached, wrote, tout)
    return StreamingResponse(pump(), media_type="text/event-stream")


# ── OpenAI <-> Gemini native translation ─────────────────────────────────────
# Kryex-managed Gemini models used to be dispatched through Google's own
# OpenAI-compatibility endpoint (kind="openai", base_url ending in
# /v1beta/openai) — pure passthrough, same as any other OpenAI-shaped
# upstream. That silently breaks multi-turn tool calling: Gemini 2.5+/3.x
# requires a Google-only `thoughtSignature` on every functionCall part to be
# echoed back on the FOLLOWING turn, and Google's compat layer drops that
# field entirely, producing "Function call is missing a thought_signature in
# functionCall parts." on the 2nd call of any tool-using conversation.
# Confirmed live: the desktop app's own native-Gemini path (used only when a
# user supplies their OWN Gemini API key) already re-attaches thoughtSignature
# by hand — see _call_gemini_native / _claude_messages_to_gemini_contents in
# kryex-desktop's code_agent.py — proving the fix is real and necessary, not
# speculative. This proxy gives Kryex-managed Gemini models the same
# correctness by talking to Gemini's NATIVE generateContent API directly.
#
# This gateway is stateless between HTTP requests (confirmed: no
# session/conversation state stored server-side) so thoughtSignature can't be
# cached here — instead it's smuggled through the OpenAI tool_call `id`
# field, which the wire protocol treats as a fully opaque string the client
# must only echo back verbatim. Encoded on the way out, decoded on the way
# back in on the next request. See _gemini_encode_call_id / _decode.
def _clean_schema_gemini(schema):
    """Gemini's function-parameter schema is stricter than OpenAI/JSON-Schema
    — it rejects additionalProperties/$schema/default/examples keys outright.
    Mirrors code_agent.py's _tool_defs_gemini._clean_schema exactly."""
    if isinstance(schema, dict):
        return {k: _clean_schema_gemini(v) for k, v in schema.items()
                if k not in ("additionalProperties", "$schema", "default", "examples")}
    if isinstance(schema, list):
        return [_clean_schema_gemini(v) for v in schema]
    return schema


def _openai_tools_to_gemini(tools):
    out = []
    for t in tools or []:
        fn = t.get("function") or t
        out.append({
            "name": fn.get("name"),
            "description": fn.get("description") or "",
            "parameters": _clean_schema_gemini(fn.get("parameters") or {"type": "object", "properties": {}}),
        })
    return out


_GEMINI_ID_SEP = "__ts_"

def _gemini_encode_call_id(raw_id, signature):
    if not signature:
        return raw_id
    enc = base64.urlsafe_b64encode(str(signature).encode()).decode().rstrip("=")
    return f"{raw_id}{_GEMINI_ID_SEP}{enc}"


def _gemini_decode_call_id(call_id):
    if not call_id or _GEMINI_ID_SEP not in call_id:
        return call_id, None
    raw_id, enc = call_id.split(_GEMINI_ID_SEP, 1)
    try:
        sig = base64.urlsafe_b64decode(enc + "=" * (-len(enc) % 4)).decode()
    except Exception:
        sig = None
    return raw_id, sig


def _openai_messages_to_gemini(messages):
    """Translate OpenAI-format messages (system/user/assistant, assistant
    .tool_calls, tool.tool_call_id) into Gemini's native `contents` list
    (role user/model, functionCall/functionResponse parts). thoughtSignature
    is recovered from the tool_call id (see module docstring above) and
    re-attached to the functionCall part exactly as Gemini requires."""
    contents, system_parts = [], []
    id_to_name = {}
    for m in messages or []:
        role = m.get("role")
        content = m.get("content")
        if role == "system":
            system_parts.append(content if isinstance(content, str) else json.dumps(content))
            continue
        if role == "tool":
            call_id = m.get("tool_call_id") or ""
            name = id_to_name.get(call_id, "")
            resp = content if isinstance(content, dict) else {"result": content}
            part = {"functionResponse": {"name": name, "response": resp}}
            if contents and contents[-1]["role"] == "user" and contents[-1].get("_tool_turn"):
                contents[-1]["parts"].append(part)
            else:
                contents.append({"role": "user", "parts": [part], "_tool_turn": True})
            continue
        if role == "assistant":
            parts = []
            if content:
                parts.append({"text": content if isinstance(content, str) else json.dumps(content)})
            for tc in m.get("tool_calls") or []:
                fn = tc.get("function") or {}
                try:
                    args = json.loads(fn.get("arguments") or "{}")
                except Exception:
                    args = {}
                # Prefer the client's own extra_content.google.thought_signature
                # (the shape the desktop app's OpenAI-compat client already
                # captures and re-attaches) — fall back to decoding it out of
                # the tool_call id, in case some other client only echoes the
                # id verbatim without preserving extra_content.
                sig = ((tc.get("extra_content") or {}).get("google") or {}).get("thought_signature")
                if not sig:
                    _, sig = _gemini_decode_call_id(tc.get("id") or "")
                id_to_name[tc.get("id") or ""] = fn.get("name") or ""
                part = {"functionCall": {"name": fn.get("name") or "", "args": args}}
                if sig:
                    part["thoughtSignature"] = sig
                parts.append(part)
            contents.append({"role": "model", "parts": parts or [{"text": ""}]})
            continue
        text = content if isinstance(content, str) else json.dumps(content)
        contents.append({"role": "user", "parts": [{"text": text}]})
    for c in contents:
        c.pop("_tool_turn", None)
    return contents, system_parts


def _gemini_native_base(base_url):
    # Tolerate a base_url still pointed at Google's OpenAI-compat suffix
    # (e.g. leftover from before this proxy existed, or a future admin typo)
    # — never let a stale DB value silently break a model that used to work.
    base = (base_url or "https://generativelanguage.googleapis.com").rstrip("/")
    for suf in ("/v1beta/openai", "/openai", "/v1beta"):
        if base.endswith(suf):
            return base[: -len(suf)]
    return base


def _proxy_gemini(body, base_url, upstream_model, api_key, user_id, model_key, t0,
                  quota_info=None, extra_headers=None, breakdown=None, effort=None, show_thinking=False):
    body = _tool_history.repair_body(body, f"gemini {model_key}")   # app/tool_history.py
    contents, system_parts = _openai_messages_to_gemini(body.get("messages"))
    up = {"contents": contents}
    if system_parts:
        up["systemInstruction"] = {"parts": [{"text": "\n".join(system_parts)}]}
    gen_cfg = {}
    if body.get("max_tokens") is not None:
        gen_cfg["maxOutputTokens"] = int(body["max_tokens"])
    if body.get("temperature") is not None:
        gen_cfg["temperature"] = body["temperature"]
    if gen_cfg:
        up["generationConfig"] = gen_cfg
    if body.get("tools"):
        up["tools"] = [{"functionDeclarations": _openai_tools_to_gemini(body["tools"])}]
        choice = body.get("tool_choice")
        if choice == "none":
            up["toolConfig"] = {"functionCallingConfig": {"mode": "NONE"}}
        elif choice == "required":
            up["toolConfig"] = {"functionCallingConfig": {"mode": "ANY"}}
        elif isinstance(choice, dict):
            fn = (choice.get("function") or {}).get("name")
            if fn:
                up["toolConfig"] = {"functionCallingConfig": {"mode": "ANY", "allowedFunctionNames": [fn]}}
    plain_up = up                             # what goes up if the effort fields are refused
    if effort and effort["fields"]:
        # Exactly one of thinkingBudget / thinkingLevel (Gemini rejects both).
        up = dict(up, generationConfig=dict(up.get("generationConfig") or {}, thinkingConfig=effort["fields"]))

    base = _gemini_native_base(base_url)
    stream = bool(body.get("stream"))
    if show_thinking and stream:
        # Thought summaries in the stream, for an app that shows them (effort_caps.gemini_include_thoughts).
        _gc = up.get("generationConfig") or {}
        _tc = _effort.gemini_include_thoughts(upstream_model, _gc.get("thinkingConfig"))
        if _tc.get("includeThoughts"):
            up = dict(up, generationConfig=dict(_gc, thinkingConfig=_tc))
    if stream:
        url = f"{base}/v1beta/models/{upstream_model}:streamGenerateContent?alt=sse"
    else:
        url = f"{base}/v1beta/models/{upstream_model}:generateContent"
    # The key goes in a header, not the URL: a URL ends up in error messages, incident records and staff email.
    extra_headers = {**(extra_headers or {}), "x-goog-api-key": api_key}

    try:
        r = requests.post(url, headers={"Content-Type": "application/json", **(extra_headers or {})}, json=up,
                          stream=stream, timeout=_UPSTREAM_TIMEOUT, allow_redirects=False)
        if _effort_refused(effort, r):
            _note_effort_refused(effort, r)
            r = requests.post(url, headers={"Content-Type": "application/json", **(extra_headers or {})},
                              json=plain_up, stream=stream, timeout=_UPSTREAM_TIMEOUT, allow_redirects=False)
    except requests.RequestException as e:
        _upstream_failed(user_id, model_key, t0, breakdown, 0, f"unreachable: {e.__class__.__name__}: {e}")
        raise HTTPException(502, f"Upstream unreachable: {e.__class__.__name__}")
    if r.status_code != 200:
        _upstream_failed(user_id, model_key, t0, breakdown, r.status_code, r.text or "")
        raise _upstream_error(r, model_key)

    created = int(datetime.now(timezone.utc).timestamp())
    rid = f"chatcmpl-kryex-{created}"

    if not stream:
        data = r.json()
        cand = (data.get("candidates") or [{}])[0]
        parts = ((cand.get("content") or {}).get("parts")) or []
        # Thought summaries ("thought": true) are never part of the reply.
        text = "".join(p.get("text", "") for p in parts if "text" in p and not p.get("thought"))
        tool_calls = []
        for p in parts:
            fc = p.get("functionCall")
            if not fc:
                continue
            raw_id = f"call_{len(tool_calls)}_{int(time.time()*1000)}"
            sig = p.get("thoughtSignature")
            call_id = _gemini_encode_call_id(raw_id, sig)
            entry = {
                "id": call_id, "type": "function",
                "function": {"name": fc.get("name") or "", "arguments": json.dumps(fc.get("args") or {})},
            }
            if sig:
                # The desktop client's OpenAI-compat parser already looks for
                # thoughtSignature at exactly this path (litellm's own
                # convention) — matching it here, not just the id-encoded
                # fallback, is what actually lets the client's existing
                # capture/re-attach code do its job.
                entry["extra_content"] = {"google": {"thought_signature": sig}}
            tool_calls.append(entry)
        um = data.get("usageMetadata") or {}
        # Thinking tokens are billed as output but reported apart from candidatesTokenCount.
        tin = int(um.get("promptTokenCount") or 0)
        tout = int(um.get("candidatesTokenCount") or 0) + int(um.get("thoughtsTokenCount") or 0)
        _record(user_id, model_key, tin, tout, t0, bd=breakdown)
        _block = (cand.get("finishReason") if cand.get("finishReason") in _GEMINI_REFUSAL_FINISH
                  else (data.get("promptFeedback") or {}).get("blockReason"))
        if _block:
            # Blocked by Gemini's safety filters: same shape as an Anthropic refusal (never a tool call to run).
            text, tool_calls = _REFUSAL_TEXT, []
        message = {"role": "assistant", "content": text}
        if tool_calls:
            message["tool_calls"] = tool_calls
        finish = "content_filter" if _block else "tool_calls" if tool_calls else \
                 ("length" if cand.get("finishReason") == "MAX_TOKENS" else "stop")
        out = {"id": rid, "object": "chat.completion", "created": created, "model": model_key,
               "choices": [{"index": 0, "finish_reason": finish, "message": message}],
               "usage": {"prompt_tokens": tin, "completion_tokens": tout, "total_tokens": tin + tout}}
        out["usage"].update(_own_usage_extra(breakdown, model_key, upstream_model, base_url, out["usage"]))
        if _block:
            out["kryex_refusal"] = {"category": None, "explanation": str(_block)}
            _log_refusal(model_key, out["kryex_refusal"], tout)
        if quota_info:
            out["kryex_quota"] = _quota_out(quota_info, None, model_key, tin, tout)
        if effort:
            out["kryex_effort"] = effort["report"]
        return out

    def chunk(delta, finish=None):
        return ("data: " + json.dumps(
            {"id": rid, "object": "chat.completion.chunk", "created": created,
             "model": model_key,
             "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
        ) + "\n\n").encode()

    def pump():
        tin = tout = 0
        out_chars = 0
        tool_idx = 0
        saw_tool_call = False
        finish_reason_seen = None
        block_reason = None
        text_seen = False
        last_keepalive = time.time()
        try:
            yield chunk({"role": "assistant"})
            r.encoding = "utf-8"            # SSE is UTF-8 by definition; some hosts leave the charset off and
            for line in r.iter_lines(decode_unicode=True):   # requests would read them as Latin-1 (garbled Hindi, –)
                if not line or not line.startswith("data:"):
                    continue
                raw = line[5:].strip()
                if not raw or raw == "[DONE]":
                    continue
                try:
                    ev = json.loads(raw)
                except Exception:
                    continue
                if (ev.get("promptFeedback") or {}).get("blockReason"):
                    block_reason = str(ev["promptFeedback"]["blockReason"])
                cands = ev.get("candidates") or []
                if cands:
                    cand = cands[0]
                    fr = cand.get("finishReason")
                    if fr:
                        finish_reason_seen = fr
                    parts = ((cand.get("content") or {}).get("parts")) or []
                    for p in parts:
                        out_chars += len(str(p.get("text") or "")) + (len(json.dumps(p["functionCall"])) if p.get("functionCall") else 0)
                        if p.get("thought"):
                            if show_thinking and p.get("text"):
                                last_keepalive = time.time()
                                yield chunk({"reasoning_content": p["text"]})
                                continue
                            # A thought summary: never shown, but proof the model is working.
                            if time.time() - last_keepalive >= _KEEPALIVE_EVERY:
                                last_keepalive = time.time()
                                yield _KEEPALIVE
                            continue
                        if p.get("text"):
                            text_seen = True
                            yield chunk({"content": p["text"]})
                        fc = p.get("functionCall")
                        if fc:
                            saw_tool_call = True
                            sig = p.get("thoughtSignature")
                            raw_id = f"call_{tool_idx}_{int(time.time()*1000)}"
                            call_id = _gemini_encode_call_id(raw_id, sig)
                            tc_delta = {
                                "index": tool_idx, "id": call_id, "type": "function",
                                "function": {"name": fc.get("name") or "",
                                             "arguments": json.dumps(fc.get("args") or {})},
                            }
                            if sig:
                                tc_delta["extra_content"] = {"google": {"thought_signature": sig}}
                            yield chunk({"tool_calls": [tc_delta]})
                            tool_idx += 1
                um = ev.get("usageMetadata") or {}
                if um:
                    tin = int(um.get("promptTokenCount") or tin)
                    tout = (int(um.get("candidatesTokenCount") or 0) + int(um.get("thoughtsTokenCount") or 0)) or tout
            _block = finish_reason_seen if finish_reason_seen in _GEMINI_REFUSAL_FINISH else block_reason
            if _block:
                # Blocked by Gemini's safety filters: same shape as an Anthropic refusal.
                _ref = {"category": None, "explanation": str(_block)}
                _log_refusal(model_key, _ref, tout)
                yield chunk({"content": ("\n\n" if text_seen else "") + _REFUSAL_TEXT})
                yield ("data: " + json.dumps(
                    {"id": rid, "object": "chat.completion.chunk", "created": created, "model": model_key,
                     "choices": [{"index": 0, "delta": {}, "finish_reason": "content_filter"}],
                     "kryex_refusal": _ref}) + "\n\n").encode()
            else:
                finish = "tool_calls" if saw_tool_call else \
                         ("length" if finish_reason_seen == "MAX_TOKENS" else "stop")
                yield chunk({}, finish=finish)
            if (body.get("stream_options") or {}).get("include_usage"):
                yield _usage_chunk(rid, created, model_key, tin, tout,
                                   extra=_own_usage_extra(breakdown, model_key, upstream_model, base_url,
                                                          {"prompt_tokens": tin, "completion_tokens": tout}))
            if quota_info:
                yield ("data: " + json.dumps({"kryex_quota": _quota_out(quota_info, None, model_key, tin, tout)}) + "\n\n").encode()
            if effort:
                yield _effort_event(effort)
            yield b"data: [DONE]\n\n"
        finally:
            if tin == 0:
                tin = _est_prompt(body)
            if tout == 0 and out_chars:
                tout = max(1, out_chars // 4)
            try:
                r.close()
            except Exception:
                pass
            _record(user_id, model_key, tin, tout, t0, bd=breakdown)
    return StreamingResponse(pump(), media_type="text/event-stream")


# ═══════════════════════════════════════════════════════════════════════════
# Tool proxy — the HANDS chokepoint (Architecture Spec v1.0 §3.2, §8.1).
# Every governed tool call from any agent session lands here: authenticate
# license → find connection + tool → classify the operation → PDP decision →
# execute with registry credentials (allow) / structured refusal (deny) /
# hold for a human (approve-first). Every path writes an audit event.
# Developers never hold customer-DB credentials; they live in the registry
# and are used only inside this process.
# ═══════════════════════════════════════════════════════════════════════════
from . import policy as _policy   # noqa: E402  (late import, mirrors main.py style)
from . import data_sources as _data_sources   # noqa: E402

_ROW_CAP = 200          # rows returned to the model — context, not a dump


def _approval_org(con, cid) -> str:
    """The org an approval belongs to: the org that OWNS the connection. That is the org whose admin can actually decide
    it (decide_approval and create_grant both require the connection to be in the deciding admin's org), and so the org
    whose admins should hear about it. It used to be hard-coded to the default org, which put a free user's request for
    a kryex-free-users connection in the WRONG admins' queue, and now in their inbox. Falls back to the default org."""
    try:
        r = con.run("select org_id::text from kryex.connections where id = cast(:c as uuid)", c=str(cid))
        if r and r[0][0]:
            return r[0][0]
    except Exception:
        pass
    return _policy.DEFAULT_ORG


def _user_org(con, user_id: str) -> str:
    row = con.run("select org_id from kryex.profiles where user_id = cast(:u as uuid)", u=user_id)
    return str(row[0][0]) if row and row[0][0] else _policy.DEFAULT_ORG


def _find_connection(con, ref: str, user_id: str):
    """Accept a connection by name or uuid; active only; the caller's org only
    (the same set their manifest lists -- see _find_connection_and_tool)."""
    rows = con.run(
        """select id, name, credentials, type from kryex.connections
            where status = 'active'
              and (name = :ref or cast(id as text) = :ref)
              and org_id = cast(:o as uuid)""", ref=ref, o=_user_org(con, user_id))
    return rows[0] if rows else None


def _find_connection_and_tool(con, ref: str, tool: str, user_id: str):
    """tool_call()'s hot-path lookup, merged into one round-trip instead of
    two (find_connection, then a separate connection_tools query) — one of
    several such merges made after real production timing showed the
    per-stage cost here is dominated by Postgres round-trip count, not
    query complexity: Supabase sits in ap-southeast-1 while Railway's
    compute region is elsewhere, so every extra query pays a full
    cross-region RTT (~350-400ms observed). A LEFT JOIN so 'connection
    doesn't exist' and
    'tool doesn't exist on this connection' can still be told apart from a
    single row (tool columns come back NULL in the former case) — same
    distinction the two-query version made via two separate 404s."""
    # Only the CALLER'S org's connections -- the same set their manifest
    # lists. Before, a name was matched across every tenant and the first
    # row won (access still needed the caller's own grant, but another
    # org's same-named connection could shadow theirs). Still one round trip.
    rows = con.run(
        """select c.id, c.name, c.credentials, c.type,
                  ct.id, ct.status, ct.op_class, c.org_id, ct.org_policy, c.rules, ucr.rules
             from kryex.connections c
             left join kryex.connection_tools ct
               on ct.connection_id = c.id and ct.tool_name = :tool
             left join kryex.user_connection_rules ucr
               on ucr.connection_id = c.id and ucr.user_id = cast(:u as uuid)
            where c.status = 'active'
              and (c.name = :ref or cast(c.id as text) = :ref)
              and c.org_id = coalesce((select p.org_id from kryex.profiles p
                                        where p.user_id = cast(:u as uuid)),
                                      cast(:default_org as uuid))""",
        ref=ref, tool=tool, u=user_id, default_org=_policy.DEFAULT_ORG)
    return rows[0] if rows else None


@router.get("/v1/manifest")
def get_manifest(user: dict = Depends(license_user)):
    """Per-user tool manifest: what this user's agent may call, plus denied
    stubs for discoverability. The agent composes its system context from
    this — nobody hand-edits prompts when connections change."""
    with db() as con:
        return _policy.build_manifest(con, user["sub"])


# A stream ends itself after this long. An open request keeps a superseded revision's instance (and its
# database connections) alive after a deploy, and the desktop did not recycle these streams: on
# 2026-10-28, 88 of them ran to Cloud Run's 3600s request timeout, so after each deploy the old instance
# lived up to an hour. Ending them here bounds that to ~10 minutes.
_MANIFEST_STREAM_MAX_S = 600


# Who may hold that stream open. A held stream is a request that never ends: one app left open kept the server billed all
# day (96% of its billed time in December 2026), and each one takes one of the server's 40 worker threads, so about 40
# open apps at once would have stopped sign-in and everything else for everyone. People in an organization keep the live
# line (an admin's approval reaches them at once); a free account's app is answered at once with what is new and asks
# again by itself -- after 2, 4, 8 ... 60 seconds when nothing was (every Kryex Code since the stream exists).
#   KRYEX_MANIFEST_HOLD = "orgs" (default) | "all" (as it was) | "none"
_MANIFEST_HOLD = os.environ.get("KRYEX_MANIFEST_HOLD", "orgs").strip().lower()
_MANIFEST_TOLD: dict = {}                    # (user, device) -> [permissions version, release] it was last told, here
_MANIFEST_TOLD_MAX = 5000
_MANIFEST_TOLD_LOCK = threading.Lock()


def _manifest_news(uid: str, device: str) -> list:
    """What an app that asks (instead of holding the stream) hasn't heard yet: [] when nothing changed. An app this
    instance hasn't spoken to is told "changed" once (it re-reads its lists: a few small requests)."""
    with db() as con:
        rows = con.run("select version from kryex.manifest_versions where user_id = cast(:u as uuid)", u=uid)
    ver = rows[0][0] if rows else 0
    try:
        from . import releases as _rel
        rel = _rel.latest_desktop()
    except Exception:
        rel = None
    with _MANIFEST_TOLD_LOCK:
        told = _MANIFEST_TOLD.pop((uid, device), None)
        while len(_MANIFEST_TOLD) >= _MANIFEST_TOLD_MAX:          # the oldest first: they are only told again
            _MANIFEST_TOLD.pop(next(iter(_MANIFEST_TOLD)))
        _MANIFEST_TOLD[(uid, device)] = [ver, (rel or {}).get("version") or (told[1] if told else "")]
    out = []
    if rel and (not told or told[1] != rel.get("version")):
        out.append({"type": "app_version", **rel})
    if not told or told[0] != ver:
        out.append({"type": "changed"})
    return out


@router.get("/v1/manifest/stream")
def manifest_stream(user: dict = Depends(license_user)):
    """SSE push for 'your manifest changed, go re-fetch' — same `data:
    <json>\\n\\n` framing and 15s ping-on-timeout keepalive pattern this
    codebase's own voice-dictation SSE endpoint already uses (see
    voice_stt.py's handle_voice_events), reused deliberately rather than
    inventing a second shape. Carries no payload beyond {"type":"changed"}
    — the client always re-fetches the real manifest via GET /v1/manifest
    on receipt, so this channel can never itself leak or desync from the
    authoritative source; it's purely a "go check now" signal. See
    policy.py's subscribe_manifest_changes for the known single-process
    constraint -- closed by the version check in pump()."""
    hold = _MANIFEST_HOLD == "all"
    if not hold and _MANIFEST_HOLD != "none":
        with db() as con:
            hold = not _is_free_person(con, user["sub"])
    if not hold:
        news = _manifest_news(user["sub"], str(user.get("device_id") or ""))
        return Response("".join(f"data: {json.dumps(ev)}\n\n" for ev in news), media_type="text/event-stream",
                        headers={"Cache-Control": "no-cache", "Access-Control-Allow-Origin": "*"})
    q = _policy.subscribe_manifest_changes(user["sub"])
    uid = user["sub"]

    def version():
        try:
            with db() as con:
                rows = con.run("select version from kryex.manifest_versions where user_id = cast(:u as uuid)", u=uid)
            return rows[0][0] if rows else 0
        except Exception:
            return None

    def app_version_event(sent: str):
        """The newest Kryex Code release when it differs from what this stream last told the app (app/releases.py):
        a running app hears about a release within minutes instead of at its next 6-hourly check."""
        try:
            from . import releases as _rel
            rel = _rel.latest_desktop()
        except Exception:
            rel = None
        if not rel or rel.get("version") == sent:
            return None
        return rel

    def pump():
        seen = version()
        started = last_check = last_rel_check = time.time()
        rel = app_version_event("")
        sent_rel = rel["version"] if rel else ""
        if rel:
            yield f"data: {json.dumps({'type': 'app_version', **rel})}\n\n"
        try:
            while True:
                try:
                    ev = q.get(timeout=5)
                except queue.Empty:
                    # The keepalive goes out FIRST and never waits on the database: the client drops a stream
                    # that is silent for 35s, and a busy connection pool used to hold this ping back that long.
                    yield 'data: {"type": "ping"}\n\n'
                    if time.time() - started >= _MANIFEST_STREAM_MAX_S:
                        # End the stream; the client reconnects at once and lands on the current revision.
                        yield 'data: {"type": "reconnect"}\n\n'
                        return

                    # A change saved on the other Cloud Run instance never reaches this queue; the version row
                    # does. Checked every ~15s while idle (one tiny query).
                    if time.time() - last_check >= 15:
                        last_check = time.time()
                        v = version()
                        if v is not None and seen is not None and v != seen:
                            seen = v
                            yield 'data: {"type": "changed"}\n\n'
                    if time.time() - last_rel_check >= 60:
                        last_rel_check = time.time()
                        rel = app_version_event(sent_rel)
                        if rel:
                            sent_rel = rel["version"]
                            yield f"data: {json.dumps({'type': 'app_version', **rel})}\n\n"
                    continue
                if ev.get("type") == "changed":
                    seen = version() or seen
                yield f"data: {json.dumps(ev)}\n\n"
        finally:
            _policy.unsubscribe_manifest_changes(user["sub"], q)

    return StreamingResponse(pump(), media_type="text/event-stream", headers={
        "Cache-Control": "no-cache",
        "X-Accel-Buffering": "no",
        "Access-Control-Allow-Origin": "*",
    })


def _browser_tool_call(con, user: dict, cid: str, cname: str, tool: str,
                       args: dict, tool_row_id, creds: dict,
                       session_id: str | None, org_policy: str = "allowed", rule: dict | None = None) -> dict:
    """The browser_mcp counterpart of the SQL path in tool_call() below —
    same decision shapes (denied/pending_approval/allowed), same approval-
    dance and audit_event calls, but classified by _policy.classify_browser_
    action instead of classify_sql, and with a SECOND, orthogonal check
    (_policy.browser_domain_check) for calls that carry a target url —
    capability answers "can this user's agent take this KIND of action at
    all", domain policy answers "is THIS SPECIFIC destination reachable".
    Unlike the SQL path, there is nothing to execute here: the real
    <webview> runs on the user's own desktop, so an "allowed" response
    carries no result payload — it's purely the go-ahead for the desktop
    app to perform the action locally."""
    url = str(args.get("url") or "")
    required = _policy.classify_browser_action(tool)
    d = _policy.resolve(con, user["sub"], cid, required, tool_row_id=tool_row_id)
    d, org_blocked = _policy.apply_tool_policy(d, org_policy, rule)
    base = {"connection": cname, "tool": tool, "op_class": required,
            "capability": d["capability"], "reason": d["reason"]}

    if org_blocked:
        return _org_blocked(con, user, base, session_id, url=url)

    if d["decision"] == "deny":
        _policy.audit_event(
            con, "agent", user.get("email", user["sub"]), "tool.decision",
            dict(base, decision="deny", url=url,
                 grant_id=d.get("grant_id")), session_id=session_id)
        return dict(base, decision="denied", request_access=True,
                    hint="ask your admin, or send /v1/tools/access-request")

    if d["decision"] == "approve":
        # Same retry-dedup pattern as the SQL path (see its own comment) —
        # keyed on url instead of sql.
        existing = _held_lookup(con, user["sub"], cid, tool, {"url": url})
        if existing:
            eid, estatus, _esubject = existing[0]
            if estatus == "approved":
                _policy.audit_event(
                    con, "agent", user.get("email", user["sub"]),
                    "tool.decision",
                    dict(base, decision="allow", via="approval",
                         approval_id=eid, url=url), session_id=session_id)
                return dict(base, decision="allowed", approval_id=eid)
            if estatus == "denied":
                return dict(base, decision="denied",
                            reason="the held call was denied by an admin",
                            approval_id=eid)
            return dict(base, decision="pending_approval", approval_id=eid,
                        hint="still waiting on admin approval — retry "
                             "after it's decided or continue with "
                             "something else")

        ap = con.run(
            """insert into kryex.approvals
                   (org_id, kind, subject, requested_by)
               values (cast(:org as uuid), 'action_approval',
                       cast(:subj as jsonb), cast(:uid as uuid))
               returning id""",
            org=_approval_org(con, cid), uid=user["sub"],
            subj=json.dumps({"connection_id": cid, "connection": cname,
                             "tool": tool, "op_class": required, "url": url,
                             "session_id": session_id}))
        _notify.new_approval(con, ap[0][0], user)
        _policy.audit_event(
            con, "agent", user.get("email", user["sub"]), "tool.decision",
            dict(base, decision="approve", approval_id=ap[0][0], url=url),
            session_id=session_id)
        return dict(base, decision="pending_approval", approval_id=ap[0][0],
                    hint="an approver has been notified — retry after "
                         "approval or continue with something else")

    # ALLOW on capability — still subject to the domain policy for any call
    # that names a target url (navigate today; future actions that accept
    # one inherit this for free). Actions with no url (click/type/read_page/
    # get_console/...) act on whatever page is already loaded, which was
    # itself only reachable because an earlier navigate already cleared
    # this same check — nothing new to evaluate here.
    if url:
        domain = _policy.browser_domain_check(creds, url)
        if not domain["allowed"]:
            _policy.audit_event(
                con, "agent", user.get("email", user["sub"]), "tool.decision",
                dict(base, decision="deny", url=url,
                     domain_reason=domain["reason"],
                     grant_id=d.get("grant_id")), session_id=session_id)
            return dict(base, decision="denied", reason=domain["reason"])

    _policy.audit_event(
        con, "agent", user.get("email", user["sub"]), "tool.decision",
        dict(base, decision="allow", url=url, grant_id=d.get("grant_id")),
        session_id=session_id)
    return dict(base, decision="allowed", grant_id=d.get("grant_id"))


def _web_research_tool_call(con, user: dict, cid: str, cname: str, tool: str,
                            args: dict, tool_row_id, creds: dict,
                            session_id: str | None, org_policy: str = "allowed", rule: dict | None = None) -> dict:
    """The web_research counterpart of _browser_tool_call just above — same
    decision shapes, same approval-dance, same audit_event calls, classified
    by _policy.classify_web_research_action instead of classify_browser_
    action. Two real differences from the browser path, both load-bearing:

    1. EVERY 'fetch' call carries a url and gets domain-checked — unlike
       browser's navigate-only special case, there's no "acts on whatever
       page is already loaded" concept here; every fetch is an independent
       outbound request naming its own destination, so it's checked fresh
       every time, per GOVERNED-WEB-RESEARCH.md §5 (a policy change between
       page 2 and page 3 of one multi-page call must only affect page 3
       onward — this per-call, per-URL check IS that mechanism; the caller
       — code_agent.py's url_gate callback — invokes this once per URL,
       never once for a whole multi-page turn).
    2. A 'fetch' call also gets the SSRF guard (_policy.ssrf_check) — a
       domain being on the allowlist says nothing about whether it resolves
       to a private/loopback/metadata address; these are two independent
       checks, not one implying the other. 'search' calls skip this (they
       hit the configured search backend, not an arbitrary result URL —
       nothing here resolves user-influenced input to an IP)."""
    url = str(args.get("url") or "")
    required = _policy.classify_web_research_action(tool)
    d = _policy.resolve(con, user["sub"], cid, required, tool_row_id=tool_row_id)
    d, org_blocked = _policy.apply_tool_policy(d, org_policy, rule)
    # Real gap caught on review, not shipped: GOVERNED-WEB-RESEARCH.md §7
    # documents `query` and `search_backend` as part of every audit
    # payload, but the query text was never actually included here (only
    # `url` was) — a compliance reviewer asking "what did the agent
    # search for" would have found nothing. Fixed: `query` for search
    # calls, `search_backend` read from the connection's own creds (the
    # one field about the actual fetch outcome — response size/hash —
    # is NOT included here, and can't correctly be: this decision fires
    # BEFORE the real HTTP fetch happens, which runs on the user's own
    # desktop machine, never on this server, so there is no response to
    # hash yet. That was over-specified in the original doc relative to
    # what browser_mcp's own identical audit pattern actually does —
    # corrected there, not pretended here.)
    query = str(args.get("query") or "")
    base = {"connection": cname, "tool": tool, "op_class": required,
            "capability": d["capability"], "reason": d["reason"],
            "query": query, "search_backend": (creds or {}).get("search_backend", "ddgs")}

    if org_blocked:
        return _org_blocked(con, user, base, session_id, url=url)

    if d["decision"] == "deny":
        _policy.audit_event(
            con, "agent", user.get("email", user["sub"]), "tool.decision",
            dict(base, decision="deny", url=url,
                 grant_id=d.get("grant_id")), session_id=session_id)
        return dict(base, decision="denied", request_access=True,
                    hint="ask your admin, or send /v1/tools/access-request")

    if d["decision"] == "approve":
        existing = _held_lookup(con, user["sub"], cid, tool, {"url": url, "query": query})
        if existing:
            eid, estatus, _esubject = existing[0]
            if estatus == "approved":
                _policy.audit_event(
                    con, "agent", user.get("email", user["sub"]),
                    "tool.decision",
                    dict(base, decision="allow", via="approval",
                         approval_id=eid, url=url), session_id=session_id)
                return dict(base, decision="allowed", approval_id=eid)
            if estatus == "denied":
                return dict(base, decision="denied",
                            reason="the held call was denied by an admin",
                            approval_id=eid)
            return dict(base, decision="pending_approval", approval_id=eid,
                        hint="still waiting on admin approval — retry "
                             "after it's decided or continue with "
                             "something else")

        ap = con.run(
            """insert into kryex.approvals
                   (org_id, kind, subject, requested_by)
               values (cast(:org as uuid), 'action_approval',
                       cast(:subj as jsonb), cast(:uid as uuid))
               returning id""",
            org=_approval_org(con, cid), uid=user["sub"],
            subj=json.dumps({"connection_id": cid, "connection": cname,
                             "tool": tool, "op_class": required, "url": url, "query": query,
                             "session_id": session_id}))
        _notify.new_approval(con, ap[0][0], user)
        _policy.audit_event(
            con, "agent", user.get("email", user["sub"]), "tool.decision",
            dict(base, decision="approve", approval_id=ap[0][0], url=url),
            session_id=session_id)
        return dict(base, decision="pending_approval", approval_id=ap[0][0],
                    hint="an approver has been notified — retry after "
                         "approval or continue with something else")

    # ALLOW on capability — 'fetch' still needs BOTH the domain policy and
    # the independent SSRF guard before it's actually clear to go. 'search'
    # has no result URL, but it does reach the search backend: in "blocked"
    # mode (no external browsing) that is only allowed when the backend is
    # the org's own local endpoint (SearXNG / custom on localhost) -- before,
    # search kept going out to DuckDuckGo even with browsing blocked.
    if tool == "search" and (creds or {}).get("domain_mode") == "blocked":
        backend = (creds or {}).get("search_backend", "ddgs")
        target = ""
        if backend == "searxng":
            target = (creds or {}).get("searxng_url") or ""
        elif backend == "custom":
            target = (creds or {}).get("endpoint_url") or ""
        local = False
        if target and (creds or {}).get("allow_localhost", True):
            from urllib.parse import urlparse as _up
            local = (_up(target).hostname or "").lower() in _policy._LOCALHOST_HOSTS
        if not local:
            reason = "policy mode is blocked — web search to an external service is not permitted"
            _policy.audit_event(
                con, "agent", user.get("email", user["sub"]), "tool.decision",
                dict(base, decision="deny", domain_reason=reason,
                     grant_id=d.get("grant_id")), session_id=session_id)
            return dict(base, decision="denied", reason=reason)
    if tool == "fetch" and url:
        domain = _policy.browser_domain_check(creds, url)
        if not domain["allowed"]:
            _policy.audit_event(
                con, "agent", user.get("email", user["sub"]), "tool.decision",
                dict(base, decision="deny", url=url,
                     domain_reason=domain["reason"],
                     grant_id=d.get("grant_id")), session_id=session_id)
            return dict(base, decision="denied", reason=domain["reason"])
        ssrf = _policy.ssrf_check(url)
        if not ssrf["allowed"]:
            _policy.audit_event(
                con, "agent", user.get("email", user["sub"]), "tool.decision",
                dict(base, decision="deny", url=url,
                     ssrf_reason=ssrf["reason"],
                     grant_id=d.get("grant_id")), session_id=session_id)
            return dict(base, decision="denied", reason=ssrf["reason"])

    _policy.audit_event(
        con, "agent", user.get("email", user["sub"]), "tool.decision",
        dict(base, decision="allow", url=url, grant_id=d.get("grant_id")),
        session_id=session_id)
    return dict(base, decision="allowed", grant_id=d.get("grant_id"))


# The approval a retried call names (the desktop passes back the id it was
# given), set per request in tool_call.
_REQ_APPROVAL_ID: contextvars.ContextVar = contextvars.ContextVar("kryex_req_approval_id", default=None)


def _held_lookup(con, uid: str, cid: str, tool: str, keys: dict) -> list:
    """The held call this one repeats, as [(id, status, subject)] or [].

    By the approval id the desktop passes back when it has one; otherwise the
    same person, connection, tool and key (SQL / url / arguments) -- never
    the session, which changes with every turn (a retry after an approval
    used to start a NEW approval, the 2026-10-15 live bug). An approved or
    denied answer is handed out once (delivered_at), so a later identical
    request asks again; a pending one older than a day has expired."""
    aid = _REQ_APPROVAL_ID.get()
    where = " and ".join(f"subject->>'{k}' = :k_{k}" for k in keys)
    params = {f"k_{k}": ("" if v is None else str(v)) for k, v in keys.items()}
    if aid:
        rows = con.run(f"""select id, status, subject from kryex.approvals
                            where id = :aid and kind = 'action_approval' and requested_by = cast(:uid as uuid)
                              and subject->>'connection_id' = :cid and subject->>'tool' = :tool
                              {('and ' + where) if where else ''}""",
                       aid=int(aid), uid=uid, cid=cid, tool=tool, **params)
    else:
        rows = con.run(f"""select id, status, subject from kryex.approvals
                            where kind = 'action_approval' and requested_by = cast(:uid as uuid)
                              and subject->>'connection_id' = :cid and subject->>'tool' = :tool
                              {('and ' + where) if where else ''}
                              and not (subject ? 'delivered_at')
                              and (   (status = 'pending' and created_at > now() - interval '24 hours')
                                   or (status in ('approved', 'denied') and decided_at > now() - interval '2 hours'))
                            order by id desc limit 1""",
                       uid=uid, cid=cid, tool=tool, **params)
    if not rows:
        return []
    eid, status, subject = rows[0]
    if status == "pending" and con.run("select 1 from kryex.approvals where id = :i and created_at < now() - interval '24 hours'", i=eid):
        con.run("update kryex.approvals set status = 'expired' where id = :i and status = 'pending'", i=eid)
        return []
    if status == "expired":
        return []
    if status in ("approved", "denied") and not (subject or {}).get("delivered_at"):
        con.run("""update kryex.approvals set subject = subject || jsonb_build_object('delivered_at', now()::text)
                    where id = :i""", i=eid)
    return [(eid, status, subject)]


def _org_blocked(con, user: dict, base: dict, session_id: str | None, **extra) -> dict:
    """An org-wide block (a tool's policy, or a connection rule): audited like
    any denial, and the agent is told not to ask for access or route around it."""
    _policy.audit_event(
        con, "agent", user.get("email", user["sub"]), "tool.decision",
        dict(base, decision="deny", org_policy="blocked", **extra), session_id=session_id)
    return dict(base, decision="denied", code="tool_blocked",
                hint="blocked organization-wide by an admin; don't request access or try another way")


def _login_refused(err: str) -> bool:
    """The data source rejected the person's OWN login (not a permission error on one table)."""
    e = (err or "").lower()
    return ("http 401" in e or "invalid access token" in e or "password authentication failed" in e
            or "access denied for user" in e)


def _person_creds(con, cid: str, ctype: str, user: dict, conn_org: str, creds: dict, base: dict,
                  session_id: str | None, **audit):
    """(credentials to run with, None) -- the person's own login when the
    connection runs as each person -- or (None, a sign-in-needed answer)."""
    from . import connection_signin as _signin
    if not _signin.person_mode(ctype, creds):
        return creds, None
    uc = _signin.user_creds(con, cid, user["sub"], str(conn_org), creds, ctype)
    if uc["ok"]:
        return uc["creds"], None
    if not uc.get("signin_url"):
        return None, dict(base, decision="unreachable", reason=uc.get("error", "sign-in check failed"))
    _policy.audit_event(
        con, "agent", user.get("email", user["sub"]), "tool.decision",
        dict(base, decision="deny", basis="signin_required", **audit), session_id=session_id)
    return None, dict(base, decision="denied", code="signin_required", signin_url=uc["signin_url"],
                      reason=f"{uc['reason']}. In Kryex Code: Settings → Connectors → {base.get('connection')} → Connect, "
                             f"or open {uc['signin_url']} in a browser (works once, for 15 minutes); then try again",
                      hint="tell the user to sign in from Settings → Connectors (or give them the link exactly as "
                           "written); don't retry until they say they signed in")


def _api_tool_call(con, user: dict, cid: str, cname: str, tool: str, args: dict,
                   tool_row_id, required: str, creds: dict, session_id: str | None,
                   org_policy: str, execute, ctype: str = "", conn_org: str = "", rule: dict | None = None) -> dict:
    """A named tool on an HTTPS data source (Datadog): the tool's fixed op
    class against the caller's grant, the tool's org policy over that, then
    the same approval dance as the other paths, then the real call."""
    args_hash = hashlib.sha256(json.dumps(args, sort_keys=True).encode("utf-8")).hexdigest()[:16]
    d = _policy.resolve(con, user["sub"], cid, required, tool_row_id=tool_row_id)
    d, org_blocked = _policy.apply_tool_policy(d, org_policy, rule)
    base = {"connection": cname, "tool": tool, "op_class": required,
            "capability": d["capability"], "reason": d["reason"]}
    if org_blocked:
        return _org_blocked(con, user, base, session_id, args_hash=args_hash)
    if d["decision"] == "deny":
        _policy.audit_event(
            con, "agent", user.get("email", user["sub"]), "tool.decision",
            dict(base, decision="deny", args_hash=args_hash, grant_id=d.get("grant_id")),
            session_id=session_id)
        return dict(base, decision="denied", request_access=True,
                    hint="ask your admin, or send /v1/tools/access-request")
    creds, signin_resp = _person_creds(con, cid, ctype, user, conn_org, creds, base, session_id, args_hash=args_hash)
    if signin_resp:
        return signin_resp
    if d["decision"] == "approve":
        existing = _held_lookup(con, user["sub"], cid, tool, {"args_hash": args_hash})
        if existing:
            eid, estatus, esubject = existing[0]
            if estatus == "approved" and "result" in (esubject or {}):
                _policy.audit_event(
                    con, "agent", user.get("email", user["sub"]), "tool.decision",
                    dict(base, decision="allow", via="approval", approval_id=eid, args_hash=args_hash),
                    session_id=session_id)
                return dict(base, decision="allowed", result=esubject["result"], approval_id=eid)
            if estatus == "denied":
                return dict(base, decision="denied", reason="the held call was denied by an admin",
                            approval_id=eid)
            return dict(base, decision="pending_approval", approval_id=eid,
                        hint="still waiting on admin approval — retry after it's decided or "
                             "continue with something else")
        ap = con.run(
            """insert into kryex.approvals (org_id, kind, subject, requested_by)
               values (cast(:org as uuid), 'action_approval', cast(:subj as jsonb), cast(:uid as uuid))
               returning id""",
            org=_approval_org(con, cid), uid=user["sub"],
            subj=json.dumps({"connection_id": cid, "connection": cname, "tool": tool,
                             "op_class": required, "args": args, "args_hash": args_hash,
                             "session_id": session_id}))
        _notify.new_approval(con, ap[0][0], user)
        _policy.audit_event(
            con, "agent", user.get("email", user["sub"]), "tool.decision",
            dict(base, decision="approve", approval_id=ap[0][0], args_hash=args_hash),
            session_id=session_id)
        return dict(base, decision="pending_approval", approval_id=ap[0][0],
                    hint="an approver has been notified — retry after approval or continue with something else")
    t0 = time.time()
    result = execute(creds, tool, args)
    latency_ms = int((time.time() - t0) * 1000)
    _policy.audit_event(
        con, "agent", user.get("email", user["sub"]), "tool.decision",
        dict(base, decision="allow", grant_id=d.get("grant_id"), ok=result.get("ok"),
             args_hash=args_hash, latency_ms=latency_ms,
             **({"error": result.get("error")} if not result.get("ok") else {})),
        session_id=session_id)
    return dict(base, decision="allowed", result=result, grant_id=d.get("grant_id"))


# ── Generic MCP enforcement ──────────────────────────────────────────────────
# Per-connection in-process concurrency limiter. New primitive — nothing
# like it exists for the SQL/browser/web_research paths, which either have
# their own per-call DB connection (SQL) or run client-side (browser). A
# generic MCP connection is a real upstream SERVER this process calls on
# the user's behalf, and nothing bounded how many concurrent calls one
# connection could receive before this. In-process dict, not Redis/a queue
# — correct and sufficient at today's single-Railway-process scale (see
# the real-time-push section of the architecture writeup for the same
# reasoning applied to manifest push); a second worker would need this
# swapped for something shared, a known, bounded future migration.
_MCP_SEMAPHORES: dict[str, threading.Semaphore] = {}
_MCP_SEMAPHORES_LOCK = threading.Lock()
_MCP_CONCURRENCY_LIMIT = 4
_MCP_CALL_TIMEOUT = 30


def _mcp_semaphore(cid: str) -> threading.Semaphore:
    with _MCP_SEMAPHORES_LOCK:
        sem = _MCP_SEMAPHORES.get(cid)
        if sem is None:
            sem = threading.Semaphore(_MCP_CONCURRENCY_LIMIT)
            _MCP_SEMAPHORES[cid] = sem
        return sem


def _generic_mcp_tool_call(con, user: dict, cid: str, cname: str, tool: str,
                           args: dict, tool_row_id, required: str,
                           session_id: str | None, org_policy: str = "allowed", rule: dict | None = None) -> dict:
    """Generic-MCP counterpart of the SQL/browser/web_research paths above.
    One real structural difference from all three: `required` here is the
    tool's PRE-APPROVED op_class (an admin decided it once, during
    discovery/approval — see org_api.py's /mcp-connections/.../approve),
    never a per-call classifier. SQL classifies every statement fresh
    because the same 'query' tool can run anything; a generic MCP tool's
    shape doesn't change call to call, so classifying it again on every
    invocation would be redundant work answering a question already
    answered once, deliberately, by a human."""
    args_hash = hashlib.sha256(json.dumps(args, sort_keys=True).encode("utf-8")).hexdigest()[:16]
    d = _policy.resolve(con, user["sub"], cid, required, tool_row_id=tool_row_id)
    # The org-wide policy for this tool is a CEILING over every grant:
    # 'blocked' denies everyone; 'approval' holds every otherwise-allowed call
    # for an admin. Grants can only narrow it further, never lift it.
    blocked = org_policy == "blocked"
    if blocked:
        d = {"decision": "deny", "capability": d["capability"], "grant_id": d.get("grant_id"),
             "reason": "this tool is blocked for everyone by your organization's policy"}
    elif rule and rule.get("action") == "block":
        blocked = True
        d = {"decision": "deny", "capability": d["capability"], "grant_id": d.get("grant_id"),
             "reason": f"blocked by your organization's rules: {rule['reason']}"}
    elif org_policy == "approval" and d["decision"] == "allow":
        d = dict(d, decision="approve", approve_first=True,
                 reason=f"{d['capability'].upper()} allowed — your organization requires an admin "
                        "to approve every call to this tool")
    elif rule and rule.get("action") == "ask" and d["decision"] == "allow":
        d = dict(d, decision="approve", approve_first=True,
                 reason=f"{d['capability'].upper()} allowed — {rule['reason']}")
    base = {"connection": cname, "tool": tool, "op_class": required,
            "capability": d["capability"], "reason": d["reason"]}

    if d["decision"] == "deny" and blocked:
        _policy.audit_event(
            con, "agent", user.get("email", user["sub"]), "tool.decision",
            dict(base, decision="deny", args_hash=args_hash, org_policy="blocked",
                 grant_id=d.get("grant_id")), session_id=session_id)
        return dict(base, decision="denied", code="tool_blocked",
                    hint="blocked organization-wide by an admin; don't request access or try another way")

    if d["decision"] == "deny":
        _policy.audit_event(
            con, "agent", user.get("email", user["sub"]), "tool.decision",
            dict(base, decision="deny", args_hash=args_hash,
                 grant_id=d.get("grant_id")), session_id=session_id)
        return dict(base, decision="denied", request_access=True,
                    hint="ask your admin, or send /v1/tools/access-request")

    if d["decision"] == "approve":
        # Byte-for-byte the same approval-dedup pattern as the SQL path,
        # keyed on args_hash instead of a sql string.
        existing = _held_lookup(con, user["sub"], cid, tool, {"args_hash": args_hash})
        if existing:
            eid, estatus, esubject = existing[0]
            if estatus == "approved" and "result" in (esubject or {}):
                _policy.audit_event(
                    con, "agent", user.get("email", user["sub"]),
                    "tool.decision",
                    dict(base, decision="allow", via="approval",
                         approval_id=eid, args_hash=args_hash), session_id=session_id)
                return dict(base, decision="allowed",
                            result=esubject["result"], approval_id=eid)
            if estatus == "denied":
                return dict(base, decision="denied",
                            reason="the held call was denied by an admin",
                            approval_id=eid)
            return dict(base, decision="pending_approval", approval_id=eid,
                        hint="still waiting on admin approval — retry "
                             "after it's decided or continue with "
                             "something else")

        ap = con.run(
            """insert into kryex.approvals
                   (org_id, kind, subject, requested_by)
               values (cast(:org as uuid), 'action_approval',
                       cast(:subj as jsonb), cast(:uid as uuid))
               returning id""",
            org=_approval_org(con, cid), uid=user["sub"],
            # 'args' (the real dict, not just its hash) is what
            # org_api.py's decide_approval actually needs to REPLAY this
            # exact call once an admin approves it — args_hash alone (kept
            # for the dedup lookup) can't reconstruct the original
            # arguments. Same reasoning the SQL path's own subject already
            # follows by storing the real (truncated) sql text, not a hash
            # of it.
            subj=json.dumps({"connection_id": cid, "connection": cname,
                             "tool": tool, "op_class": required,
                             "args": args, "args_hash": args_hash,
                             "session_id": session_id}))
        _notify.new_approval(con, ap[0][0], user)
        _policy.audit_event(
            con, "agent", user.get("email", user["sub"]), "tool.decision",
            dict(base, decision="approve", approval_id=ap[0][0],
                 args_hash=args_hash), session_id=session_id)
        return dict(base, decision="pending_approval", approval_id=ap[0][0],
                    hint="an approver has been notified — retry after "
                         "approval or continue with something else")

    # ALLOW — actually call the real upstream MCP server. Shared with
    # org_api.py's decide_approval (resolving a held call must run the
    # SAME code path, not a second copy of it) via policy.mcp_execute.
    org_row = con.run("select org_id::text from kryex.connections where id = cast(:c as uuid)", c=cid)
    if not org_row:
        return dict(base, decision="denied", reason="connection no longer exists")
    org_id = org_row[0][0]

    sem = _mcp_semaphore(cid)
    acquired = sem.acquire(timeout=_MCP_CALL_TIMEOUT)
    if not acquired:
        return dict(base, decision="denied",
                    reason="this connection is at its concurrent-call limit, try again shortly")
    t0 = time.time()
    try:
        out = _policy.mcp_execute(con, org_id, cid, tool, args, required, timeout=_MCP_CALL_TIMEOUT)
    finally:
        sem.release()
    latency_ms = int((time.time() - t0) * 1000)

    if not out["ok"]:
        _policy.audit_event(
            con, "agent", user.get("email", user["sub"]), "tool.decision",
            dict(base, decision="allow", grant_id=d.get("grant_id"), ok=False,
                 error=out.get("error"), args_hash=args_hash, latency_ms=latency_ms),
            session_id=session_id)
        return dict(base, decision="allowed",
                    result={"ok": False, "error": out.get("error")},
                    grant_id=d.get("grant_id"))

    result = {"ok": True, "content": out["content"], "is_error": out.get("is_error", False),
              "truncated": out.get("truncated", False)}
    _policy.audit_event(
        con, "agent", user.get("email", user["sub"]), "tool.decision",
        dict(base, decision="allow", grant_id=d.get("grant_id"), ok=True,
             args_hash=args_hash, latency_ms=latency_ms, truncated=result["truncated"]),
        session_id=session_id)
    return dict(base, decision="allowed", result=result, grant_id=d.get("grant_id"))


@router.post("/v1/tools/call")
def tool_call(body: dict, request: Request, user: dict = Depends(license_user)):
    with db() as con:
        _policy_check_in(con, user, request.headers.get("x-kryex-policy") or "")
    ref = str(body.get("connection") or "")
    tool = str(body.get("tool") or "")
    args = body.get("arguments") or {}
    session_id = str(body.get("session_id") or "") or None
    if not ref or not tool:
        raise HTTPException(400, "connection and tool required")
    try:
        _REQ_APPROVAL_ID.set(int(body["approval_id"]) if body.get("approval_id") else None)
    except (TypeError, ValueError):
        _REQ_APPROVAL_ID.set(None)

    with db() as con:
        row = _find_connection_and_tool(con, ref, tool, user["sub"])
        if not row:
            raise HTTPException(404, f"unknown connection '{ref}'")
        cid, cname, creds, ctype, tool_id, tool_status, tool_op_class, conn_org, tool_org_policy, conn_rules, my_rules = row
        # This person's own rules on this connection (Connections > Access > Rules),
        # on top of the org-wide ones: the stricter wins.
        my_rules = my_rules or {}
        # Argument rules (app/arg_rules.py): what's IN this call, org-wide and for this person.
        from . import arg_rules as _arg_rules
        arg_rule = _policy.stricter(_arg_rules.evaluate((conn_rules or {}).get("args"), tool, args),
                                    _arg_rules.evaluate(my_rules.get("args"), tool, args, personal=True))
        tool_rule = _policy.stricter(_policy.evaluate_tool_rule(my_rules, tool, personal=True), arg_rule)
        cid = str(cid)
        # Every decision audited below belongs to the caller's org.
        _policy.set_audit_org(conn_org)
        if tool_id is None:
            raise HTTPException(404, f"unknown tool '{tool}' on '{cname}'")
        if tool_status != "active":
            # quarantined = schema drift not yet re-approved → capability NONE
            return {"decision": "denied", "connection": cname, "tool": tool,
                    "reason": "tool is quarantined pending admin re-approval"}
        try:
            creds = _crypto_vault.open_creds(con, str(conn_org), creds or {})
        except _crypto_vault.VaultError:
            return {"decision": "denied", "connection": cname, "tool": tool,
                    "reason": "this connection's stored credentials could not be decrypted; "
                              "an admin needs to re-enter them on the Connections page"}

        if ctype == "browser_mcp":
            return _browser_tool_call(con, user, cid, cname, tool, args,
                                      tool_id, creds, session_id,
                                      org_policy=tool_org_policy or "allowed", rule=tool_rule)

        if ctype == "web_research":
            return _web_research_tool_call(con, user, cid, cname, tool, args,
                                           tool_id, creds, session_id,
                                           org_policy=tool_org_policy or "allowed", rule=tool_rule)

        if ctype == _data_sources.DATADOG:
            return _api_tool_call(con, user, cid, cname, tool, args, tool_id,
                                  tool_op_class if tool_op_class in ("read", "write", "admin") else "admin",
                                  creds, session_id, tool_org_policy or "allowed",
                                  _data_sources.datadog_call, ctype=ctype, conn_org=str(conn_org), rule=tool_rule)

        if ctype == "generic_mcp":
            return _generic_mcp_tool_call(con, user, cid, cname, tool, args,
                                          tool_id, tool_op_class, session_id,
                                          org_policy=tool_org_policy or "allowed", rule=arg_rule)

        sql = str(args.get("sql") or "")
        # Read once, by the parser and the tokenizer (app/sql_guard.py).
        stmts = _policy.sql_statements(sql, ctype) if tool == "query" else []
        required = _policy.classify_statements(stmts) if tool == "query" else "admin"
        d = _policy.resolve(con, user["sub"], cid, required,
                            tool_row_id=tool_id)
        # Table rules see through views: resolve the names this call reads to
        # the tables behind them (only when there are table rules to apply).
        vbases = {}
        if tool == "query" and ((conn_rules or {}).get("tables") or my_rules.get("tables")):
            from . import sql_guard as _sql_guard, connection_signin as _signin
            view_creds = (_signin.peek_creds(con, cid, user["sub"], str(conn_org), creds, ctype)
                          if _signin.person_mode(ctype, creds) else creds)
            if view_creds:
                vbases = _sql_guard.view_bases(ctype, view_creds, set().union(*(s["idents"] for s in stmts)) if stmts else set(),
                                               cache_key=f"{cid}:{view_creds.get('user') or ''}")
        # The connection's own admin rules (Connections > Tools): a ceiling
        # over the grant -- block an operation or a table, or hold it for an
        # admin, whatever the person's capability.
        d, org_blocked = _policy.apply_tool_policy(
            d, tool_org_policy or "allowed",
            _policy.stricter(_policy.evaluate_sql_rules(conn_rules or {}, sql, statements=stmts, view_bases=vbases),
                             _policy.evaluate_sql_rules(my_rules, sql, personal=True, statements=stmts, view_bases=vbases))
            if tool == "query" else tool_rule)

        base = {"connection": cname, "tool": tool, "op_class": required,
                "capability": d["capability"], "reason": d["reason"]}

        if org_blocked:
            return _org_blocked(con, user, base, session_id, sql_head=sql[:200])

        if d["decision"] == "deny":
            _policy.audit_event(
                con, "agent", user.get("email", user["sub"]), "tool.decision",
                dict(base, decision="deny", sql_head=sql[:200],
                     grant_id=d.get("grant_id")), session_id=session_id)
            return dict(base, decision="denied", request_access=True,
                        hint="ask your admin, or send /v1/tools/access-request")

        # Each person signs in with their own account (auth_method
        # user_oauth): no sign-in yet -> a one-time link, before anything is
        # held or run; otherwise the call runs with their own token.
        exec_creds, signin_resp = _person_creds(con, cid, ctype, user, str(conn_org), creds, base, session_id,
                                                sql_head=sql[:200])
        if signin_resp:
            return signin_resp

        if d["decision"] == "approve":
            # A retry of the EXACT SAME held call (same session + connection
            # + sql) may already have been decided by an admin since the
            # last attempt — check before creating another stuck pending
            # row. Without this, every retry of an approved call spawned a
            # brand-new pending approval forever, and approving one never
            # actually let anything through (the real bug this replaces).
            existing = _held_lookup(con, user["sub"], cid, "query", {"sql": sql[:2000]})
            if existing:
                eid, estatus, esubject = existing[0]
                if estatus == "approved" and "result" in (esubject or {}):
                    _policy.audit_event(
                        con, "agent", user.get("email", user["sub"]),
                        "tool.decision",
                        dict(base, decision="allow", via="approval",
                             approval_id=eid, sql_head=sql[:200]),
                        session_id=session_id)
                    return dict(base, decision="allowed",
                                result=esubject["result"], approval_id=eid)
                if estatus == "denied":
                    return dict(base, decision="denied",
                                reason="the held call was denied by an admin",
                                approval_id=eid)
                # still pending — fall through to the same "wait" response
                # below without inserting a duplicate row.
                return dict(base, decision="pending_approval",
                            approval_id=eid,
                            hint="still waiting on admin approval — retry "
                                 "after it's decided or continue with "
                                 "something else")

            ap = con.run(
                """insert into kryex.approvals
                       (org_id, kind, subject, requested_by)
                   values (cast(:org as uuid), 'action_approval',
                           cast(:subj as jsonb), cast(:uid as uuid))
                   returning id""",
                org=_approval_org(con, cid), uid=user["sub"],
                subj=json.dumps({"connection_id": cid, "connection": cname,
                                 "tool": tool, "op_class": required,
                                 "sql": sql[:2000],
                                 "session_id": session_id}))
            _notify.new_approval(con, ap[0][0], user)
            _policy.audit_event(
                con, "agent", user.get("email", user["sub"]), "tool.decision",
                dict(base, decision="approve", approval_id=ap[0][0],
                     sql_head=sql[:200]), session_id=session_id)
            return dict(base, decision="pending_approval",
                        approval_id=ap[0][0],
                        hint="an approver has been notified — retry after "
                             "approval or continue with something else")

        # ALLOW — execute against the registered database. db_execute
        # dispatches by connection type (postgres family via pg8000, mysql
        # family via pymysql) and never raises.
        # A call graded READ runs in a read-only transaction: the database
        # itself refuses any write in it (sql_guard layer 4).
        result = _policy.db_execute(ctype, exec_creds, sql, row_cap=_ROW_CAP, read_only=(required == "read"))
        if exec_creds is not creds and not result.get("ok") and _login_refused(str(result.get("error"))):
            from . import connection_signin as _signin
            _signin.mark_rejected(con, cid, user["sub"], str(result.get("error")))
        _policy.audit_event(
            con, "agent", user.get("email", user["sub"]), "tool.decision",
            dict(base, decision="allow", grant_id=d.get("grant_id"),
                 ok=result.get("ok"), sql_head=sql[:200],
                 row_count=result.get("row_count")), session_id=session_id)
        return dict(base, decision="allowed", result=result,
                    grant_id=d.get("grant_id"))


def _approval_view(r) -> dict:
    aid, kind, status, subject, created, decided = r
    subject = subject or {}
    out = {"id": aid, "kind": kind, "status": status, "connection": subject.get("connection"),
           "tool": subject.get("tool"), "op_class": subject.get("op_class"),
           "url": subject.get("url") or None, "query": subject.get("query") or None,
           "sql": (subject.get("sql") or "")[:2000] or None, "capability": subject.get("capability"),
           "created_at": created.isoformat() if created else None,
           "decided_at": decided.isoformat() if decided else None,
           "delivered": bool(subject.get("delivered_at"))}
    return out


@router.get("/v1/approvals/{approval_id}")
def my_approval(approval_id: int, user: dict = Depends(license_user)):
    """One of MY requests: its status (the desktop's fallback check when the
    live stream missed the decision, e.g. after a restart). No result here:
    an approved call's result is delivered by retrying the call with its
    approval_id, so it is audited like any other call."""
    with db() as con:
        rows = con.run("""select id, kind, status, subject, created_at, decided_at from kryex.approvals
                           where id = :i and requested_by = cast(:u as uuid)""", i=approval_id, u=user["sub"])
        if not rows:
            raise HTTPException(404, "approval not found")
        if rows[0][2] == "pending" and con.run(
                "select 1 from kryex.approvals where id = :i and created_at < now() - interval '24 hours'", i=approval_id):
            con.run("update kryex.approvals set status = 'expired' where id = :i and status = 'pending'", i=approval_id)
            rows = con.run("""select id, kind, status, subject, created_at, decided_at from kryex.approvals
                               where id = :i""", i=approval_id)
    return _approval_view(rows[0])


@router.post("/v1/approvals/{approval_id}/withdraw")
def withdraw_my_approval(approval_id: int, user: dict = Depends(license_user)):
    """The person no longer needs it (they stopped the task): a pending
    request is withdrawn, so no admin approves something nobody is waiting for."""
    with db() as con:
        rows = con.run("""update kryex.approvals
                             set status = 'expired', decided_by = 'requester (withdrawn)', decided_at = now()
                           where id = :i and requested_by = cast(:u as uuid) and status = 'pending'
                           returning org_id::text""", i=approval_id, u=user["sub"])
        if rows:
            _policy.audit_event(con, "user", user.get("email", user["sub"]), "approval.withdrawn",
                                {"approval_id": approval_id}, org_id=rows[0][0])
    return {"ok": True, "withdrawn": bool(rows)}


@router.post("/v1/tools/access-request")
def tool_access_request(body: dict, user: dict = Depends(license_user)):
    """Tool counterpart of the model access-request flow: idempotent — one
    pending request per (user, connection)."""
    ref = str(body.get("connection") or "")
    capability = str(body.get("capability") or "read")
    # Business justification for the approver. Enterprise access reviews need
    # a documented reason — capped so a runaway agent/client can't bloat the
    # approval row. Stored on the approval subject so the admin sees WHY.
    reason = str(body.get("reason") or "").strip()[:1000]
    if capability not in _policy.CAP:
        raise HTTPException(400, "bad capability")
    with db() as con:
        _policy.set_audit_org(_user_org(con, user["sub"]))
        row = _find_connection(con, ref, user["sub"])
        if not row:
            raise HTTPException(404, f"unknown connection '{ref}'")
        cid, cname = str(row[0]), row[1]
        pending = con.run(
            """select id from kryex.approvals
                where kind = 'access_request' and status = 'pending'
                  and requested_by = cast(:uid as uuid)
                  and subject->>'connection_id' = :cid""",
            uid=user["sub"], cid=cid)
        if pending:
            return {"ok": True, "status": "already_pending",
                    "approval_id": pending[0][0]}
        subj = {"connection_id": cid, "connection": cname,
                "capability": capability}
        if reason:
            subj["reason"] = reason
        ap = con.run(
            """insert into kryex.approvals
                   (org_id, kind, subject, requested_by)
               values (cast(:org as uuid), 'access_request',
                       cast(:subj as jsonb), cast(:uid as uuid))
               returning id""",
            org=_approval_org(con, cid), uid=user["sub"],
            subj=json.dumps(subj))
        _notify.new_approval(con, ap[0][0], user)
        _policy.audit_event(
            con, "user", user.get("email", user["sub"]),
            "access_request.created",
            {"connection": cname, "capability": capability,
             "reason": reason, "approval_id": ap[0][0]})
    return {"ok": True, "status": "pending", "approval_id": ap[0][0]}


@router.post("/v1/local-tool-denied")
def local_tool_denied(body: dict, user: dict = Depends(license_user)):
    """The desktop calls this AFTER it has already blocked a local tool
    (run_command, etc.) under an org's denied_tools policy — this endpoint
    only records the attempt, it never decides anything. Enforcement is and
    must stay entirely client-side for local tools (see kryex_gateway.py's
    own reasoning: there is no network hop in the path of a local file/shell
    call to intercept), so this is fire-and-forget from the desktop's side —
    a failure here must never block or slow down the agent turn that
    triggered it.

    Logged with the SAME kind/shape ("tool.decision", decision="deny") the
    governed-connection deny path already uses, which is what makes this
    show up in the existing denial_spike anomaly detector for free — no
    detector change needed, it already filters on exactly this shape.
    """
    tool = str(body.get("tool") or "")[:64]
    reason = str(body.get("reason") or "")[:200]
    session_id = str(body.get("session_id") or "") or None
    # "deny_all" (the tool is unusable at all) vs "deny_destructive" (only
    # this specific call matched the destructive-command pattern) — kept
    # distinct in the audit trail so an admin reviewing denials can tell "my
    # blanket block is working" from "the destructive-command net just
    # caught something," which are different signals worth different
    # reactions. Anything else the client sends collapses to "deny_all"
    # rather than rejecting the request — this endpoint only records what
    # already happened locally, it has no basis to validate that value.
    basis = str(body.get("basis") or "deny_all")
    if basis not in ("deny_all", "deny_destructive", "command_rule"):
        basis = "deny_all"
    # command_rule: which admin rule refused it (a category id or a custom pattern).
    rule = str(body.get("rule") or "")[:120] if basis == "command_rule" else ""
    if not tool:
        raise HTTPException(400, "tool required")
    with db() as con:
        _policy.set_audit_org(_user_org(con, user["sub"]))
        _policy.audit_event(
            con, "agent", user.get("email", user["sub"]), "tool.decision",
            {"tool": tool, "decision": "deny", "reason": reason,
             "op_class": "local", "basis": basis, **({"rule": rule} if rule else {})},
            org_id=str(user.get("org_id") or "") or _policy.DEFAULT_ORG,
            session_id=session_id)
    return {"ok": True}
