"""Organization-wide web search key, used through Kryex Server (migration 057).

An org admin stores ONE search key (Brave or Tavily) on the Code policy page. It is sealed with the
org's data key (crypto_vault.seal_value) and never leaves the server: employees' desktops search by
calling

    POST /v1/search   (license auth)
    {"query": "1-400 chars", "max_results": 1-10 (default 5), "freshness": "day"|"week"|"month"|"year" (optional)}
    -> {"provider": "brave"|"tavily", "results": [{"title", "url", "snippet", "published": str|null}]}
    409 {"detail": "no org search key"}   none configured, turned off, or the free-users org
    429 (Retry-After: seconds)            this person's per-minute or per-day allowance is used up
    502 {"detail": "search provider error: ..."}   the provider refused or failed (never the key)

Admin side (org admin, audited, the key is never returned -- only its last 4 characters):
    GET    /admin/web-search
    PUT    /admin/web-search          {"provider", "api_key"? (omit = keep the stored key), "enabled"}
    DELETE /admin/web-search
    POST   /admin/web-search/test     {"provider"?, "api_key"?}  one real 1-result search with the given
                                      (or stored) key -> {"ok": bool, "provider", "results"|"error", "took_ms"}

The manifest carries {"org_search": {"available": bool, "provider": ...}} so the desktop knows to use
/v1/search; every change bumps the org's manifests. Searches are counted per person per day in
kryex.org_search_usage -- never the query text.
"""
import re
import threading
import time
from collections import deque
from datetime import date, datetime, timedelta, timezone

import requests
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from .main import db
from .gateway import license_user
from . import admin_api as _adm
from . import crypto_vault as _vault
from . import policy as _policy

router = APIRouter()          # /v1/search (desktop)
admin_router = APIRouter(prefix="/admin")

PROVIDERS = {"brave": "Brave Search", "tavily": "Tavily"}
FRESHNESS = ("day", "week", "month", "year")
BRAVE_URL = "https://api.search.brave.com/res/v1/web/search"
TAVILY_URL = "https://api.tavily.com/search"
_TIMEOUT = (5, 15)
NO_KEY = "no org search key"

# Per person, per server instance (in memory: acceptable, and a restart only ever loosens it).
PER_MINUTE = 30
PER_DAY = 1000


class UpstreamError(Exception):
    pass


# ── Rate limit ───────────────────────────────────────────────────────────────
_RL_LOCK = threading.Lock()
_RL_MINUTE: dict = {}       # user_id -> deque of monotonic-ish timestamps (time.time())
_RL_DAY: dict = {}          # (user_id, utc day) -> count


def _rate_check(uid: str):
    """None when this search may go ahead (and it is counted), else seconds to wait."""
    now = time.time()
    today = datetime.now(timezone.utc).date()
    with _RL_LOCK:
        q = _RL_MINUTE.setdefault(uid, deque())
        while q and q[0] <= now - 60:
            q.popleft()
        if _RL_DAY.get((uid, today), 0) >= PER_DAY:
            midnight = datetime.combine(today + timedelta(days=1), datetime.min.time(), tzinfo=timezone.utc)
            return max(1, int(midnight.timestamp() - now) + 1)
        if len(q) >= PER_MINUTE:
            return max(1, int(q[0] + 60 - now) + 1)
        q.append(now)
        _RL_DAY[(uid, today)] = _RL_DAY.get((uid, today), 0) + 1
        if len(_RL_DAY) > 50_000:                       # yesterday's counters are never read again
            for k in [k for k in _RL_DAY if k[1] != today]:
                _RL_DAY.pop(k, None)
        return None


def reset_rate_limits():
    with _RL_LOCK:
        _RL_MINUTE.clear()
        _RL_DAY.clear()


# ── Providers ────────────────────────────────────────────────────────────────
_TAG_RX = re.compile(r"<[^>]+>")


def _text(v, limit: int) -> str:
    if not isinstance(v, str):
        return ""
    s = _TAG_RX.sub("", v)
    for a, b in (("&quot;", '"'), ("&#39;", "'"), ("&amp;", "&"), ("&lt;", "<"), ("&gt;", ">")):
        s = s.replace(a, b)
    return " ".join(s.split())[:limit]


def _scrub(msg: str, key: str) -> str:
    msg = str(msg or "")
    if key:
        msg = msg.replace(key, "••••")
        if len(key) > 8:
            msg = msg.replace(key[:8], "••••")
    return " ".join(msg.split())[:200]


def _provider_message(r) -> str:
    try:
        j = r.json()
    except Exception:
        return (r.text or "").strip()[:200] or f"HTTP {r.status_code}"
    if isinstance(j, dict):
        err = j.get("error")
        if isinstance(err, dict):
            return str(err.get("detail") or err.get("message") or err.get("code") or err)
        if isinstance(err, str):
            return err
        det = j.get("detail")
        if isinstance(det, dict):
            return str(det.get("error") or det.get("message") or det)
        if det:
            return str(det)
        if j.get("message"):
            return str(j["message"])
    return f"HTTP {r.status_code}"


def _result(title, url, snippet, published):
    url = url if isinstance(url, str) and url.startswith(("http://", "https://")) else ""
    if not url:
        return None
    pub = published if isinstance(published, str) and published.strip() else None
    return {"title": _text(title, 300) or url[:300], "url": url[:2000], "snippet": _text(snippet, 1000),
            "published": pub[:64] if pub else None}


def search_with(provider: str, key: str, query: str, max_results: int = 5, freshness: str = "") -> list:
    """One search at the provider. Raises UpstreamError(message without the key)."""
    try:
        if provider == "brave":
            params = {"q": query, "count": max_results}
            if freshness:
                params["freshness"] = {"day": "pd", "week": "pw", "month": "pm", "year": "py"}[freshness]
            r = requests.get(BRAVE_URL, params=params, timeout=_TIMEOUT,
                             headers={"Accept": "application/json", "X-Subscription-Token": key})
        elif provider == "tavily":
            payload = {"api_key": key, "query": query, "max_results": max_results,
                       "search_depth": "basic", "topic": "general"}
            if freshness:
                payload["time_range"] = freshness
            r = requests.post(TAVILY_URL, json=payload, timeout=_TIMEOUT)
        else:
            raise UpstreamError(f"unknown provider {provider!r}")
    except UpstreamError:
        raise
    except requests.Timeout:
        raise UpstreamError("the search provider did not answer in time")
    except Exception as e:
        raise UpstreamError(_scrub(f"could not reach the search provider ({type(e).__name__})", key))
    if r.status_code != 200:
        raise UpstreamError(_scrub(f"{PROVIDERS.get(provider, provider)} said: {_provider_message(r)} (HTTP {r.status_code})", key))
    try:
        j = r.json()
    except Exception:
        raise UpstreamError("the search provider sent an unreadable answer")
    out = []
    if provider == "brave":
        items = ((j or {}).get("web") or {}).get("results") or []
        for it in items if isinstance(items, list) else []:
            if isinstance(it, dict):
                x = _result(it.get("title"), it.get("url"), it.get("description"), it.get("page_age") or it.get("age"))
                if x:
                    out.append(x)
    else:
        items = (j or {}).get("results") or []
        for it in items if isinstance(items, list) else []:
            if isinstance(it, dict):
                x = _result(it.get("title"), it.get("url"), it.get("content"), it.get("published_date"))
                if x:
                    out.append(x)
    return out[:max_results]


# ── Stored settings ──────────────────────────────────────────────────────────
def _row(con, oid: str):
    r = con.run("""select provider, api_key, enabled, updated_by, updated_at
                     from kryex.org_search_settings where org_id = cast(:o as uuid)""", o=oid)
    return r[0] if r else None


def _hint(key: str) -> str:
    return ("••••" + key[-4:]) if key and len(key) > 4 else ("••••" if key else "")


def _member_ids(con, oid: str) -> list:
    return [r[0] for r in con.run(f"select p.user_id::text from kryex.profiles p where {_adm._ORG_SCOPE}",
                                  **_adm._org_args(oid))]


def _view(con, oid: str) -> dict:
    row = _row(con, oid)
    key = ""
    if row:
        try:
            key = _vault.open_value(con, oid, row[1] or "")
        except Exception:
            key = ""
    usage = con.run("""select coalesce(sum(searches), 0), coalesce(sum(errors), 0)
                         from kryex.org_search_usage
                        where org_id = cast(:o as uuid) and day > current_date - 30""", o=oid)[0]
    return {"org_id": oid, "available": oid != _policy.FREE_ORG,
            "configured": bool(row and row[1]), "provider": row[0] if row else None,
            "key_hint": _hint(key) if row else "", "key_readable": bool(key) if row else None,
            "enabled": bool(row[2]) if row else False,
            "updated_by": row[3] if row else "", "updated_at": row[4].isoformat() if row and row[4] else None,
            "providers": [{"id": k, "label": v} for k, v in PROVIDERS.items()],
            "usage_30d": {"searches": int(usage[0] or 0), "errors": int(usage[1] or 0)},
            "limits": {"per_minute": PER_MINUTE, "per_day": PER_DAY}}


def _clean_key(v) -> str:
    k = (v or "").strip() if isinstance(v, str) else ""
    if k and (len(k) < 8 or len(k) > 512 or any(ch.isspace() for ch in k) or _vault.is_sealed(k)):
        raise HTTPException(422, "That doesn't look like an API key")
    return k


def _clean_provider(v) -> str:
    p = (v or "").strip().lower() if isinstance(v, str) else ""
    if p not in PROVIDERS:
        raise HTTPException(422, f"provider must be one of {', '.join(PROVIDERS)}")
    return p


class WebSearchBody(BaseModel):
    provider: str
    api_key: str | None = None      # None / "" = keep the stored key
    enabled: bool = True


class WebSearchTestBody(BaseModel):
    provider: str | None = None
    api_key: str | None = None


@admin_router.get("/web-search")
def get_web_search(admin: dict = Depends(_adm.admin_auth)):
    with db() as con:
        oid = _adm._caller_org(con, admin)
        return _view(con, oid)


@admin_router.put("/web-search")
def put_web_search(body: WebSearchBody, admin: dict = Depends(_adm.admin_auth)):
    provider = _clean_provider(body.provider)
    key = _clean_key(body.api_key)
    with db() as con:
        oid = _adm._caller_org(con, admin)
        if not oid:
            raise HTTPException(404, "no organization found")
        if oid == _policy.FREE_ORG:
            raise HTTPException(409, "Web search through Kryex Server isn't available for the free-users organization")
        row = _row(con, oid)
        if not key and not (row and row[1]):
            raise HTTPException(422, "Enter the API key")
        try:
            sealed = _vault.seal_value(con, oid, key) if key else row[1]
        except Exception:
            raise HTTPException(503, "Kryex Server can't encrypt the key right now, so it was not saved")
        if key and not _vault.is_sealed(sealed):
            raise HTTPException(503, "Kryex Server can't encrypt the key right now, so it was not saved")
        who = _adm.get_current_admin_email(admin)
        con.run("""insert into kryex.org_search_settings (org_id, provider, api_key, enabled, updated_by, updated_at)
                   values (cast(:o as uuid), :p, :k, :e, :w, now())
                   on conflict (org_id) do update
                     set provider = excluded.provider, api_key = excluded.api_key, enabled = excluded.enabled,
                         updated_by = excluded.updated_by, updated_at = now()""",
                o=oid, p=provider, k=sealed, e=bool(body.enabled), w=who)
        _policy.audit_event(con, "admin", who, "web_search.updated",
                            {"org_id": oid, "provider": provider, "enabled": bool(body.enabled),
                             "key_changed": bool(key), **({"key_hint": _hint(key)} if key else {})}, org_id=oid)
        _policy.bump_manifests(con, _member_ids(con, oid))
        return _view(con, oid)


@admin_router.delete("/web-search")
def delete_web_search(admin: dict = Depends(_adm.admin_auth)):
    with db() as con:
        oid = _adm._caller_org(con, admin)
        gone = con.run("delete from kryex.org_search_settings where org_id = cast(:o as uuid) returning provider", o=oid)
        if gone:
            _policy.audit_event(con, "admin", _adm.get_current_admin_email(admin), "web_search.removed",
                                {"org_id": oid, "provider": gone[0][0]}, org_id=oid)
            _policy.bump_manifests(con, _member_ids(con, oid))
        return _view(con, oid)


@admin_router.post("/web-search/test")
def test_web_search(body: WebSearchTestBody, admin: dict = Depends(_adm.admin_auth)):
    key = _clean_key(body.api_key)
    with db() as con:
        oid = _adm._caller_org(con, admin)
        row = _row(con, oid)
        provider = _clean_provider(body.provider) if body.provider else (row[0] if row else "")
        if not provider:
            raise HTTPException(422, "Pick a provider")
        if not key:
            if not (row and row[1]):
                raise HTTPException(422, "Enter the API key to test")
            try:
                key = _vault.open_value(con, oid, row[1])
            except Exception:
                return {"ok": False, "provider": provider, "error": "The stored key can't be read. Enter it again."}
    t0 = time.time()
    try:
        n = len(search_with(provider, key, "Kryex", max_results=1))
    except UpstreamError as e:
        return {"ok": False, "provider": provider, "error": _scrub(str(e), key), "took_ms": int((time.time() - t0) * 1000)}
    return {"ok": True, "provider": provider, "results": n, "took_ms": int((time.time() - t0) * 1000)}


# ── Desktop ──────────────────────────────────────────────────────────────────
def _caller_key(con, uid: str):
    """(org_id, provider, key) for the caller's org, or raises the 409."""
    rows = con.run("""select coalesce(p.org_id, cast(:d as uuid))::text, s.provider, s.api_key, s.enabled
                        from kryex.profiles p
                        left join kryex.org_search_settings s on s.org_id = coalesce(p.org_id, cast(:d as uuid))
                       where p.user_id = cast(:u as uuid)""", u=uid, d=_policy.DEFAULT_ORG)
    if not rows or rows[0][0] == _policy.FREE_ORG or not rows[0][1] or not rows[0][2] or not rows[0][3]:
        raise HTTPException(409, NO_KEY)
    org, provider, sealed = rows[0][0], rows[0][1], rows[0][2]
    try:
        key = _vault.open_value(con, org, sealed)
    except Exception:
        raise HTTPException(409, NO_KEY)
    if not key:
        raise HTTPException(409, NO_KEY)
    return org, provider, key


def _count(org: str, uid: str, ok: bool) -> None:
    try:
        with db() as con:
            con.run("""insert into kryex.org_search_usage (org_id, user_id, day, searches, errors)
                       values (cast(:o as uuid), cast(:u as uuid), :d, 1, :e)
                       on conflict (org_id, user_id, day)
                       do update set searches = kryex.org_search_usage.searches + 1,
                                     errors = kryex.org_search_usage.errors + excluded.errors""",
                    o=org, u=uid, d=datetime.now(timezone.utc).date(), e=0 if ok else 1)
    except Exception:
        pass   # counting must never fail a search


@router.post("/v1/search")
def org_search(body: dict, user: dict = Depends(license_user)):
    body = body if isinstance(body, dict) else {}
    query = body.get("query")
    query = " ".join(query.split()) if isinstance(query, str) else ""
    if not 1 <= len(query) <= 400:
        raise HTTPException(422, "query must be 1-400 characters")
    mr = body.get("max_results", 5)
    if isinstance(mr, bool) or not isinstance(mr, int) or not 1 <= mr <= 10:
        raise HTTPException(422, "max_results must be a whole number from 1 to 10")
    fresh = body.get("freshness") or ""
    if fresh and fresh not in FRESHNESS:
        raise HTTPException(422, f"freshness must be one of {', '.join(FRESHNESS)}")
    uid = user["sub"]
    with db() as con:
        org, provider, key = _caller_key(con, uid)
    wait = _rate_check(uid)
    if wait is not None:
        return JSONResponse({"detail": "search limit reached, try again shortly"}, status_code=429,
                            headers={"Retry-After": str(wait)})
    try:
        results = search_with(provider, key, query, mr, fresh)
    except UpstreamError as e:
        _count(org, uid, False)
        raise HTTPException(502, f"search provider error: {_scrub(str(e), key)}")
    _count(org, uid, True)
    return {"provider": provider, "results": results}
