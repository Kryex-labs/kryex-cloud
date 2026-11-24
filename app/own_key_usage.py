"""Usage of models people run with their OWN provider key (migration 057).

Kryex Code calls such a model directly -- the call never passes through Kryex Server -- so
without this an admin's Insights page shows nothing for it. The desktop reports METADATA ONLY
for each call, in batches:

    POST /v1/usage/own-key   (license auth)
    {"calls": [{"id": "<client uuid>", "ts": "<ISO 8601>", "model": "...", "provider": "...",
                "tokens_in": 0, "tokens_cached": 0, "tokens_cache_write": 0, "tokens_out": 0,
                "duration_ms": 0, "status": "ok"|"error",
                "cost_usd": 0.0012 | null, "cost_source": "openrouter" | null}, ...]}   (at most 200)
    -> {"reporting": true, "accepted": n, "duplicates": n, "rejected": n}
    -> {"reporting": false, "accepted": 0, "duplicates": 0, "rejected": 0}   (org turned it off,
                                                                              or the free-users org)

Never prompts, code, outputs or keys: there is no field for them, and anything else in a call is
ignored. tokens_in is the WHOLE prompt (fresh + cache read + cache write), the gateway's own
convention, so Kryex and own-key rows add up the same way. cost_usd is only ever what the provider
itself reported for that call (e.g. OpenRouter's usage.cost) -- the desktop never estimates one,
and neither does the server.

Idempotent on (user_id, id): a batch retried after a lost response is counted once. Whether an
org collects this is orgs.settings->'kryex_code'->'own_key_usage_reporting' (absent = on, set on
the Code policy page); the free-users org (policy.FREE_ORG) never does -- nobody administers it.
The manifest carries the answer ("own_key_usage_reporting") so the desktop only sends when it is
on, and the admin toggle bumps every member's manifest so desktops learn at once.
"""
import json
import math
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException

from .main import db
from .gateway import license_user
from . import policy as _policy

router = APIRouter()

log = __import__("logging").getLogger("kryex.own_key_usage")
MAX_CALLS = 200
MAX_INT = 2_147_483_647            # the columns are int
FUTURE_SLACK = timedelta(minutes=5)
MAX_AGE = timedelta(days=400)      # older than any Insights range: refused, not stored
_STR_LIMITS = {"id": 100, "model": 200, "provider": 64, "cost_source": 64, "calc_source": 32, "conv_id": 100,
               "turn_id": 100, "kind": 32, "surface": 16, "error": 300}
_UUID = __import__("re").compile(r"^[0-9a-fA-F-]{36}$")
# Migration 094's columns (calc_cost_usd ... key_id): what each call cost by list price, where it came from.
DETAIL_COLS = ("calc_cost_usd", "calc_source", "conv_id", "turn_id", "kind", "surface", "key_id")


def reporting_on(org_id: str, setting) -> bool:
    """The org setting as stored (orgs.settings->'kryex_code'->'own_key_usage_reporting', JSON
    text or a Python bool) -> whether usage is collected. Absent = on. The free plan ALWAYS (nobody administers it;
    Deepak 2026-11-24: "for free users no admin right"); an organization's admin may turn it off for their people."""
    if str(org_id or "") == _policy.FREE_ORG:
        return True
    if setting is None:
        return True
    if isinstance(setting, bool):
        return setting
    return str(setting).strip().lower() not in ("false", "0", "off", "no")


def _int(v) -> int:
    if isinstance(v, bool):
        return 0
    try:
        f = float(v)
    except (TypeError, ValueError):
        return 0
    if not math.isfinite(f) or f <= 0:
        return 0
    return min(int(f), MAX_INT)


def _str(v, limit: int) -> str:
    if v is None or isinstance(v, (dict, list)):
        return ""
    return "".join(ch for ch in str(v) if ch.isprintable()).strip()[:limit]


def _ts(v, now: datetime):
    if not isinstance(v, str) or not v.strip():
        return None
    s = v.strip().replace("Z", "+00:00")
    try:
        t = datetime.fromisoformat(s)
    except ValueError:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    t = t.astimezone(timezone.utc)
    if t > now + FUTURE_SLACK:
        t = now                       # a clock running ahead: the call happened, just not "then"
    if t < now - MAX_AGE:
        return None
    return t


def _cost(v):
    if v is None or isinstance(v, bool):
        return None
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(f) or f < 0 or f >= 1_000_000:
        return None
    return round(f, 10)


def clean_call(c, now: datetime):
    """One reported call -> the row to store, or None when it can't be stored (no id, no model,
    no usable timestamp). Numbers are clamped, strings truncated; nothing raises."""
    if not isinstance(c, dict):
        return None
    cid = _str(c.get("id"), _STR_LIMITS["id"])
    model = _str(c.get("model"), _STR_LIMITS["model"])
    ts = _ts(c.get("ts"), now)
    if not cid or not model or ts is None:
        return None
    tin = _int(c.get("tokens_in"))
    cached = min(_int(c.get("tokens_cached")), tin)
    wrote = min(_int(c.get("tokens_cache_write")), tin)
    cost = _cost(c.get("cost_usd"))
    return {"id": cid, "ts": ts.isoformat(), "model": model,
            "provider": _str(c.get("provider"), _STR_LIMITS["provider"]).lower(),
            "tokens_in": tin, "tokens_cached": cached, "tokens_cache_write": wrote,
            "tokens_out": _int(c.get("tokens_out")), "duration_ms": _int(c.get("duration_ms")),
            "status": "ok" if str(c.get("status") or "").strip().lower() == "ok" else "error",
            "cost_usd": cost,
            "cost_source": (_str(c.get("cost_source"), _STR_LIMITS["cost_source"]).lower() or None) if cost is not None else None,
            "error": _error_reason(c, "ok" if str(c.get("status") or "").strip().lower() == "ok" else "error"),
            **_detail(c)}


_KEYLIKE = __import__("re").compile(r"(sk-[A-Za-z0-9_-]{6,}|nvapi-[A-Za-z0-9_-]{6,}|AIza[A-Za-z0-9_-]{10,}|"
                                    r"gsk_[A-Za-z0-9]{6,}|[A-Za-z0-9_-]{32,})")


def _error_reason(c: dict, status: str):
    """Migration 095: a failed call's short reason (the provider's status / kind / message), anything key-like masked;
    None for a call that worked."""
    if status == "ok":
        return None
    e = _str(c.get("error"), _STR_LIMITS["error"])
    return _KEYLIKE.sub("[…]", e) or None


def _detail(c: dict) -> dict:
    """Migration 094's fields, clamped like the rest (absent -> null)."""
    calc = _cost(c.get("calc_cost_usd"))
    kid = str(c.get("key_id") or "").strip()
    out = {"calc_cost_usd": calc,
           "calc_source": (_str(c.get("calc_source"), _STR_LIMITS["calc_source"]).lower() or "list_price") if calc is not None else None,
           "key_id": kid if _UUID.match(kid) else None}
    for k in ("conv_id", "turn_id", "kind", "surface"):
        out[k] = _str(c.get(k), _STR_LIMITS[k]) or None
    if out["surface"] and out["surface"].lower() not in ("code", "chat"):
        out["surface"] = None
    return out


def _org_and_setting(con, uid: str):
    rows = con.run("""select coalesce(p.org_id, cast(:d as uuid))::text,
                             o.settings->'kryex_code'->>'own_key_usage_reporting'
                        from kryex.profiles p
                        left join kryex.orgs o on o.id = coalesce(p.org_id, cast(:d as uuid))
                       where p.user_id = cast(:u as uuid)""", u=uid, d=_policy.DEFAULT_ORG)
    if not rows:
        return _policy.DEFAULT_ORG, None
    return rows[0][0], rows[0][1]


def insert_rows(con, uid: str, org: str, rows: list, client: str) -> int:
    """Store cleaned calls (idempotent on the call id). Uses migration 086's client column and 094's detail columns when
    they're there; before them, the row is stored exactly as it always was. -> how many were new."""
    from . import client_filter as _cf
    with_client = _cf.has_column(con, "own_key_usage", "client")
    with_detail = _cf.has_column(con, "own_key_usage", "calc_cost_usd")
    with_error = _cf.has_column(con, "own_key_usage", "error")
    dcols = ", " + ", ".join(DETAIL_COLS) if with_detail else ""
    dsel = (", r.calc_cost_usd, r.calc_source, r.conv_id, r.turn_id, r.kind, r.surface, r.key_id") if with_detail else ""
    dtypes = (", calc_cost_usd numeric, calc_source text, conv_id text, turn_id text, kind text, surface text, key_id uuid"
              ) if with_detail else ""
    if with_error:
        dcols += ", error"
        dsel += ", r.error"
        dtypes += ", error text"
    ins = con.run(
        f"""insert into kryex.own_key_usage
               (user_id, org_id, client_call_id, ts, model, provider, tokens_in, tokens_cached,
                tokens_cache_write, tokens_out, duration_ms, status, cost_usd, cost_source
                {", client" if with_client else ""}{dcols})
           select cast(:u as uuid), cast(:o as uuid), r.id, r.ts, r.model, r.provider, r.tokens_in,
                  r.tokens_cached, r.tokens_cache_write, r.tokens_out, r.duration_ms, r.status,
                  r.cost_usd, r.cost_source {", cast(:cl as text)" if with_client else ""}{dsel}
             from jsonb_to_recordset(cast(:rows as jsonb)) as r(
                  id text, ts timestamptz, model text, provider text, tokens_in int, tokens_cached int,
                  tokens_cache_write int, tokens_out int, duration_ms int, status text,
                  cost_usd numeric, cost_source text{dtypes})
           on conflict (user_id, client_call_id) do nothing
           returning 1""", u=uid, o=org, rows=json.dumps(rows), **({"cl": client} if with_client else {}))
    return len(ins)


def record_server_call(uid: str, model_key: str, tin: int, tout: int, ms: int, status: str, bd: dict | None,
                       cached=None, cache_write=None, cost=None, cost_source=None) -> None:
    """A call the cloud itself made with the person's own key (Kryex Chat, or an account model through the gateway):
    the same row the desktop reports for its direct calls, so every own-key call is counted once, wherever it ran.
    The list-price figure when the provider sent no cost. Never raises."""
    try:
        import uuid as _uuid
        from datetime import datetime, timezone
        from .main import db
        bd = bd or {}
        parts = str(model_key or "").split(":", 2)
        provider, model = (parts[1], parts[2]) if len(parts) == 3 else ("", str(model_key or ""))
        calc = None
        if cost is None and status == "ok":
            try:
                from .chat import prices as _prices
                calc = _prices.calculated(provider, model, {"prompt_tokens": tin, "completion_tokens": tout,
                                                            "prompt_tokens_details": {"cached_tokens": cached or 0,
                                                                                      "cache_write_tokens": cache_write or 0}},
                                          base_url=bd.get("base_url") or "")
            except Exception:
                calc = None
        call = {"id": "srv_" + _uuid.uuid4().hex, "ts": datetime.now(timezone.utc).isoformat(), "model": model[:200],
                "provider": provider, "tokens_in": tin, "tokens_cached": cached or 0, "tokens_cache_write": cache_write or 0,
                "tokens_out": tout, "duration_ms": ms, "status": "ok" if status == "ok" else "error",
                "cost_usd": cost, "cost_source": cost_source, "calc_cost_usd": calc, "calc_source": "list_price" if calc is not None else None,
                "conv_id": bd.get("conv_id"), "turn_id": bd.get("turn_id"), "kind": bd.get("kind") or "reply",
                "surface": bd.get("surface"), "key_id": bd.get("key_id"), "error": bd.get("error")}
        row = clean_call(call, datetime.now(timezone.utc))
        if not row:
            return
        with db() as con:
            org, setting = _org_and_setting(con, uid)
            if not reporting_on(org, setting):
                return
            insert_rows(con, uid, org, [row], bd.get("client") or "chat")
    except Exception as e:
        log.info("own-key usage not recorded: %s", type(e).__name__)


@router.post("/v1/usage/own-key")
def report_own_key_usage(body: dict, user: dict = Depends(license_user)):
    calls = body.get("calls") if isinstance(body, dict) else None
    if not isinstance(calls, list):
        raise HTTPException(422, "calls must be a list")
    if len(calls) > MAX_CALLS:
        raise HTTPException(422, f"at most {MAX_CALLS} calls per request")
    uid = user["sub"]
    with db() as con:
        org, setting = _org_and_setting(con, uid)
        if not reporting_on(org, setting):
            return {"reporting": False, "accepted": 0, "duplicates": 0, "rejected": 0}
        now = datetime.now(timezone.utc)
        rows, seen, rejected = [], set(), 0
        for c in calls:
            r = clean_call(c, now)
            if r is None:
                rejected += 1
                continue
            if r["id"] in seen:            # the same call twice in one batch counts once
                continue
            seen.add(r["id"])
            rows.append(r)
        accepted = 0
        if rows:
            # Which app reported them (desktop app or web machine, from the licence): migration 086,
            # app/client_filter.py. Before the migration, the row is stored exactly as it always was.
            from . import client_filter as _cf
            accepted = insert_rows(con, uid, org, rows, _cf.client_of_claims(user))
    return {"reporting": True, "accepted": accepted, "duplicates": len(calls) - rejected - accepted,
            "rejected": rejected}
