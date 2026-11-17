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

MAX_CALLS = 200
MAX_INT = 2_147_483_647            # the columns are int
FUTURE_SLACK = timedelta(minutes=5)
MAX_AGE = timedelta(days=400)      # older than any Insights range: refused, not stored
_STR_LIMITS = {"id": 100, "model": 200, "provider": 64, "cost_source": 64}


def reporting_on(org_id: str, setting) -> bool:
    """The org setting as stored (orgs.settings->'kryex_code'->'own_key_usage_reporting', JSON
    text or a Python bool) -> whether usage is collected. Absent = on; never for FREE_ORG."""
    if str(org_id or "") == _policy.FREE_ORG:
        return False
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
            "cost_source": (_str(c.get("cost_source"), _STR_LIMITS["cost_source"]).lower() or None) if cost is not None else None}


def _org_and_setting(con, uid: str):
    rows = con.run("""select coalesce(p.org_id, cast(:d as uuid))::text,
                             o.settings->'kryex_code'->>'own_key_usage_reporting'
                        from kryex.profiles p
                        left join kryex.orgs o on o.id = coalesce(p.org_id, cast(:d as uuid))
                       where p.user_id = cast(:u as uuid)""", u=uid, d=_policy.DEFAULT_ORG)
    if not rows:
        return _policy.DEFAULT_ORG, None
    return rows[0][0], rows[0][1]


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
            with_client = _cf.has_column(con, "own_key_usage", "client")
            ins = con.run(
                f"""insert into kryex.own_key_usage
                       (user_id, org_id, client_call_id, ts, model, provider, tokens_in, tokens_cached,
                        tokens_cache_write, tokens_out, duration_ms, status, cost_usd, cost_source
                        {", client" if with_client else ""})
                   select cast(:u as uuid), cast(:o as uuid), r.id, r.ts, r.model, r.provider, r.tokens_in,
                          r.tokens_cached, r.tokens_cache_write, r.tokens_out, r.duration_ms, r.status,
                          r.cost_usd, r.cost_source {", cast(:cl as text)" if with_client else ""}
                     from jsonb_to_recordset(cast(:rows as jsonb)) as r(
                          id text, ts timestamptz, model text, provider text, tokens_in int, tokens_cached int,
                          tokens_cache_write int, tokens_out int, duration_ms int, status text,
                          cost_usd numeric, cost_source text)
                   on conflict (user_id, client_call_id) do nothing
                   returning 1""", u=uid, o=org, rows=json.dumps(rows),
                **({"cl": _cf.client_of_claims(user)} if with_client else {}))
            accepted = len(ins)
    return {"reporting": True, "accepted": accepted, "duplicates": len(calls) - rejected - accepted,
            "rejected": rejected}
