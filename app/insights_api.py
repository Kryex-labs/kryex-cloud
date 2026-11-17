"""Insights: who is using which model, how much, and who is most / least active.

One read-only endpoint (plus its CSV export) that consolidates what the console
used to spread over Usage, Users, LLM config's usage panel and the staff
Sign-ups page:

    GET /admin/insights          the whole page in one JSON
    GET /admin/insights/export   the same filters, per-person rows as CSV

Who sees what (enforced here, never by the client):
  * an org admin sees ONLY the members of the org their own session resolved
    (admin_api._verify_admin_bearer / the legacy token's default org). Asking
    for any other org is a 403, never a silent substitution.
  * Kryex staff (a live kryex.platform_admins row, or the platform break-glass
    token) may pick any org, the free-users org (policy.FREE_ORG), or 'all'.

What "active" means: at least one gateway model call in the period (the only
signal that says a model was used). Governed tool calls (audit_events
'tool.decision'), device last-seen and the last sign-in are reported next to
it, so an admin can tell "around, but not using our models" from "gone".

Speed: every number comes from ONE set-based SQL statement (CTEs over the
usage rows in [previous period start, period end), aggregated per person, per
model, per day and per person x model) that returns a single JSON document --
one database round trip regardless of how many members or models there are.
The usage scan is driven by gateway_usage_user_ts_idx (user_id, ts) for an org,
and gateway_usage_model_ts_idx (model, ts) when a model is picked.

Source (migration 057): calls people made with their OWN model key are reported by
the desktop (metadata only, app/own_key_usage.py) into kryex.own_key_usage. The
`source` filter picks all | kryex | own; own-key rows join the same usage scan as
a UNION ALL (driven by own_key_usage_user_ts_idx), so they count toward active
people, calls, tokens and every table, under the model key "own:<model>". The
only money shown is what a provider itself reported for an own-key call
(cost_usd) -- never an estimate. With source=kryex the own-key table is not
touched at all, so that view costs exactly what it did before.
"""
import hmac
import csv
import io
import re
import time
import uuid as _uuid
from datetime import date, datetime, time as dtime, timedelta, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from fastapi.responses import Response

from .main import db, verify_supabase_bearer, DEFAULT_TIER
from . import admin_api as _adm
from . import platform_api as _plat
from . import policy as _policy

router = APIRouter(prefix="/admin")

MAX_DAYS = 366
DEFAULT_DAYS = 30
MAX_LIMIT = 500
SORTS = ("tokens", "calls", "last_active", "active_days", "email")
ACTIVITY = ("all", "active", "inactive")
SOURCES = ("all", "kryex", "own")
SOURCE_LABELS = {"all": "All", "kryex": "Kryex models", "own": "Own keys"}
OWN_PREFIX = "own:"
TOP_N = 5
NEVER_ACTIVE_N = 50
MATRIX_USERS = 10
MATRIX_MODELS = 8


# ── Who is asking ────────────────────────────────────────────────────────────
def insights_auth(x_admin_token: str = Header(None), authorization: str = Header(None),
                  x_admin_org: str = Header(None), x_platform_token: str = Header(None)) -> dict:
    """{email, user_id, org_id, staff}. org_id is the org this person's own
    console session resolves to ('' for staff who administer no org).

    Staff are recognised the same way platform_api.platform_admin_auth does it
    (a live kryex.platform_admins row behind a verified Supabase session, or
    the platform break-glass token). Everyone else goes through admin_auth
    unchanged, so an org admin's identity and org come from exactly the code
    every other /admin endpoint trusts."""
    if x_platform_token and _plat.PLATFORM_ADMIN_TOKEN and hmac.compare_digest(x_platform_token.encode(), _plat.PLATFORM_ADMIN_TOKEN.encode()):
        return {"email": "platform", "user_id": None, "org_id": "", "staff": True}
    if authorization and authorization.startswith("Bearer ") and not x_admin_token:
        token = authorization[7:]
        ident = verify_supabase_bearer(token)       # cached for 60 s (main.py), so the fallback below is free
        with db() as con:
            staff = bool(con.run("""select 1 from kryex.platform_admins
                                     where user_id = cast(:u as uuid) and status <> 'revoked'""",
                                 u=ident["user_id"]))
            if staff:
                from . import console_auth
                console_auth.console_gate(con, ident["user_id"], ident["email"], ident.get("session_id", ""))
        if staff:
            org = ""
            try:   # staff who also administer an org land on it by default
                org = _adm._verify_admin_bearer(token, org_hint=x_admin_org or "").get("org_id") or ""
            except HTTPException:
                org = ""
            return {"email": ident["email"], "user_id": ident["user_id"], "org_id": org, "staff": True}
    a = _adm.admin_auth(x_admin_token=x_admin_token, authorization=authorization, x_admin_org=x_admin_org)
    return {"email": a["email"], "user_id": a.get("user_id"), "org_id": a.get("org_id") or "", "staff": False}


# ── Parameters ───────────────────────────────────────────────────────────────
def _day(v: str, name: str) -> date:
    try:
        return date.fromisoformat(str(v).strip()[:10])
    except Exception:
        raise HTTPException(422, f"{name} must be a date like 2026-09-25")


def _range(frm: str, to: str):
    """Inclusive UTC days. Defaults to the last 30 days. Never refuses a range:
    a future end is pulled back to today, reversed ends are swapped, and more
    than 366 days keeps the most recent 366 (clamped=True says so)."""
    today = datetime.now(timezone.utc).date()
    clamped = False
    d_end = _day(to, "to") if to else today
    if d_end > today:
        d_end, clamped = today, True
    d_start = _day(frm, "from") if frm else d_end - timedelta(days=DEFAULT_DAYS - 1)
    if d_start > d_end:
        d_start, d_end, clamped = d_end, d_start, True
    if (d_end - d_start).days + 1 > MAX_DAYS:
        d_start, clamped = d_end - timedelta(days=MAX_DAYS - 1), True
    return d_start, d_end, clamped


def _ts(d: date) -> datetime:
    return datetime.combine(d, dtime.min, tzinfo=timezone.utc)


def _is_uuid(v: str) -> bool:
    try:
        _uuid.UUID(str(v))
        return True
    except Exception:
        return False


def _resolve_org(who: dict, org: str) -> str:
    """'all' or one org id. Org admins: their own org, always."""
    org = (org or "").strip()
    own = who.get("org_id") or ""
    if not who.get("staff"):
        if org and org != own:
            raise HTTPException(403, "Only Kryex staff can view other organizations")
        return own or _policy.DEFAULT_ORG
    if org == "all" or (not org and not own):
        return "all"
    if not org:
        return own
    if not _is_uuid(org):
        raise HTTPException(422, "org must be an organization id or 'all'")
    return org


def _like(s: str) -> str:
    return "%" + re.sub(r"([\\%_])", r"\\\1", s.lower()) + "%"


# ── The one query ────────────────────────────────────────────────────────────
def _query(con, oid: str, d_start: date, d_end: date, model: str, user: str, group: str,
           staff: bool, source: str = "all", partner_ids: list | None = None, client: str = "",
           surface: str = "") -> dict:
    span = (d_end - d_start).days + 1
    s, e = _ts(d_start), _ts(d_end + timedelta(days=1))
    ps = _ts(d_start - timedelta(days=span))
    args = {"s": s, "e": e, "ps": ps, "default_org": _policy.DEFAULT_ORG, "mn": MATRIX_USERS}
    scope = "true"
    if oid != "all":
        scope = ("(p.org_id = cast(:org as uuid) or (p.org_id is null "
                 "and cast(:org as uuid) = cast(:default_org as uuid)))")
        args["org"] = oid
    extra = ""
    if user:
        if _is_uuid(user):
            extra += " and p.user_id = cast(:usr as uuid)"
            args["usr"] = user
        else:
            extra += (" and (lower(p.email) like :usr escape '\\'"
                      " or lower(coalesce(nullif(p.display_name, ''), p.full_name, '')) like :usr escape '\\')")
            args["usr"] = _like(user)
    if group:
        extra += (" and exists (select 1 from kryex.group_members gm join kryex.groups gr on gr.id = gm.group_id"
                  " where gm.user_id = p.user_id and gm.group_id = cast(:grp as uuid)"
                  " and gr.org_id = cast(:org as uuid))")
        args["grp"] = group
    if partner_ids is not None:           # a design-partner group (app/partner_groups.py): its accounts only
        extra += " and p.user_id = any(cast(:pids as uuid[]))"
        args["pids"] = partner_ids or ["00000000-0000-0000-0000-000000000000"]
    # Desktop | Web (app/client_filter.py): the people who use that app, and only that app's calls.
    from . import client_filter as _cf
    cscope, cargs = _cf.person_scope(client, "p.user_id", con)
    extra += cscope
    args.update(cargs)
    gclient = oclient = ""
    if client:
        if _cf.has_column(con, "gateway_usage", "client"):
            gclient, ga = _cf.usage_scope(client, surface, "g")
            args.update(ga)
        if _cf.has_column(con, "own_key_usage", "client"):
            oclient, oa = _cf.usage_scope(client, "", "o")
            args.update(oa)
        if surface:
            oclient += " and false"        # own-key calls never say Chat or Code
    own_model = model.startswith(OWN_PREFIX)
    use_kryex = source in ("all", "kryex") and not own_model
    use_own = source in ("all", "own") and not (model and not own_model)
    mfilter = ""
    if model and not own_model:
        mfilter = " and g.model = :model"
        args["model"] = model
    if not use_kryex:
        mfilter += " and false"            # keeps the row shape when only own-key rows are wanted (or none)
    ev_sql = f"""
        select g.user_id, g.ts, g.model, g.tokens_in, g.tokens_out, g.status, 'kryex'::text as src,
               null::numeric as cost
          from kryex.gateway_usage g
         where g.user_id in (select user_id from mem) and g.ts >= :ps and g.ts < :e{mfilter}{gclient}"""
    if use_own:
        ofilter = ""
        if own_model:
            ofilter = " and o.model = :omodel"
            args["omodel"] = model[len(OWN_PREFIX):]
        ev_sql += f"""
        union all
        select o.user_id, o.ts, '{OWN_PREFIX}' || o.model, o.tokens_in, o.tokens_out, o.status, 'own'::text,
               o.cost_usd
          from kryex.own_key_usage o
         where o.user_id in (select user_id from mem) and o.ts >= :ps and o.ts < :e{ofilter}{oclient}"""
    last_call = ("(select max(g.ts) from kryex.gateway_usage g where g.user_id = m.user_id)" if source == "kryex" else
                 """greatest((select max(g.ts) from kryex.gateway_usage g where g.user_id = m.user_id),
                                       (select max(o.ts) from kryex.own_key_usage o where o.user_id = m.user_id))""")
    with_tools = not model

    tools_cte = """,
    tl as (select m.user_id, (a.ts at time zone 'utc')::date as d, a.ts >= :s as cur
             from kryex.audit_events a
             join mem m on lower(a.actor_id) = lower(m.email)
                       and a.org_id = coalesce(m.org_id, cast(:default_org as uuid))
            where a.kind = 'tool.decision' and a.ts >= :ps and a.ts < :e),
    tu as (select user_id, count(*) as n from tl where cur group by user_id)""" if with_tools else ""
    tools_join = "left join tu on tu.user_id = m.user_id" if with_tools else ""
    tools_col = "coalesce(tu.n, 0)" if with_tools else "null"
    tools_sel = """,
        'tool_days', (select coalesce(json_agg(json_build_array(d, n) order by d), '[]'::json)
                        from (select d, count(*) as n from tl where cur group by d) x),
        'tool_prev', (select count(*) from tl where not cur)""" if with_tools else ""
    groups_sel = """,
        'groups', (select coalesce(json_agg(json_build_object('id', gr.id, 'name', gr.name) order by lower(gr.name)), '[]'::json)
                     from kryex.groups gr where gr.org_id = cast(:org as uuid))""" if oid != "all" else ""
    orgs_sel = """,
        'orgs', (select coalesce(json_agg(json_build_array(o.id, o.name,
                        (select count(*) from kryex.profiles p
                          where p.org_id = o.id or (p.org_id is null and o.id = cast(:default_org as uuid))))
                        order by lower(o.name)), '[]'::json)
                   from kryex.orgs o)""" if staff else ""

    sql = f"""
    with mem as (
        select p.user_id, p.email, p.org_id, p.status, p.created_at,
               coalesce(nullif(p.display_name, ''), p.full_name, '') as name
          from kryex.profiles p
         where {scope} and p.created_at < :e{extra}),
    ev as ({ev_sql}),
    cur as (select * from ev where ts >= :s),
    pu as (
        select user_id, count(*) as calls, sum(tokens_in) as tin, sum(tokens_out) as tout,
               count(*) filter (where status <> 'ok') as errors,
               count(distinct (ts at time zone 'utc')::date) as active_days,
               count(distinct model) as models_used, min(ts) as first_call,
               count(*) filter (where src = 'own') as own_calls, sum(cost) as cost, count(cost) as cost_calls
          from cur group by user_id),
    pum as (
        select user_id, model, count(*) as calls, sum(tokens_in + tokens_out) as tokens
          from cur group by user_id, model),
    top as (
        select distinct on (user_id) user_id, model
          from pum order by user_id, tokens desc, calls desc, model),
    pm as (
        select model, count(*) as calls, sum(tokens_in) as tin, sum(tokens_out) as tout,
               count(distinct user_id) as users, count(*) filter (where status <> 'ok') as errors,
               sum(cost) as cost, count(cost) as cost_calls
          from cur group by model),
    pmp as (
        select model, sum(tokens_in + tokens_out) as tokens, count(*) as calls
          from ev where ts < :s group by model),
    pd as (
        select (ts at time zone 'utc')::date as d, count(*) as calls, sum(tokens_in) as tin,
               sum(tokens_out) as tout, count(distinct user_id) as users,
               count(*) filter (where status <> 'ok') as errors
          from cur group by 1){tools_cte}
    select json_build_object(
        'users', (select coalesce(json_agg(json_build_array(
                         m.user_id, m.email, m.name, coalesce(m.org_id, cast(:default_org as uuid)), o.name,
                         m.status, m.created_at, tr.tier,
                         coalesce(pu.calls, 0), coalesce(pu.errors, 0), coalesce(pu.tin, 0), coalesce(pu.tout, 0),
                         coalesce(pu.models_used, 0), top.model, coalesce(pu.active_days, 0), pu.first_call,
                         la.last_call, dv.n, dv.last_seen, au.last_sign_in_at, {tools_col},
                         coalesce(pu.own_calls, 0), pu.cost, coalesce(pu.cost_calls, 0))), '[]'::json)
                    from mem m
                    left join kryex.orgs o on o.id = coalesce(m.org_id, cast(:default_org as uuid))
                    left join pu on pu.user_id = m.user_id
                    left join top on top.user_id = m.user_id
                    {tools_join}
                    left join auth.users au on au.id = m.user_id
                    left join lateral (select {last_call} as last_call) la on true
                    left join lateral (select count(*) filter (where d.revoked_at is null) as n,
                                              max(d.last_seen_at) as last_seen
                                         from kryex.devices d where d.user_id = m.user_id) dv on true
                    left join lateral (select e.tier from kryex.entitlements e
                                        where e.user_id = m.user_id and e.starts_at <= now()
                                          and (e.ends_at is null or e.ends_at > now())
                                        order by case e.tier when 'enterprise' then 3 when 'pro' then 2 else 1 end desc
                                        limit 1) tr on true),
        'models', (select coalesce(json_agg(json_build_array(
                          pm.model, gm.display_name, pm.calls, pm.tin, pm.tout, pm.users, pm.errors,
                          coalesce(pmp.tokens, 0), coalesce(pmp.calls, 0), pm.cost, pm.cost_calls)
                          order by pm.tin + pm.tout desc, pm.calls desc, pm.model), '[]'::json)
                     from pm left join pmp on pmp.model = pm.model
                     left join kryex.gateway_models gm on gm.key = pm.model),
        'days', (select coalesce(json_agg(json_build_array(d, calls, tin, tout, users, errors) order by d), '[]'::json)
                   from pd),
        'prev', (select json_build_array(count(*), coalesce(sum(tokens_in), 0), coalesce(sum(tokens_out), 0),
                                         count(distinct user_id), count(distinct model),
                                         count(*) filter (where status <> 'ok'))
                   from ev where ts < :s),
        'matrix', (select coalesce(json_agg(json_build_array(user_id, model, calls, tokens)), '[]'::json)
                     from pum where user_id in (select user_id from pu
                                                 order by tin + tout desc, calls desc, user_id limit :mn)){tools_sel}{groups_sel}{orgs_sel}
    )"""
    return con.run(sql, **args)[0][0]


# ── Shaping ──────────────────────────────────────────────────────────────────
def _iso(v):
    if v is None:
        return None
    if hasattr(v, "isoformat"):
        return v.isoformat()
    return str(v)


def _pct(now, prev):
    if prev in (None, 0) or now is None:
        return None
    return round((now - prev) / prev * 100, 1)


def _users(raw: list) -> list:
    out = []
    for r in raw:
        (uid, email, name, org_id, org_name, status, created, tier, calls, errors, tin, tout,
         models_used, top_model, active_days, first_call, last_call, devices, last_seen,
         last_sign_in, tool_calls, own_calls, cost, cost_calls) = r
        seen = [t for t in (_iso(last_call), _iso(last_seen), _iso(last_sign_in)) if t]
        last_active = max(seen, key=_parse) if seen else None
        out.append({
            "user_id": str(uid), "email": email or "", "name": name or "", "org_id": str(org_id) if org_id else "",
            "org_name": org_name or "", "status": status or "", "tier": tier or DEFAULT_TIER,
            "calls": int(calls or 0), "errors": int(errors or 0), "tokens_in": int(tin or 0),
            "tokens_out": int(tout or 0), "tokens": int(tin or 0) + int(tout or 0),
            "models_used": int(models_used or 0), "top_model": top_model,
            "active_days": int(active_days or 0), "first_seen": _iso(created),
            "first_call_in_range": _iso(first_call), "last_call": _iso(last_call),
            "last_seen": _iso(last_seen), "last_sign_in": _iso(last_sign_in), "last_active": last_active,
            "devices": int(devices or 0), "tool_calls": None if tool_calls is None else int(tool_calls),
            "kryex_calls": int(calls or 0) - int(own_calls or 0), "own_key_calls": int(own_calls or 0),
            # Only what providers reported for own-key calls; None when no call in view reported a cost.
            "cost_usd": _money(cost) if int(cost_calls or 0) else None, "cost_calls": int(cost_calls or 0),
        })
    return out


def _money(v):
    try:
        return round(float(v or 0), 6)
    except (TypeError, ValueError):
        return 0.0


def _parse(t: str) -> float:
    try:
        return datetime.fromisoformat(str(t).replace("Z", "+00:00")).timestamp()
    except Exception:
        return 0.0


def _sort_key(sort: str):
    if sort == "calls":
        return lambda u: (u["calls"], u["tokens"])
    if sort == "active_days":
        return lambda u: (u["active_days"], u["tokens"])
    if sort == "last_active":
        return lambda u: _parse(u["last_active"]) if u["last_active"] else 0.0
    if sort == "email":
        return lambda u: u["email"].lower()
    return lambda u: (u["tokens"], u["calls"])


def _sorted(users: list, sort: str, order: str) -> list:
    # Tie-break by email (stable, alphabetical) whatever the direction.
    rows = sorted(users, key=lambda u: u["email"].lower())
    desc = order != "asc"
    if sort == "last_active":
        known = [u for u in rows if u["last_active"]]
        never = [u for u in rows if not u["last_active"]]   # never seen: always last
        return sorted(known, key=_sort_key(sort), reverse=desc) + never
    return sorted(rows, key=_sort_key(sort), reverse=desc)


def _build(con, who: dict, frm: str, to: str, model: str, user: str, group: str, org: str, source: str = "all",
           partner: str = "", client: str = "", surface: str = ""):
    t0 = time.perf_counter()
    d_start, d_end, clamped = _range(frm, to)
    oid = _resolve_org(who, org)
    model = (model or "").strip()
    user = (user or "").strip()[:200]
    group = (group or "").strip()
    if group:
        if oid == "all":
            raise HTTPException(422, "Pick an organization to filter by group")
        if not _is_uuid(group):
            raise HTTPException(422, "group must be a group id")
    partner = (partner or "").strip()[:80]
    partner_ids = None
    if partner:
        if not who.get("staff"):
            raise HTTPException(403, "Partner groups are for Kryex Labs staff")
        from . import partner_groups as _pg
        partner_ids = _pg.member_ids(con, partner)
    raw = _query(con, oid, d_start, d_end, model, user, group, bool(who.get("staff")), source, partner_ids,
                 client, surface)
    span = (d_end - d_start).days + 1
    return raw, oid, d_start, d_end, span, clamped, model, user, group, t0


def _payload(con, who, frm, to, model, user, group, activity, sort, order, limit, offset, org,
             source: str = "all", partner: str = "", client: str = "", surface: str = "") -> dict:
    from . import client_filter as _cf
    client = _cf.norm_client(client)
    surface = _cf.norm_surface(surface, client)
    raw, oid, d_start, d_end, span, clamped, model, user, group, t0 = _build(con, who, frm, to, model, user, group, org,
                                                                             source, partner, client, surface)
    users = _users(raw.get("users") or [])
    for u in users:
        u["source"] = SOURCE_LABELS[source]

    tot_calls = sum(u["calls"] for u in users)
    tot_in = sum(u["tokens_in"] for u in users)
    tot_out = sum(u["tokens_out"] for u in users)
    tot_tokens = tot_in + tot_out
    active = [u for u in users if u["calls"] > 0]
    inactive = [u for u in users if u["calls"] == 0]
    for u in users:
        u["share"] = round(u["tokens"] / tot_tokens * 100, 2) if tot_tokens else 0.0

    models = []
    for m in raw.get("models") or []:
        key, disp, calls, tin, tout, nusers, errors, prev_tokens, prev_calls, cost, cost_calls = m
        tokens = int(tin or 0) + int(tout or 0)
        own = str(key).startswith(OWN_PREFIX)
        models.append({"model": key, "display_name": (key[len(OWN_PREFIX):] if own else (disp or key)),
                       "source": "own" if own else "kryex", "own_key": own,
                       "cost_usd": _money(cost) if int(cost_calls or 0) else None, "cost_calls": int(cost_calls or 0),
                       "calls": int(calls), "tokens_in": int(tin or 0),
                       "tokens_out": int(tout or 0), "tokens": tokens, "users": int(nusers), "errors": int(errors),
                       "share": round(tokens / tot_tokens * 100, 2) if tot_tokens else 0.0,
                       "prev_tokens": int(prev_tokens or 0), "prev_calls": int(prev_calls or 0),
                       "change": _pct(tokens, int(prev_tokens or 0))})

    days = {str(r[0])[:10]: r for r in raw.get("days") or []}
    tdays = {str(r[0])[:10]: int(r[1]) for r in raw.get("tool_days") or []} if "tool_days" in raw else None
    series = []
    for i in range(span):
        d = (d_start + timedelta(days=i)).isoformat()
        r = days.get(d)
        tin, tout = (int(r[2] or 0), int(r[3] or 0)) if r else (0, 0)
        series.append({"date": d, "calls": int(r[1]) if r else 0, "tokens_in": tin, "tokens_out": tout,
                       "tokens": tin + tout, "active_users": int(r[4]) if r else 0,
                       "errors": int(r[5]) if r else 0,
                       "tool_calls": (tdays.get(d, 0) if tdays is not None else None)})

    pv = raw.get("prev") or [0, 0, 0, 0, 0, 0]
    prev = {"calls": int(pv[0]), "tokens_in": int(pv[1]), "tokens_out": int(pv[2]),
            "tokens": int(pv[1]) + int(pv[2]), "active_users": int(pv[3]), "models_used": int(pv[4]),
            "errors": int(pv[5]),
            "tool_calls": int(raw["tool_prev"]) if raw.get("tool_prev") is not None else None,
            "from": (d_start - timedelta(days=span)).isoformat(), "to": (d_start - timedelta(days=1)).isoformat()}
    tool_total = sum(u["tool_calls"] or 0 for u in users) if not model else None
    totals = {"members": len(users), "active_users": len(active), "inactive_users": len(inactive),
              "calls": tot_calls, "errors": sum(u["errors"] for u in users),
              "tokens_in": tot_in, "tokens_out": tot_out, "tokens": tot_tokens,
              "models_used": len(models), "tool_calls": tool_total,
              "kryex_calls": sum(u["kryex_calls"] for u in users), "own_key_calls": sum(u["own_key_calls"] for u in users),
              "cost_usd": _money(sum(u["cost_usd"] or 0 for u in users)), "cost_calls": sum(u["cost_calls"] for u in users),
              "avg_tokens_per_active_user": round(tot_tokens / len(active)) if active else 0,
              "prev": prev,
              "change": {"calls": _pct(tot_calls, prev["calls"]), "tokens": _pct(tot_tokens, prev["tokens"]),
                         "active_users": _pct(len(active), prev["active_users"]),
                         "models_used": _pct(len(models), prev["models_used"]),
                         "tool_calls": _pct(tool_total, prev["tool_calls"]) if tool_total is not None else None}}

    by_tokens = _sorted(active, "tokens", "desc")
    top_users = by_tokens[:TOP_N]
    least = _sorted(active, "tokens", "asc")[:TOP_N]
    # not active in the period: longest-absent first (oldest last_active), never-seen at the end
    never = _sorted(inactive, "last_active", "asc")

    # model x person matrix: the top people by tokens x the top models
    mx_users = sorted(active, key=lambda u: (-u["tokens"], -u["calls"], u["user_id"]))[:MATRIX_USERS]
    mx_models = [m["model"] for m in models[:MATRIX_MODELS]]
    cells = {}
    for uid, mk, calls, tokens in raw.get("matrix") or []:
        cells.setdefault(str(uid), {})[mk] = {"calls": int(calls), "tokens": int(tokens or 0)}
    matrix = {"models": mx_models,
              "users": [{"user_id": u["user_id"], "email": u["email"], "name": u["name"], "tokens": u["tokens"],
                         "cells": {k: cells.get(u["user_id"], {}).get(k, {"calls": 0, "tokens": 0}) for k in mx_models},
                         "other_tokens": sum(v["tokens"] for k, v in cells.get(u["user_id"], {}).items() if k not in mx_models)}
                        for u in mx_users]}

    pool = users if activity == "all" else (active if activity == "active" else inactive)
    rows = _sorted(pool, sort, order)
    page = rows[offset:offset + limit]

    out = {
        "range": {"from": d_start.isoformat(), "to": d_end.isoformat(), "days": span, "tz": "UTC",
                  "clamped": clamped, "max_days": MAX_DAYS},
        "filters": {"model": model, "user": user, "group": group, "activity": activity, "sort": sort,
                    "order": order, "limit": limit, "offset": offset, "org": oid, "source": source,
                    "partner": (partner or "").strip()[:80], "client": client, "surface": surface},
        # Desktop | Web (app/client_filter.py): calls recorded before recorded_since are placed by the person's devices.
        "client": {"client": client, "surface": surface, **_cf.info(con)},
        "scope": {"org_id": oid, "org_name": _org_name(raw, oid, users), "staff": bool(who.get("staff")),
                  "own_org_id": who.get("org_id") or "", "free_org_id": _policy.FREE_ORG},
        "totals": totals, "series": series, "models": models,
        "users": page, "users_total": len(rows),
        "top_users": top_users, "least_active": least,
        "never_active": never[:NEVER_ACTIVE_N], "never_active_total": len(never),
        "matrix": matrix,
        "groups": raw.get("groups") or [],
        "definitions": {
            "active": "At least one model call in the period: through the Kryex gateway, or with a person's own model key (as reported by Kryex Code).",
            "tokens": "Raw input + output tokens (not a cost figure). Own-key calls: as the provider reported them to Kryex Code.",
            "cost": "Only what the provider itself reported for calls made with people's own keys; never estimated. Calls through Kryex models carry no cost here.",
            "source": "All, Kryex models (through the gateway) or Own keys (people's own model keys, metadata reported by Kryex Code).",
            "last_active": "Latest of: last model call (any model, any time), device last seen, last sign-in.",
            "tool_calls": "Governed tool decisions in the period (not shown when a model is picked).",
            "days": "UTC calendar days; the previous period is the same length, immediately before.",
            "client": "Desktop = the Kryex Code app on a computer; Web = Kryex on the web (app.kryexlabs.com). People are "
                      "in a view when they use that app (a person can use both); their calls are only that app's. "
                      "Tool calls are counted per person, for both apps together.",
        },
    }
    if who.get("staff"):
        out["orgs"] = [{"id": str(o[0]), "name": o[1], "members": int(o[2]),
                        "free": str(o[0]) == _policy.FREE_ORG} for o in raw.get("orgs") or []]
    out["took_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    return out


def _org_name(raw: dict, oid: str, users: list) -> str:
    if oid == "all":
        return "All organizations"
    for o in raw.get("orgs") or []:
        if str(o[0]) == oid:
            return o[1]
    for u in users:
        if u["org_id"] == oid:
            return u["org_name"]
    return ""


def _source(source: str) -> str:
    source = (source or "all").strip().lower()
    if source not in SOURCES:
        raise HTTPException(422, f"source must be one of {', '.join(SOURCES)}")
    return source


def _params(activity: str, sort: str, order: str, limit: int, offset: int):
    activity = (activity or "all").lower()
    if activity not in ACTIVITY:
        raise HTTPException(422, f"activity must be one of {', '.join(ACTIVITY)}")
    sort = (sort or "tokens").lower()
    if sort not in SORTS:
        raise HTTPException(422, f"sort must be one of {', '.join(SORTS)}")
    order = (order or ("asc" if sort == "email" else "desc")).lower()
    if order not in ("asc", "desc"):
        raise HTTPException(422, "order must be asc or desc")
    limit = max(1, min(int(limit or 50), MAX_LIMIT))
    offset = max(0, int(offset or 0))
    return activity, sort, order, limit, offset


# ── Endpoints ────────────────────────────────────────────────────────────────
def _model_options(con, oid: str, used: list) -> list:
    """Every model the model filter should offer: all models configured for the org in view
    (its own, shared ones; for "all", every model), plus anything that has usage in range --
    so a configured model with no calls yet (e.g. just added) can still be picked.
    Same display name twice (e.g. a Kryex model and an org's own copy) gets its key appended."""
    try:
        if oid == "all":
            rows = con.run("select key, display_name, enabled from kryex.gateway_models")
        else:
            rows = con.run("""select key, display_name, enabled from kryex.gateway_models
                               where org_id = cast(:o as uuid) or org_id is null""", o=oid)
    except Exception:
        rows = []
    opts = {k: {"key": k, "name": (n or k), "enabled": bool(en), "used": False} for k, n, en in rows}
    for m in used or []:
        k = m.get("model")
        if not k:
            continue
        nm = m.get("display_name") or k
        if m.get("own_key"):
            nm = f"{nm} (own key)"
        o = opts.setdefault(k, {"key": k, "name": nm, "enabled": True, "used": False})
        o["used"] = True
    names = {}
    for o in opts.values():
        names[o["name"].lower()] = names.get(o["name"].lower(), 0) + 1
    out = []
    for o in opts.values():
        label = o["name"] if names[o["name"].lower()] == 1 else f'{o["name"]} · {o["key"]}'
        if not o["enabled"]:
            label += " (off)"
        out.append({"key": o["key"], "label": label, "enabled": o["enabled"], "used": o["used"]})
    return sorted(out, key=lambda o: (not o["used"], o["label"].lower()))


@router.get("/insights")
def insights(frm: str = Query("", alias="from"), to: str = "", model: str = "", user: str = "",
             group: str = "", activity: str = "all", sort: str = "tokens", order: str = "",
             limit: int = 50, offset: int = 0, org: str = "", source: str = "all", partner: str = "",
             client: str = "", surface: str = "", who: dict = Depends(insights_auth)):
    activity, sort, order, limit, offset = _params(activity, sort, order, limit, offset)
    source = _source(source)
    with db() as con:
        out = _payload(con, who, frm, to, model, user, group, activity, sort, order, limit, offset, org, source, partner,
                       client, surface)
        out["model_options"] = _model_options(con, out["scope"]["org_id"], out["models"])
        return out


CSV_COLUMNS = [
    ("email", "Email"), ("name", "Name"), ("org_name", "Organization"), ("tier", "Plan"), ("status", "Status"),
    ("source", "Source"), ("calls", "Calls"), ("kryex_calls", "Kryex model calls"), ("own_key_calls", "Own-key calls"),
    ("errors", "Failed calls"), ("tokens_in", "Tokens in"), ("tokens_out", "Tokens out"),
    ("tokens", "Tokens"), ("share", "Share of tokens %"), ("models_used", "Models used"), ("top_model", "Top model"),
    ("active_days", "Active days"), ("cost_usd", "Own-key cost reported by provider (USD)"),
    ("cost_calls", "Own-key calls with a reported cost"), ("tool_calls", "Tool calls"), ("devices", "Devices"),
    ("first_seen", "First seen"), ("last_call", "Last model call"), ("last_seen", "Device last seen"),
    ("last_sign_in", "Last sign-in"), ("last_active", "Last active"), ("user_id", "User ID"),
]


def _cell(v) -> str:
    s = "" if v is None else str(v)
    # Spreadsheet formula injection: a cell that starts with = + - @ (or a tab/CR)
    # would run as a formula when the file is opened. Numbers are left alone.
    if s and s[0] in "=+-@\t\r" and not re.fullmatch(r"-?\d+(\.\d+)?", s):
        s = "'" + s
    return s


@router.get("/insights/export")
def insights_export(frm: str = Query("", alias="from"), to: str = "", model: str = "", user: str = "",
                    group: str = "", activity: str = "all", sort: str = "tokens", order: str = "",
                    org: str = "", source: str = "all", format: str = "csv", partner: str = "",
                    client: str = "", surface: str = "", who: dict = Depends(insights_auth)):
    if (format or "csv").lower() != "csv":
        raise HTTPException(422, "format must be csv")
    activity, sort, order, _, _ = _params(activity, sort, order, 1, 0)
    source = _source(source)
    with db() as con:
        out = _payload(con, who, frm, to, model, user, group, activity, sort, order, 10 ** 9, 0, org, source, partner,
                       client, surface)
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow([label for _, label in CSV_COLUMNS])
    for u in out["users"]:
        w.writerow([_cell(u.get(k)) for k, _ in CSV_COLUMNS])
    rng = out["range"]
    scope = "all-orgs" if out["scope"]["org_id"] == "all" else re.sub(r"[^a-z0-9]+", "-", (out["scope"]["org_name"] or "org").lower()).strip("-")
    name = f"kryex-insights-{scope}-{rng['from']}-to-{rng['to']}.csv"
    return Response(content="﻿" + buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"',
                             "Cache-Control": "no-store"})
