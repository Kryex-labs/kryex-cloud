"""Kryex Labs staff reports over the gateway's own call log: Model health and Spend.

Both read kryex.gateway_usage (one row per model call Kryex Server made) under the same filters:

    from / to   UTC days, inclusive (or `hours` for a rolling window); at most 366 days
    org         an org id, or "" for every org
    user        free text: part of a person's email or name
    model       a gateway model key
    provider    the provider the model is configured with (gateway_models.provider)
    status      "ok" | "failed" | ""
    client      "desktop" | "web" | "" -- which Kryex app made the call (app/client_filter.py; calls from before
                migration 086 are placed by the person's devices)
    surface     "chat" | "code" | "" -- Web only, and only calls that said which mode they came from

Model health  calls, failures, response time, prompt-cache reads AND writes, per model and per day,
              plus a per-model drill-down (which orgs and people drive it).

Spend         money, only as the providers report it -- never computed from token counts:
                * per request: gateway_usage.cost_usd, written by the gateway from the provider's own
                  response (OpenRouter's usage.cost, net of prompt-cache discounts). Attributable to
                  a model, an org and a person.
                * per day: kryex.provider_costs, the provider's bill pulled from its billing API
                  (Anthropic's cost report, app/provider_costs.py). Exact per day and per model, but
                  it cannot be split by org or person, so org/person filters leave it out and say so.
              Providers that report neither are listed with their call volume and no money figure.

Days are UTC, like everything the gateway records. Org = the org the person belongs to now.
"""
from __future__ import annotations

import csv
import io
from datetime import date, datetime, time as dtime, timedelta, timezone

from . import provider_costs as _pc
from . import client_filter as _cf

MAX_DAYS = 366
DEFAULT_DAYS = 7

# Where each provider's real money comes from.
PER_REQUEST = {"openrouter"}                 # cost on every response
DAILY_BILL = {"anthropic"}                   # billing API, per day (only direct api.anthropic.com keys)


def _parse_day(v):
    try:
        return date.fromisoformat(str(v)[:10]) if v else None
    except ValueError:
        return None


def parse_filters(frm=None, to=None, hours=None, org="", user="", model="", provider="", status="",
                  client="", surface="") -> dict:
    now = datetime.now(timezone.utc)
    f, t = _parse_day(frm), _parse_day(to)
    clamped = False
    if f and t:
        if f > t:
            f, t = t, f
        if (t - f).days + 1 > MAX_DAYS:
            f, clamped = t - timedelta(days=MAX_DAYS - 1), True
        start = datetime.combine(f, dtime.min, tzinfo=timezone.utc)
        end = datetime.combine(t + timedelta(days=1), dtime.min, tzinfo=timezone.utc)
        rolling = None
    elif hours:
        h = max(1, min(int(hours), 24 * MAX_DAYS))
        start, end, rolling = now - timedelta(hours=h), now, h
        f, t = start.date(), now.date()
    else:
        t = now.date()
        f = t - timedelta(days=DEFAULT_DAYS - 1)
        start = datetime.combine(f, dtime.min, tzinfo=timezone.utc)
        end = datetime.combine(t + timedelta(days=1), dtime.min, tzinfo=timezone.utc)
        rolling = None
    st = (status or "").strip().lower()
    return {"start": start, "end": end, "from": f.isoformat(), "to": t.isoformat(), "hours": rolling,
            "clamped": clamped, "org": (org or "").strip(), "user": (user or "").strip()[:200],
            "model": (model or "").strip()[:300], "provider": (provider or "").strip()[:100],
            "status": st if st in ("ok", "failed") else "",
            "client": _cf.norm_client(client), "surface": _cf.norm_surface(surface, _cf.norm_client(client)),
            "client_col": True}


def _where(fl: dict, alias="g") -> tuple[str, dict]:
    """SQL filter over gateway_usage g joined to profiles p and gateway_models gm."""
    w = [f"{alias}.ts >= :s", f"{alias}.ts < :e"]
    a = {"s": fl["start"], "e": fl["end"]}
    if fl["org"]:
        w.append("p.org_id = cast(:org as uuid)"); a["org"] = fl["org"]
    if fl["user"]:
        w.append("(p.email ilike :uq or coalesce(p.display_name, '') ilike :uq or coalesce(p.full_name, '') ilike :uq)")
        a["uq"] = "%" + fl["user"].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    if fl["model"]:
        w.append(f"{alias}.model = :m"); a["m"] = fl["model"]
    if fl["provider"]:
        w.append("coalesce(gm.provider, 'unknown') = :pv"); a["pv"] = fl["provider"]
    if fl["status"] == "ok":
        w.append(f"{alias}.status = 'ok'")
    elif fl["status"] == "failed":
        w.append(f"{alias}.status <> 'ok'")
    if fl.get("client"):
        # Before migration 086 is applied (client_col False) every call is placed by the person's devices.
        expr = (_cf.row_client_sql(alias) if fl.get("client_col", True)
                else _cf.estimated_client_sql(f"{alias}.user_id"))
        w.append(f"{expr} = :cf_client"); a["cf_client"] = fl["client"]
        if fl.get("surface") and fl.get("client_col", True):
            w.append(f"{alias}.surface = :cf_surface"); a["cf_surface"] = fl["surface"]
        elif fl.get("surface"):
            w.append("false")              # nothing has recorded Chat/Code yet
    return " and ".join(w), a


_FROM = """from kryex.gateway_usage g
           join kryex.profiles p on p.user_id = g.user_id
           left join kryex.gateway_models gm on gm.key = g.model"""


def _iso(v):
    return v.isoformat() if v else None


def _has_cost_columns(con) -> bool:
    try:
        return bool(con.run("""select 1 from information_schema.columns
                                where table_schema = 'kryex' and table_name = 'gateway_usage'
                                  and column_name = 'cost_usd'"""))
    except Exception:
        return False


def options(con) -> dict:
    """What the filter pickers offer: every org, every model ever configured or used, every provider."""
    orgs = [{"id": str(i), "name": n} for i, n in con.run(
        "select id, name from kryex.orgs where name <> '__kryex_platform__' order by lower(name)")]
    models = {}
    for k, dn, pv in con.run("select key, display_name, provider from kryex.gateway_models"):
        models[k] = {"key": k, "label": dn or k, "provider": pv or "unknown"}
    for (k,) in con.run("select distinct model from kryex.gateway_usage where ts > now() - interval '366 days'"):
        models.setdefault(k, {"key": k, "label": k, "provider": "unknown"})
    providers = sorted({m["provider"] for m in models.values()})
    return {"orgs": orgs, "models": sorted(models.values(), key=lambda m: m["key"]), "providers": providers}


# ── Model health ─────────────────────────────────────────────────────────────
def model_health(con, fl: dict) -> dict:
    where, a = _where(fl)
    models = []
    for r in con.run(f"""
            select g.model, max(gm.display_name), coalesce(max(gm.provider), 'unknown'),
                   count(*), count(*) filter (where g.status <> 'ok'),
                   coalesce(sum(g.tokens_in), 0), coalesce(sum(g.tokens_cached), 0),
                   coalesce(sum(g.tokens_cache_write), 0), coalesce(sum(g.tokens_out), 0),
                   count(distinct g.user_id), count(distinct p.org_id),
                   percentile_cont(0.5) within group (order by g.duration_ms) filter (where g.status = 'ok'),
                   percentile_cont(0.95) within group (order by g.duration_ms) filter (where g.status = 'ok'),
                   max(g.ts) filter (where g.status = 'ok'), max(g.ts) filter (where g.status <> 'ok')
              {_FROM} where {where}
             group by g.model order by 4 desc""", **a):
        (mk, dn, pv, calls, fails, tin, cached, written, tout, users, orgs, p50, p95, last_ok, last_fail) = r
        models.append({
            "model": mk, "display_name": dn or mk, "provider": pv,
            "calls": int(calls), "failures": int(fails),
            "failure_rate": round(100.0 * fails / calls, 1) if calls else 0.0,
            "tokens_in": int(tin), "tokens_cached": int(cached), "tokens_cache_write": int(written),
            "tokens_out": int(tout),
            "cache_hit_rate": round(100.0 * cached / tin, 1) if tin else 0.0,
            "cache_write_rate": round(100.0 * written / tin, 1) if tin else 0.0,
            "users": int(users), "orgs": int(orgs),
            "p50_ms": int(p50) if p50 is not None else None, "p95_ms": int(p95) if p95 is not None else None,
            "last_ok": _iso(last_ok), "last_failure": _iso(last_fail),
        })
    series = {}
    for d, calls, fails, tin, cached, written in con.run(f"""
            select to_char(date_trunc('day', g.ts at time zone 'UTC'), 'YYYY-MM-DD'),
                   count(*), count(*) filter (where g.status <> 'ok'),
                   coalesce(sum(g.tokens_in), 0), coalesce(sum(g.tokens_cached), 0),
                   coalesce(sum(g.tokens_cache_write), 0)
              {_FROM} where {where} group by 1""", **a):
        series[d] = {"date": d, "calls": int(calls), "failures": int(fails), "ok": int(calls) - int(fails),
                     "tokens_in": int(tin), "tokens_cached": int(cached), "tokens_cache_write": int(written),
                     "cache_hit_rate": round(100.0 * cached / tin, 1) if tin else 0.0}
    out = []
    day = date.fromisoformat(fl["from"])
    last = date.fromisoformat(fl["to"])
    while day <= last:
        k = day.isoformat()
        out.append(series.get(k) or {"date": k, "calls": 0, "failures": 0, "ok": 0, "tokens_in": 0,
                                     "tokens_cached": 0, "tokens_cache_write": 0, "cache_hit_rate": 0.0})
        day += timedelta(days=1)
    return {"models": models, "series": out}


def model_breakdown(con, fl: dict, model: str) -> dict:
    """Who drives one model's traffic and failures: top orgs and top people under the same filters."""
    fl = {**fl, "model": model}
    where, a = _where(fl)
    def row(r):
        calls, fails, tin, cached, written, last_fail = r[-6:]
        return {"calls": int(calls), "failures": int(fails),
                "failure_rate": round(100.0 * fails / calls, 1) if calls else 0.0,
                "tokens_in": int(tin), "tokens_cached": int(cached), "tokens_cache_write": int(written),
                "cache_hit_rate": round(100.0 * cached / tin, 1) if tin else 0.0,
                "last_failure": _iso(last_fail)}
    agg = """count(*), count(*) filter (where g.status <> 'ok'), coalesce(sum(g.tokens_in), 0),
             coalesce(sum(g.tokens_cached), 0), coalesce(sum(g.tokens_cache_write), 0),
             max(g.ts) filter (where g.status <> 'ok')"""
    orgs = [{"org_id": str(r[0]) if r[0] else "", "name": r[1] or "—", **row(r)} for r in con.run(f"""
            select p.org_id, max(o.name), {agg}
              {_FROM} left join kryex.orgs o on o.id = p.org_id
             where {where} group by p.org_id order by 3 desc limit 20""", **a)]
    people = [{"user_id": str(r[0]), "email": r[1], "name": r[2] or "", "org": r[3] or "", **row(r)} for r in con.run(f"""
            select g.user_id, max(p.email), max(coalesce(nullif(p.display_name, ''), p.full_name)), max(o.name), {agg}
              {_FROM} left join kryex.orgs o on o.id = p.org_id
             where {where} group by g.user_id order by 5 desc limit 20""", **a)]
    return {"model": model, "orgs": orgs, "people": people}


def model_health_csv(con, fl: dict) -> str:
    rows = model_health(con, fl)["models"]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["model", "provider", "calls", "failures", "failure_rate_pct", "input_tokens", "cache_read_tokens",
                "cache_write_tokens", "output_tokens", "cache_hit_rate_pct", "people", "orgs",
                "p50_ms", "p95_ms", "last_ok_utc", "last_failure_utc"])
    for m in rows:
        w.writerow([_safe(m["model"]), m["provider"], m["calls"], m["failures"], m["failure_rate"], m["tokens_in"],
                    m["tokens_cached"], m["tokens_cache_write"], m["tokens_out"], m["cache_hit_rate"], m["users"],
                    m["orgs"], m["p50_ms"] if m["p50_ms"] is not None else "", m["p95_ms"] if m["p95_ms"] is not None else "",
                    m["last_ok"] or "", m["last_failure"] or ""])
    return buf.getvalue()


def _safe(v) -> str:
    """CSV cells that a spreadsheet would run as a formula get a leading quote."""
    s = str(v if v is not None else "")
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


# ── Spend ────────────────────────────────────────────────────────────────────
def _money(v) -> float:
    return round(float(v or 0), 6)


# (model key, stored encrypted key) -> sha256 of the plaintext key. Only the hash is kept, never the key;
# decrypting every model's key on every Spend page load would cost a round trip per model.
_FP_CACHE: dict = {}


def model_payers(con) -> dict:
    """model key -> {"payer": "kryex" | "org", "org": name}: whose provider account a model's calls are
    charged to. Kryex's own models (no org, or the free-users org) are Kryex's; so is any other model whose
    stored key is one of those same keys, or whose key Anthropic lists on Kryex's billed account. Every
    other model runs on the key its org entered -- that org pays. Keys are compared as hashes, in memory."""
    import hashlib
    from . import gateway as _gw, policy as _policy
    on_bill = set()
    if _pc.attribution_ready(con):
        on_bill = {m for (ms,) in con.run("select kryex_models from kryex.provider_api_keys where provider = 'anthropic'")
                   for m in (ms or [])}
    rows = con.run("""select gm.key, gm.org_id::text, o.name, gm.api_key, gm.extra_headers
                        from kryex.gateway_models gm left join kryex.orgs o on o.id = gm.org_id""")
    fps, own = {}, {}
    for k, org, name, ak, hd in rows:
        own[k] = (not org or org == _policy.FREE_ORG, name or "")
        memo = (k, str(ak or ""))            # the stored (encrypted) value: a re-entered key is a new entry
        if memo in _FP_CACHE:
            fps[k] = _FP_CACHE[memo]
            continue
        try:
            plain, _ = _gw._open_model_secrets(con, k, ak, hd)
            fps[k] = hashlib.sha256(str(plain).encode()).hexdigest() if plain else None
        except Exception:
            fps[k] = None
        if len(_FP_CACHE) > 2000:
            _FP_CACHE.clear()
        _FP_CACHE[memo] = fps[k]
    kryex_fps = {fps[k] for k, (is_kryex, _n) in own.items() if is_kryex and fps.get(k)}
    out = {}
    for k, (is_kryex, name) in own.items():
        kryex = is_kryex or k in on_bill or (fps.get(k) is not None and fps[k] in kryex_fps)
        out[k] = {"payer": "kryex" if kryex else "org", "org": "" if kryex else name}
    return out


def spend(con, fl: dict, payer: str = "kryex") -> dict:
    """payer: "kryex" (default) = money charged to Kryex's provider accounts; "org" = calls on keys an org
    entered itself (that org's money); "" = both."""
    payer = payer if payer in ("kryex", "org", "") else "kryex"
    where, a = _where(fl)
    have_cost = _has_cost_columns(con)
    payers = model_payers(con)
    in_scope = [k for k, v in payers.items() if not payer or v["payer"] == payer]
    # Calls on models that no longer exist have no known payer: they stay out of a payer-filtered view.
    pw = " and g.model = any(:pm)" if payer else ""
    if payer:
        a = {**a, "pm": in_scope or ["\x00none"]}
    cost_expr = "g.cost_usd" if have_cost else "null::numeric"
    src_or = f"case when g.cost_source = 'openrouter' then {cost_expr} end"
    src_an = f"case when g.cost_source like 'anthropic_bill%' then {cost_expr} end"

    # Each provider route in view: calls, tokens, and the money attributed to its calls.
    # Claude through Microsoft Foundry is configured as provider "anthropic" but billed by Azure.
    providers = []
    for pv, calls, tin, cached, written, tout, usd, priced in con.run(f"""
            select case when gm.provider = 'anthropic' and gm.base_url not ilike '%api.anthropic.com%'
                        then 'anthropic-foundry' else coalesce(gm.provider, 'unknown') end,
                   count(*), coalesce(sum(g.tokens_in), 0), coalesce(sum(g.tokens_cached), 0),
                   coalesce(sum(g.tokens_cache_write), 0), coalesce(sum(g.tokens_out), 0),
                   sum({cost_expr}), count({cost_expr})
              {_FROM} where {where}{pw} group by 1 order by 2 desc""", **a):
        providers.append({"provider": pv, "calls": int(calls), "tokens_in": int(tin), "tokens_cached": int(cached),
                          "tokens_cache_write": int(written), "tokens_out": int(tout),
                          "attributed_usd": _money(usd), "priced_calls": int(priced)})

    def grouped(select_key, group_by, extra_join="", order_limit="order by usd desc nulls last limit 50"):
        if not have_cost:
            return []
        return con.run(f"""
            select {select_key}, count({cost_expr}), count(*), sum({cost_expr}) as usd, sum({src_or}), sum({src_an}),
                   coalesce(sum(g.tokens_in), 0), coalesce(sum(g.tokens_cached), 0), coalesce(sum(g.tokens_out), 0)
              {_FROM} {extra_join} where {where}{pw} group by {group_by}
            having count({cost_expr}) > 0 {order_limit}""", **a)

    def money_cols(r):
        priced, calls, usd, u_or, u_an, tin, cached, tout = r[-8:]
        return {"priced_calls": int(priced), "calls": int(calls), "usd": _money(usd),
                "by_source": {"openrouter": _money(u_or), "anthropic_bill": _money(u_an)},
                "tokens_in": int(tin), "tokens_cached": int(cached), "tokens_out": int(tout)}

    by_model = [{"model": r[0], "provider": r[1], **payers.get(r[0], {"payer": "unknown", "org": ""}), **money_cols(r)}
                for r in grouped("g.model, coalesce(max(gm.provider), 'unknown')", "g.model")]
    by_org = [{"org_id": str(r[0]) if r[0] else "", "name": r[1] or "—", **money_cols(r)}
              for r in grouped("p.org_id, max(o.name)", "p.org_id", "left join kryex.orgs o on o.id = p.org_id")]
    by_user = [{"user_id": str(r[0]), "email": r[1], "name": r[2] or "", "org": r[3] or "", **money_cols(r)}
               for r in grouped("g.user_id, max(p.email), max(coalesce(nullif(p.display_name, ''), p.full_name)), max(o.name)",
                                "g.user_id", "left join kryex.orgs o on o.id = p.org_id",
                                "order by usd desc nulls last limit 100")]
    per_day = {}
    if have_cost:
        for d, u_or, u_an in con.run(f"""
                select to_char(date_trunc('day', g.ts at time zone 'UTC'), 'YYYY-MM-DD'), sum({src_or}), sum({src_an})
                  {_FROM} where {where}{pw} and {cost_expr} is not null group by 1""", **a):
            per_day[d] = (_money(u_or), _money(u_an))
    attributed_total = round(sum(m["usd"] for m in by_model), 6)
    attributed_or = round(sum(m["by_source"]["openrouter"] for m in by_model), 6)
    attributed_an = round(sum(m["by_source"]["anthropic_bill"] for m in by_model), 6)

    # Anthropic's whole bill (Kryex's account). Exact per day and model; it includes usage on the same
    # account that didn't come through Kryex Server, which the reconciliation shows separately.
    bill = {"total": 0.0, "by_model": [], "by_day": {}, "shown": True, "reason": ""}
    # A provider's daily bill can't be split by org, person or app: narrowed views show only what calls carry.
    narrowed = bool(fl["org"] or fl["user"] or fl["status"] == "failed" or fl.get("client"))
    if payer == "org":
        bill.update(shown=False, reason="not_kryex")
    elif narrowed:
        bill.update(shown=False, reason="narrowed")
    elif _pc.tables_ready(con):
        upstream_of = {}
        for k, um in con.run("""select key, upstream_model from kryex.gateway_models
                                 where provider = 'anthropic' and base_url ilike '%api.anthropic.com%'"""):
            upstream_of.setdefault(um, []).append(k)
        want = None
        if fl["model"]:
            want = [um for um, keys in upstream_of.items() if fl["model"] in keys]
        if fl["provider"] and fl["provider"] not in DAILY_BILL:
            want = []
        if want is None or want:
            mw = " and model = any(:wm)" if want is not None else ""
            args = {"a": date.fromisoformat(fl["from"]), "b": date.fromisoformat(fl["to"])}
            if want is not None:
                args["wm"] = want
            per_model = {}
            for prov, d, model, ctype, ttype, usd in con.run(f"""
                    select provider, day, model, cost_type, token_type, sum(amount_usd)
                      from kryex.provider_costs where day >= :a and day <= :b{mw}
                     group by 1, 2, 3, 4, 5""", **args):
                ds = d.isoformat()
                bill["by_day"][ds] = round(bill["by_day"].get(ds, 0.0) + float(usd), 6)
                pm = per_model.setdefault((prov, model or ""), {"provider": prov, "model": model or "", "usd": 0.0,
                                                               "parts": {}, "used_by": upstream_of.get(model or "", [])})
                pm["usd"] += float(usd)
                part = ttype or ctype or "other"
                pm["parts"][part] = round(pm["parts"].get(part, 0.0) + float(usd), 6)
            bill["by_model"] = sorted(({**v, "usd": round(v["usd"], 6)} for v in per_model.values()), key=lambda v: -v["usd"])
            bill["total"] = round(sum(v["usd"] for v in bill["by_model"]), 6)
        else:
            bill.update(shown=False, reason="filtered_out")

    recon = {}
    if payer != "org" and not narrowed and not fl["model"] and not fl["provider"]:
        recon = _pc.reconcile(con, date.fromisoformat(fl["from"]), date.fromisoformat(fl["to"]))

    # Known total: calls priced per request + the whole Anthropic bill (not its per-call split, which is
    # part of it). Narrowed to an org or a person, only what is attributable to them counts.
    if bill["shown"]:
        total_known = round(attributed_or + bill["total"], 6)
    else:
        total_known = attributed_total

    sync = {s["provider"]: s for s in _pc.status(con)}
    coverage = []
    for p in providers:
        pv = p["provider"]
        if pv in PER_REQUEST:
            src = "per_request"
        elif pv in DAILY_BILL:
            src = "daily_bill" if sync.get(pv, {}).get("configured") else "daily_bill_not_connected"
        else:
            src = "none"
        coverage.append({**p, "source": src})

    days = []
    day, last = date.fromisoformat(fl["from"]), date.fromisoformat(fl["to"])
    while day <= last:
        k = day.isoformat()
        u_or, u_an = per_day.get(k, (0.0, 0.0))
        # The chart stacks per-request charges with the Anthropic bill when the whole bill is shown, and with
        # the Anthropic calls' share of it when the view is narrowed to an org or a person.
        days.append({"date": k, "per_request": u_or,
                     "billed": bill["by_day"].get(k, 0.0) if bill["shown"] else u_an})
        day += timedelta(days=1)

    return {
        "payer": payer,
        "total_known": total_known,
        "attributed": {"total": attributed_total, "openrouter": attributed_or, "anthropic_bill": attributed_an,
                       "by_model": by_model, "by_org": by_org, "by_user": by_user},
        "billed": bill,
        "reconcile": recon,
        "series": days,
        "coverage": coverage,
        "billing_sources": list(sync.values()),
        "cost_columns": have_cost,
    }


def spend_csv(con, fl: dict, payer: str = "kryex") -> str:
    d = spend(con, fl, payer)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["row", "provider", "model", "paid_by", "org", "person", "person_name", "calls", "priced_calls",
                "usd", "usd_openrouter_per_request", "usd_anthropic_bill_split"])
    at = d["attributed"]
    for m in at["by_model"]:
        w.writerow(["model", m["provider"], _safe(m["model"]), m["payer"], _safe(m["org"]), "", "", m["calls"],
                    m["priced_calls"], f'{m["usd"]:.6f}', f'{m["by_source"]["openrouter"]:.6f}', f'{m["by_source"]["anthropic_bill"]:.6f}'])
    for o in at["by_org"]:
        w.writerow(["org", "", "", "", _safe(o["name"]), "", "", o["calls"], o["priced_calls"], f'{o["usd"]:.6f}',
                    f'{o["by_source"]["openrouter"]:.6f}', f'{o["by_source"]["anthropic_bill"]:.6f}'])
    for u in at["by_user"]:
        w.writerow(["person", "", "", "", _safe(u["org"]), _safe(u["email"]), _safe(u["name"]), u["calls"], u["priced_calls"],
                    f'{u["usd"]:.6f}', f'{u["by_source"]["openrouter"]:.6f}', f'{u["by_source"]["anthropic_bill"]:.6f}'])
    for b in d["billed"]["by_model"]:
        w.writerow(["anthropic_bill", b["provider"], _safe(b["model"]), "kryex", "", "", "", "", "", f'{b["usd"]:.6f}', "", ""])
    r = d.get("reconcile") or {}
    if r.get("bill") is not None and "kryex_keys" in r:
        for label, k in (("bill_total", "bill"), ("bill_kryex_server_keys", "kryex_keys"), ("bill_split_over_calls", "attributed"),
                         ("bill_other_usage_on_account", "other_usage"), ("bill_unexplained_on_kryex_keys", "unexplained")):
            w.writerow([label, "anthropic", "", "kryex", "", "", "", "", "", f'{r[k]:.6f}', "", ""])
    return buf.getvalue()
