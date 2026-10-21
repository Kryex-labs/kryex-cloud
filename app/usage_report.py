"""Kryex Labs staff reports over the gateway's own call log: Model health and Spend.

Both read kryex.gateway_usage (one row per model call Kryex Server made) under the same filters:

    from / to   UTC days, inclusive (or `hours` for a rolling window); at most 366 days
    org         an org id, or "" for every org
    user        free text: part of a person's email or name
    model       a gateway model key
    provider    the provider the model is configured with (gateway_models.provider)
    status      "ok" | "failed" | ""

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


def parse_filters(frm=None, to=None, hours=None, org="", user="", model="", provider="", status="") -> dict:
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
            "status": st if st in ("ok", "failed") else ""}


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


def spend(con, fl: dict) -> dict:
    where, a = _where(fl)
    have_cost = _has_cost_columns(con)
    cost_expr = "g.cost_usd" if have_cost else "null::numeric"

    # Per provider in this view: calls, tokens, and the money its own responses reported.
    # Claude through Microsoft Foundry is configured as provider "anthropic" but billed by Azure, so it is
    # its own route here: Anthropic's bill never contains it.
    providers = []
    for pv, calls, tin, cached, written, tout, usd, priced in con.run(f"""
            select case when gm.provider = 'anthropic' and gm.base_url not ilike '%api.anthropic.com%'
                        then 'anthropic-foundry' else coalesce(gm.provider, 'unknown') end,
                   count(*), coalesce(sum(g.tokens_in), 0),
                   coalesce(sum(g.tokens_cached), 0), coalesce(sum(g.tokens_cache_write), 0),
                   coalesce(sum(g.tokens_out), 0), sum({cost_expr}), count({cost_expr})
              {_FROM} where {where} group by 1 order by 2 desc""", **a):
        providers.append({"provider": pv, "calls": int(calls), "tokens_in": int(tin), "tokens_cached": int(cached),
                          "tokens_cache_write": int(written), "tokens_out": int(tout),
                          "reported_usd": _money(usd), "reported_calls": int(priced)})

    # Per request (exact, attributable).
    by_model = [{"model": r[0], "display_name": r[1] or r[0], "provider": r[2], "calls": int(r[3]),
                 "priced_calls": int(r[4]), "usd": _money(r[5]), "tokens_in": int(r[6]), "tokens_cached": int(r[7]),
                 "tokens_out": int(r[8])}
                for r in con.run(f"""
            select g.model, max(gm.display_name), coalesce(max(gm.provider), 'unknown'), count(*), count({cost_expr}),
                   sum({cost_expr}), coalesce(sum(g.tokens_in), 0), coalesce(sum(g.tokens_cached), 0),
                   coalesce(sum(g.tokens_out), 0)
              {_FROM} where {where} group by g.model
            having count({cost_expr}) > 0 order by 6 desc nulls last""", **a)] if have_cost else []
    by_org = [{"org_id": str(r[0]) if r[0] else "", "name": r[1] or "—", "priced_calls": int(r[2]), "usd": _money(r[3])}
              for r in con.run(f"""
            select p.org_id, max(o.name), count({cost_expr}), sum({cost_expr})
              {_FROM} left join kryex.orgs o on o.id = p.org_id
             where {where} and {cost_expr} is not null group by p.org_id order by 4 desc limit 50""", **a)] if have_cost else []
    by_user = [{"user_id": str(r[0]), "email": r[1], "name": r[2] or "", "org": r[3] or "", "priced_calls": int(r[4]),
                "usd": _money(r[5])}
               for r in con.run(f"""
            select g.user_id, max(p.email), max(coalesce(nullif(p.display_name, ''), p.full_name)), max(o.name),
                   count({cost_expr}), sum({cost_expr})
              {_FROM} left join kryex.orgs o on o.id = p.org_id
             where {where} and {cost_expr} is not null group by g.user_id order by 6 desc limit 25""", **a)] if have_cost else []
    per_day_req = {d: _money(u) for d, u in con.run(f"""
            select to_char(date_trunc('day', g.ts at time zone 'UTC'), 'YYYY-MM-DD'), sum({cost_expr})
              {_FROM} where {where} and {cost_expr} is not null group by 1""", **a)} if have_cost else {}
    per_request_total = round(sum(m["usd"] for m in by_model), 6)

    # Per day, from the provider's bill. Exact per day and model, but no org or person in it.
    bills = {"lines": [], "by_day": {}, "total": 0.0, "excluded_reason": ""}
    billed_models = []
    if fl["org"] or fl["user"]:
        bills["excluded_reason"] = "person_or_org_filter"
    elif fl["status"] == "failed":
        bills["excluded_reason"] = "failed_filter"
    elif _pc.tables_ready(con):
        upstream_of = {}   # upstream model -> [kryex keys] for direct-Anthropic models
        for k, um in con.run("""select key, upstream_model from kryex.gateway_models
                                 where provider = 'anthropic' and base_url ilike '%api.anthropic.com%'"""):
            upstream_of.setdefault(um, []).append(k)
        want_models = None
        if fl["model"]:
            want_models = [um for um, keys in upstream_of.items() if fl["model"] in keys]
        if fl["provider"] and fl["provider"] not in DAILY_BILL:
            want_models = []
        if want_models is None or want_models:
            mw = " and model = any(:wm)" if want_models is not None else ""
            args = {"a": date.fromisoformat(fl["from"]), "b": date.fromisoformat(fl["to"])}
            if want_models is not None:
                args["wm"] = want_models
            per_model = {}
            for prov, d, model, ctype, ttype, usd in con.run(f"""
                    select provider, day, model, cost_type, token_type, sum(amount_usd)
                      from kryex.provider_costs where day >= :a and day <= :b{mw}
                     group by 1, 2, 3, 4, 5""", **args):
                ds = d.isoformat()
                bills["by_day"][ds] = round(bills["by_day"].get(ds, 0.0) + float(usd), 6)
                key = (prov, model or "")
                pm = per_model.setdefault(key, {"provider": prov, "model": model or "", "usd": 0.0, "parts": {},
                                                "used_by": upstream_of.get(model or "", [])})
                pm["usd"] += float(usd)
                part = ttype or ctype or "other"
                pm["parts"][part] = round(pm["parts"].get(part, 0.0) + float(usd), 6)
            billed_models = sorted(({**v, "usd": round(v["usd"], 6)} for v in per_model.values()),
                                   key=lambda v: -v["usd"])
            bills["total"] = round(sum(v["usd"] for v in billed_models), 6)

    # Each provider in view, and where (if anywhere) its real money comes from.
    sync = {s["provider"]: s for s in _pc.status(con)}
    coverage = []
    for p in providers:
        pv = p["provider"]
        if pv in PER_REQUEST:
            src = "per_request"
        elif pv in DAILY_BILL:
            # Only direct api.anthropic.com keys are on Anthropic's bill; Claude through Azure is not.
            src = "daily_bill" if sync.get(pv, {}).get("configured") else "daily_bill_not_connected"
        else:
            src = "none"
        coverage.append({**p, "source": src})
    # Anthropic models routed through Microsoft Foundry are billed by Azure, not on Anthropic's report.
    azure_claude = {k for (k,) in con.run("""select key from kryex.gateway_models
                                              where provider = 'anthropic' and base_url not ilike '%api.anthropic.com%'""")}

    days = []
    day, last = date.fromisoformat(fl["from"]), date.fromisoformat(fl["to"])
    while day <= last:
        k = day.isoformat()
        days.append({"date": k, "per_request": per_day_req.get(k, 0.0), "billed": bills["by_day"].get(k, 0.0)})
        day += timedelta(days=1)

    return {
        "total_known": round(per_request_total + bills["total"], 6),
        "per_request": {"total": per_request_total, "by_model": by_model, "by_org": by_org, "by_user": by_user},
        "billed": {"total": bills["total"], "by_model": billed_models, "excluded_reason": bills["excluded_reason"]},
        "series": days,
        "coverage": coverage,
        "azure_claude_models": sorted(azure_claude),
        "billing_sources": list(sync.values()),
        "cost_columns": have_cost,
    }


def spend_csv(con, fl: dict) -> str:
    d = spend(con, fl)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["source", "provider", "model", "org", "person", "person_name", "calls_with_reported_cost", "usd"])
    for m in d["per_request"]["by_model"]:
        w.writerow(["per_request", m["provider"], _safe(m["model"]), "", "", "", m["priced_calls"], f'{m["usd"]:.6f}'])
    for o in d["per_request"]["by_org"]:
        w.writerow(["per_request_by_org", "", "", _safe(o["name"]), "", "", o["priced_calls"], f'{o["usd"]:.6f}'])
    for u in d["per_request"]["by_user"]:
        w.writerow(["per_request_by_person", "", "", _safe(u["org"]), _safe(u["email"]), _safe(u["name"]), u["priced_calls"], f'{u["usd"]:.6f}'])
    for b in d["billed"]["by_model"]:
        w.writerow(["provider_bill", b["provider"], _safe(b["model"]), "", "", "", "", f'{b["usd"]:.6f}'])
    for s in d["series"]:
        if s["per_request"] or s["billed"]:
            w.writerow([f'day:{s["date"]}', "", "", "", "", "", "", f'{s["per_request"] + s["billed"]:.6f}'])
    return buf.getvalue()
