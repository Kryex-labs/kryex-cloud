"""What the model providers actually billed Kryex -- pulled from their own billing APIs, never estimated.

Today: Anthropic's Usage and Cost Admin API (GET /v1/organizations/cost_report). It reports what the
organization was charged per UTC day, per workspace and per billed line (model x token type: uncached
input, cache reads, cache writes, output, web search...), in cents as decimal strings. Data lands
there within minutes of a call. We store each line exactly as billed in kryex.provider_costs and
replace a day's rows whole on every refresh, so a re-pull can never double count.

Needs an Anthropic Admin API key (sk-ant-admin01-...) in ANTHROPIC_ADMIN_KEY. Workspace keys are
refused by Anthropic. Without the key nothing is pulled and the Spend page says so.

ANTHROPIC_COST_WORKSPACES (optional, comma-separated workspace ids, "default" for the default
workspace) narrows the bill to the workspaces Kryex Server's keys live in, when the same Anthropic
organization is also used for other things. Unset = the whole organization.

Not covered here, on purpose: Claude through Microsoft Foundry / Azure (billed by Azure), AWS Bedrock
(billed by AWS), Mistral (no cost API). The Spend page lists them as "not reported".

Per-request money (OpenRouter's usage.cost) is recorded by the gateway itself, in gateway_usage.
"""
from __future__ import annotations

import hashlib
import logging
import os
import threading
import time
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation

import requests

from . import dbtx

log = logging.getLogger("kryex.provider_costs")

ANTHROPIC_COST_URL = "https://api.anthropic.com/v1/organizations/cost_report"
BACKFILL_DAYS = 31          # first pull: the last month
REFRESH_DAYS = 3            # later pulls: today and the two days before (late lines land on recent days)
_LOCK_KEY = 0x6B72_636F     # pg advisory lock id: one sync at a time across instances
_TIMEOUT = 20


def anthropic_key() -> str:
    return (os.environ.get("ANTHROPIC_ADMIN_KEY") or "").strip()


def anthropic_configured() -> bool:
    return anthropic_key().startswith("sk-ant-admin")


def _workspace_filter():
    raw = (os.environ.get("ANTHROPIC_COST_WORKSPACES") or "").strip()
    if not raw:
        return None
    return {("" if w.strip().lower() == "default" else w.strip()) for w in raw.split(",") if w.strip()}


def tables_ready(con) -> bool:
    try:
        return bool(con.run("select to_regclass('kryex.provider_costs') is not null")[0][0])
    except Exception:
        return False


def attribution_ready(con) -> bool:
    """Migration 056: Anthropic's token counts per key, the key list, and per-call 1-hour cache writes."""
    try:
        return bool(con.run("select to_regclass('kryex.provider_usage') is not null")[0][0])
    except Exception:
        return False


def _cents_to_usd(v) -> Decimal | None:
    try:
        d = Decimal(str(v))
    except (InvalidOperation, TypeError, ValueError):
        return None
    if not d.is_finite():
        return None
    return d / Decimal(100)


def _line_key(r: dict) -> str:
    parts = [str(r.get(k) or "") for k in ("workspace_id", "description", "cost_type", "token_type", "model",
                                           "service_tier", "context_window", "inference_geo", "speed")]
    return hashlib.sha1("|".join(parts).encode()).hexdigest()[:24]


def _fetch_anthropic(start: date, end_excl: date, session=None) -> list:
    """Every billed line in [start, end_excl), as [(day, line_dict), ...]. Raises on any API error."""
    http = session or requests
    headers = {"x-api-key": anthropic_key(), "anthropic-version": "2023-06-01",
               "User-Agent": "KryexServer/1.0 (https://kryexlabs.com)"}
    # Buckets are returned only if they END before ending_at, so ask one day past the window: today's
    # still-running bucket ends at tomorrow 00:00. Buckets outside the window are dropped below.
    params = [("starting_at", f"{start.isoformat()}T00:00:00Z"),
              ("ending_at", f"{(end_excl + timedelta(days=1)).isoformat()}T00:00:00Z"),
              ("group_by[]", "workspace_id"), ("group_by[]", "description"), ("bucket_width", "1d"), ("limit", "31")]
    out, page, pages = [], None, 0
    while True:
        q = params + ([("page", page)] if page else [])
        r = http.get(ANTHROPIC_COST_URL, headers=headers, params=q, timeout=_TIMEOUT)
        if r.status_code != 200:
            msg = ""
            try:
                msg = (r.json().get("error") or {}).get("message") or ""
            except Exception:
                msg = (r.text or "")[:200]
            raise RuntimeError(f"Anthropic cost report HTTP {r.status_code}: {msg[:300]}")
        body = r.json()
        for bucket in body.get("data") or []:
            day = datetime.fromisoformat(str(bucket["starting_at"]).replace("Z", "+00:00")).astimezone(timezone.utc).date()
            if not (start <= day < end_excl):
                continue
            for line in bucket.get("results") or []:
                out.append((day, line))
        pages += 1
        if not body.get("has_more") or not body.get("next_page") or pages > 50:
            break
        page = body["next_page"]
    return out


# ── Who used it: Anthropic's own token counts, per API key ───────────────────
# The cost report says what each (day, model, context tier, token type) line cost; the usage report says
# how many tokens of that type were used, per API key. Their ratio is the price Anthropic actually charged.
TOKEN_FIELDS = {                                   # cost-report token_type -> our token field
    "uncached_input_tokens": "uncached",
    "cache_read_input_tokens": "cache_read",
    "cache_creation.ephemeral_5m_input_tokens": "write_5m",
    "cache_creation.ephemeral_1h_input_tokens": "write_1h",
    "output_tokens": "output",
}
FIELDS = ("uncached", "cache_read", "write_5m", "write_1h", "output")
BANDS = ("0-200k", "200k-1M")
LONG_CONTEXT_FROM = 200_000      # prompts above this many input tokens are billed in the 200k-1M tier
USAGE_URL = "https://api.anthropic.com/v1/organizations/usage_report/messages"
KEYS_URL = "https://api.anthropic.com/v1/organizations/api_keys"


def line_band(r: dict) -> str:
    cw = r.get("context_window")
    if cw in BANDS:
        return cw
    return "200k-1M" if "1m context" in str(r.get("description") or "").lower() else "0-200k"


def request_band(prompt_tokens: int) -> str:
    return "200k-1M" if int(prompt_tokens or 0) > LONG_CONTEXT_FROM else "0-200k"


def _headers() -> dict:
    return {"x-api-key": anthropic_key(), "anthropic-version": "2023-06-01",
            "User-Agent": "KryexServer/1.0 (https://kryexlabs.com)"}


def _api_error(what: str, r) -> RuntimeError:
    try:
        msg = (r.json().get("error") or {}).get("message") or ""
    except Exception:
        msg = (r.text or "")[:200]
    return RuntimeError(f"Anthropic {what} HTTP {r.status_code}: {msg[:300]}")


def _fetch_usage(start: date, end_excl: date, session=None) -> list:
    """Tokens per (day, model, context tier, API key) in [start, end_excl), as Anthropic counted them."""
    http = session or requests
    params = [("starting_at", f"{start.isoformat()}T00:00:00Z"),
              ("ending_at", f"{(end_excl + timedelta(days=1)).isoformat()}T00:00:00Z"),     # see _fetch_anthropic
              ("group_by[]", "model"), ("group_by[]", "context_window"), ("group_by[]", "api_key_id"),
              ("bucket_width", "1d"), ("limit", "31")]
    wanted = _workspace_filter()
    if wanted is not None:
        params += [("workspace_ids[]", w) for w in sorted(wanted) if w]
    out, page, pages = [], None, 0
    while True:
        r = http.get(USAGE_URL, headers=_headers(), params=params + ([("page", page)] if page else []), timeout=_TIMEOUT)
        if r.status_code != 200:
            raise _api_error("usage report", r)
        body = r.json()
        for bucket in body.get("data") or []:
            day = datetime.fromisoformat(str(bucket["starting_at"]).replace("Z", "+00:00")).astimezone(timezone.utc).date()
            if not (start <= day < end_excl):
                continue
            for x in bucket.get("results") or []:
                cc = x.get("cache_creation") or {}
                out.append({"day": day, "model": x.get("model") or "", "band": x.get("context_window") or "0-200k",
                            "api_key_id": x.get("api_key_id") or "",
                            "uncached": int(x.get("uncached_input_tokens") or 0),
                            "cache_read": int(x.get("cache_read_input_tokens") or 0),
                            "write_5m": int(cc.get("ephemeral_5m_input_tokens") or 0),
                            "write_1h": int(cc.get("ephemeral_1h_input_tokens") or 0),
                            "output": int(x.get("output_tokens") or 0),
                            "web_search": int((x.get("server_tool_use") or {}).get("web_search_requests") or 0)})
        pages += 1
        if not body.get("has_more") or not body.get("next_page") or pages > 50:
            break
        page = body["next_page"]
    return out


def _fetch_keys(session=None) -> list:
    """Every API key of the Anthropic organization: id, name, the provider's redacted hint, status."""
    http = session or requests
    out, after, pages = [], None, 0
    while True:
        params = [("limit", "1000")] + ([("after_id", after)] if after else [])
        r = http.get(KEYS_URL, headers=_headers(), params=params, timeout=_TIMEOUT)
        if r.status_code != 200:
            raise _api_error("API key list", r)
        body = r.json()
        for k in body.get("data") or []:
            out.append({"id": k.get("id") or "", "name": k.get("name") or "", "hint": k.get("partial_key_hint") or "",
                        "status": k.get("status") or ""})
        pages += 1
        if not body.get("has_more") or not body.get("last_id") or pages > 20:
            break
        after = body["last_id"]
    return [k for k in out if k["id"]]


def hint_matches(hint: str, key: str) -> bool:
    """Anthropic shows a key as 'sk-ant-api03-R2D...igAA': its first characters and its last four."""
    if not hint or "..." not in hint or not key:
        return False
    pre, suf = hint.split("...", 1)
    return len(pre) >= 8 and len(suf) >= 3 and len(key) > len(pre) + len(suf) and key.startswith(pre) and key.endswith(suf)


def _kryex_models_by_key(con, keys: list) -> dict:
    """api_key_id -> the Kryex models (direct api.anthropic.com) whose stored key is that key.
    Keys are decrypted in memory only to compare against Anthropic's hint; nothing is stored or logged."""
    from . import gateway as _gw
    out = {k["id"]: [] for k in keys}
    for mk, api_key, hdrs in con.run("""select key, api_key, extra_headers from kryex.gateway_models
                                         where provider = 'anthropic' and base_url ilike '%api.anthropic.com%'"""):
        try:
            plain, _ = _gw._open_model_secrets(con, mk, api_key, hdrs)
        except Exception:
            continue
        for k in keys:
            if hint_matches(k["hint"], str(plain or "")):
                out[k["id"]].append(mk)
                break
    return out


def sync_anthropic(con, days: int | None = None, session=None, own_txn: bool = True) -> dict:
    """Pull Anthropic's bill, its token counts per API key and its key list for the last `days` UTC days,
    replace those days, and split the bill over the Kryex calls that caused it (allocate()).

    own_txn=False when the caller already holds a transaction (tests): the day swap then joins it."""
    if not anthropic_configured():
        return {"provider": "anthropic", "skipped": "no admin key"}
    if not tables_ready(con) or not attribution_ready(con):
        return {"provider": "anthropic", "skipped": "migrations 055/056 not applied"}
    if not con.run("select pg_try_advisory_lock(:k)", k=_LOCK_KEY)[0][0]:
        return {"provider": "anthropic", "skipped": "another sync is running"}
    try:
        st = con.run("select covered_from from kryex.provider_cost_sync where provider = 'anthropic'")
        if days is None:
            days = REFRESH_DAYS if (st and st[0][0]) else BACKFILL_DAYS
        days = max(1, min(int(days), 92))
        today = datetime.now(timezone.utc).date()
        start, end_excl = today - timedelta(days=days - 1), today + timedelta(days=1)
        try:
            lines = _fetch_anthropic(start, end_excl, session=session)
            usage = _fetch_usage(start, end_excl, session=session)
        except Exception as e:
            con.run("""insert into kryex.provider_cost_sync (provider, last_error, last_error_at)
                       values ('anthropic', :e, now())
                       on conflict (provider) do update set last_error = excluded.last_error,
                                                           last_error_at = excluded.last_error_at""",
                    e=str(e)[:500])
            log.warning("anthropic cost sync failed: %s", e)
            return {"provider": "anthropic", "error": str(e)[:300]}
        keys, key_error = None, ""
        try:
            keys = _fetch_keys(session=session)
        except Exception as e:      # the bill still lands; calls keep the key mapping from the last good pull
            key_error = str(e)[:300]
            log.warning("anthropic key list failed: %s", e)

        wanted = _workspace_filter()
        rows = {}
        for day, r in lines:
            if (r.get("currency") or "USD").upper() != "USD":
                continue
            ws = r.get("workspace_id") or ""
            if wanted is not None and ws not in wanted:
                continue
            usd = _cents_to_usd(r.get("amount"))
            if usd is None:
                continue
            key = (day, _line_key(r))
            if key in rows:
                rows[key]["amount"] += usd
            else:
                rows[key] = {"day": day, "line": key[1], "ws": ws or None, "model": r.get("model"),
                             "cost_type": r.get("cost_type"), "token_type": r.get("token_type"),
                             "desc": (r.get("description") or "")[:500], "amount": usd, "band": line_band(r)}

        urows = {}
        for u in usage:
            k = (u["day"], u["model"], u["band"], u["api_key_id"])
            if k in urows:
                for f in FIELDS + ("web_search",):
                    urows[k][f] += u[f]
            else:
                urows[k] = dict(u)
        key_models = _kryex_models_by_key(con, keys) if keys is not None else None

        tx = dbtx.begin(con) if own_txn else None
        try:
            con.run("delete from kryex.provider_costs where provider = 'anthropic' and day >= :a and day < :b",
                    a=start, b=end_excl)
            for v in rows.values():
                con.run("""insert into kryex.provider_costs
                             (provider, day, line, workspace_id, model, cost_type, token_type, description, amount_usd, band)
                           values ('anthropic', :d, :l, :w, :m, :ct, :tt, :ds, :a, :bd)""",
                        d=v["day"], l=v["line"], w=v["ws"], m=v["model"], ct=v["cost_type"],
                        tt=v["token_type"], ds=v["desc"], a=v["amount"], bd=v["band"])
            con.run("delete from kryex.provider_usage where provider = 'anthropic' and day >= :a and day < :b",
                    a=start, b=end_excl)
            for u in urows.values():
                con.run("""insert into kryex.provider_usage
                             (provider, day, model, band, api_key_id, uncached, cache_read, write_5m, write_1h, output, web_search)
                           values ('anthropic', :d, :m, :b, :k, :u, :r, :w5, :w1, :o, :ws)""",
                        d=u["day"], m=u["model"], b=u["band"], k=u["api_key_id"], u=u["uncached"], r=u["cache_read"],
                        w5=u["write_5m"], w1=u["write_1h"], o=u["output"], ws=u["web_search"])
            if key_models is not None:
                con.run("delete from kryex.provider_api_keys where provider = 'anthropic'")
                for k in keys:
                    con.run("""insert into kryex.provider_api_keys (provider, api_key_id, name, hint, status, kryex_models)
                               values ('anthropic', :i, :n, :h, :s, :m)""",
                            i=k["id"], n=k["name"][:200], h=k["hint"][:100], s=k["status"], m=key_models.get(k["id"], []))
            alloc = allocate(con, start, end_excl)
            con.run("""insert into kryex.provider_cost_sync (provider, last_ok, last_error, covered_from, covered_to)
                       values ('anthropic', now(), :ke, :a, :t)
                       on conflict (provider) do update set
                           last_ok = now(), last_error = excluded.last_error,
                           covered_from = least(coalesce(kryex.provider_cost_sync.covered_from, excluded.covered_from),
                                                excluded.covered_from),
                           covered_to = excluded.covered_to""", a=start, t=today,
                    ke=(f"Bill pulled, but the key list failed ({key_error}); calls were split with the previous key list."
                        if key_error else None))
            if own_txn:
                dbtx.commit(con, tx)
        except Exception:
            if own_txn:
                dbtx.rollback(con, tx)
            raise
        total = sum((v["amount"] for v in rows.values()), Decimal(0))
        return {"provider": "anthropic", "days": days, "lines": len(rows), "usd": float(total),
                "usage_rows": len(urows), "keys": len(keys or []), "allocated": alloc}
    finally:
        try:
            con.run("select pg_advisory_unlock(:k)", k=_LOCK_KEY)
        except Exception:
            pass


# ── Split the bill over the Kryex calls that caused it ───────────────────────
def _rates(con, start: date, end_excl: date):
    """(rates, kx_tokens, all_tokens): rate per (day, model, band, field) = billed / tokens counted, both
    from Anthropic, over every key; kx_tokens counts only the keys Kryex Server uses."""
    cost = {}
    for d, m, b, tt, amt in con.run("""select day, model, coalesce(band, '0-200k'), token_type, sum(amount_usd)
                                         from kryex.provider_costs
                                        where provider = 'anthropic' and day >= :a and day < :e and cost_type = 'tokens'
                                        group by 1, 2, 3, 4""", a=start, e=end_excl):
        f = TOKEN_FIELDS.get(tt or "")
        if f and m:
            cost[(d, m, b, f)] = cost.get((d, m, b, f), Decimal(0)) + Decimal(amt)
    kx_keys = {k for k, ms in con.run("""select api_key_id, kryex_models from kryex.provider_api_keys
                                          where provider = 'anthropic'""") if ms}
    all_t, kx_t = {}, {}
    for d, m, b, kid, *vals in con.run("""select day, model, band, api_key_id, uncached, cache_read, write_5m, write_1h, output
                                            from kryex.provider_usage
                                           where provider = 'anthropic' and day >= :a and day < :e""", a=start, e=end_excl):
        for f, v in zip(FIELDS, vals):
            all_t[(d, m, b, f)] = all_t.get((d, m, b, f), 0) + int(v)
            if kid in kx_keys:
                kx_t[(d, m, b, f)] = kx_t.get((d, m, b, f), 0) + int(v)
    rates = {k: cost[k] / Decimal(all_t[k]) for k in cost if all_t.get(k)}
    return rates, kx_t, all_t, cost


def _rate_for(rates: dict, latest: dict, d, m, b, f):
    """The day's own rate, else the same (model, tier, type) rate from the nearest billed day: Anthropic's
    per-token prices don't change from day to day, so this is still a price Anthropic actually charged."""
    r = rates.get((d, m, b, f))
    if r is not None:
        return r
    best = None
    for (dd, mm, bb, ff), rr in latest.items():
        if (mm, bb, ff) == (m, b, f) and (best is None or abs((dd - d).days) < abs((best[0] - d).days)):
            best = (dd, rr)
    return best[1] if best else None


def allocate(con, start: date, end_excl: date) -> dict:
    """Write cost_usd on every Kryex call to a model whose key is on Anthropic's bill, for [start, end_excl):
    its own tokens of each type x that type's rate. A call with tokens of a type that has no rate at all is
    left unpriced rather than half priced. Calls priced per request by another provider are never touched."""
    rates, kx_t, _all, _cost = _rates(con, start, end_excl)
    if not rates:          # wider window for the nearest-day fallback
        rates, _k, _a, _c = _rates(con, start - timedelta(days=31), end_excl)
    on_bill = sorted({m for (ms,) in con.run("""select kryex_models from kryex.provider_api_keys
                                                  where provider = 'anthropic'""") for m in (ms or [])})
    if not on_bill:
        con.run("""update kryex.gateway_usage set cost_usd = null, cost_source = null
                    where ts >= :a and ts < :e and cost_source like 'anthropic_bill%'""",
                a=datetime.combine(start, datetime.min.time(), tzinfo=timezone.utc),
                e=datetime.combine(end_excl, datetime.min.time(), tzinfo=timezone.utc))
        return {"calls": 0, "usd": 0.0, "unpriced": 0, "note": "no Kryex model uses a key on this bill"}
    ids, costs, sources, unpriced, total = [], [], [], 0, Decimal(0)
    for gid, d, um, tin, read, write, w1h, tout in con.run("""
            select g.id, (g.ts at time zone 'UTC')::date, gm.upstream_model, g.tokens_in, coalesce(g.tokens_cached, 0),
                   coalesce(g.tokens_cache_write, 0), g.tokens_cache_write_1h, g.tokens_out
              from kryex.gateway_usage g join kryex.gateway_models gm on gm.key = g.model
             where g.model = any(:mods) and g.ts >= :a and g.ts < :e
               and coalesce(g.cost_source, '') not in ('openrouter')""",
            mods=on_bill, a=datetime.combine(start, datetime.min.time(), tzinfo=timezone.utc),
            e=datetime.combine(end_excl, datetime.min.time(), tzinfo=timezone.utc)):
        tin, read, write, tout = int(tin or 0), int(read or 0), int(write or 0), int(tout or 0)
        band = request_band(tin)
        toks = {"uncached": max(0, tin - read - write), "cache_read": read, "output": tout}
        src = "anthropic_bill"
        if w1h is not None:
            toks["write_1h"] = min(int(w1h), write)
            toks["write_5m"] = write - toks["write_1h"]
        elif write:
            src = "anthropic_bill_blended"
        c, ok = Decimal(0), True
        for f, n in toks.items():
            if not n:
                continue
            r = _rate_for(rates, rates, d, um, band, f)
            if r is None:
                ok = False
                break
            c += r * n
        if ok and src == "anthropic_bill_blended":
            # Recorded before 1-hour writes were tracked: the day's write cost on Kryex's keys, per write token.
            r5, r1 = _rate_for(rates, rates, d, um, band, "write_5m"), _rate_for(rates, rates, d, um, band, "write_1h")
            n5, n1 = kx_t.get((d, um, band, "write_5m"), 0), kx_t.get((d, um, band, "write_1h"), 0)
            if n5 + n1 and (r5 is not None or not n5) and (r1 is not None or not n1):
                c += Decimal(write) * ((r5 or 0) * n5 + (r1 or 0) * n1) / Decimal(n5 + n1)
            else:
                ok = False
        ids.append(int(gid))
        if ok:
            costs.append(c.quantize(Decimal("0.0000000001")))
            sources.append(src)
            total += c
        else:
            costs.append(None)
            sources.append(None)
            unpriced += 1
    if ids:
        con.run("""update kryex.gateway_usage g set cost_usd = v.c, cost_source = v.s
                     from (select unnest(cast(:ids as bigint[])) as id, unnest(cast(:cs as numeric[])) as c,
                                  unnest(cast(:ss as text[])) as s) v
                    where g.id = v.id""", ids=ids, cs=[str(c) if c is not None else None for c in costs], ss=sources)
    return {"calls": len(ids), "usd": float(total), "unpriced": unpriced}


def reconcile(con, frm: date, to: date) -> dict:
    """Where every dollar of Anthropic's bill in [frm, to] went: Kryex Server's keys (split over people),
    other keys / the Console on the same account, and anything on Kryex's keys no recorded call explains."""
    end_excl = to + timedelta(days=1)
    if not tables_ready(con) or not attribution_ready(con):
        return {}
    bill = float(con.run("""select coalesce(sum(amount_usd), 0) from kryex.provider_costs
                             where provider = 'anthropic' and day >= :a and day < :e""", a=frm, e=end_excl)[0][0])
    try:
        rates, kx_t, _all, _cost = _rates(con, frm, end_excl)
    except Exception:
        return {"bill": bill}
    kryex_keys = float(sum(rates[k] * n for k, n in kx_t.items() if k in rates))
    attributed = float(con.run("""select coalesce(sum(cost_usd), 0) from kryex.gateway_usage
                                   where ts >= :a and ts < :e and cost_source like 'anthropic_bill%'""",
                               a=datetime.combine(frm, datetime.min.time(), tzinfo=timezone.utc),
                               e=datetime.combine(end_excl, datetime.min.time(), tzinfo=timezone.utc))[0][0])
    unpriced = int(con.run("""select count(*) from kryex.gateway_usage g join kryex.gateway_models gm on gm.key = g.model
                               where g.ts >= :a and g.ts < :e and g.cost_usd is null
                                 and g.model = any(select unnest(kryex_models) from kryex.provider_api_keys
                                                    where provider = 'anthropic')""",
                           a=datetime.combine(frm, datetime.min.time(), tzinfo=timezone.utc),
                           e=datetime.combine(end_excl, datetime.min.time(), tzinfo=timezone.utc))[0][0])
    blended = int(con.run("""select count(*) from kryex.gateway_usage where ts >= :a and ts < :e
                              and cost_source = 'anthropic_bill_blended'""",
                          a=datetime.combine(frm, datetime.min.time(), tzinfo=timezone.utc),
                          e=datetime.combine(end_excl, datetime.min.time(), tzinfo=timezone.utc))[0][0])
    keys = [{"id": i, "name": n, "hint": h, "status": s, "kryex_models": list(m or [])} for i, n, h, s, m in con.run(
        "select api_key_id, name, hint, status, kryex_models from kryex.provider_api_keys where provider = 'anthropic' order by name")]
    return {"bill": round(bill, 6), "kryex_keys": round(kryex_keys, 6), "attributed": round(attributed, 6),
            "other_usage": round(bill - kryex_keys, 6), "unexplained": round(kryex_keys - attributed, 6),
            "unpriced_calls": unpriced, "blended_calls": blended, "keys": keys}


def status(con) -> list:
    """One entry per provider that has a billing pull: configured?, last good pull, last error, coverage."""
    st = {}
    if tables_ready(con):
        for p, ok, err, err_at, cf, ct in con.run(
                "select provider, last_ok, last_error, last_error_at, covered_from, covered_to from kryex.provider_cost_sync"):
            st[p] = {"last_ok": ok.isoformat() if ok else None, "last_error": err or "",
                     "last_error_at": err_at.isoformat() if err_at else None,
                     "covered_from": cf.isoformat() if cf else None, "covered_to": ct.isoformat() if ct else None}
    a = {"provider": "anthropic", "configured": anthropic_configured(), "tables": tables_ready(con),
         "workspaces": sorted(w or "default" for w in (_workspace_filter() or [])) or None,
         **{"last_ok": None, "last_error": "", "last_error_at": None, "covered_from": None, "covered_to": None},
         **st.get("anthropic", {})}
    return [a]


def tick():
    """One pull for Cloud Scheduler (app/background.py) or the thread below."""
    from .main import db
    if not anthropic_configured():
        return {"skipped": "no billing API configured"}
    with db() as con:
        return sync_anthropic(con)


_started = False


def start():
    """Self-hosted / no-scheduler mode: pull the bill hourly on a background thread."""
    global _started
    from . import background as _bg
    if _started or not _bg.threads_mode() or not anthropic_configured():
        return
    _started = True

    def loop():
        time.sleep(60)
        while True:
            try:
                tick()
            except Exception as e:
                log.warning("provider cost pull skipped: %s", e)
            time.sleep(3600)

    threading.Thread(target=loop, name="provider-costs", daemon=True).start()
