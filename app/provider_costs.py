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
    params = [("starting_at", f"{start.isoformat()}T00:00:00Z"), ("ending_at", f"{end_excl.isoformat()}T00:00:00Z"),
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
            for line in bucket.get("results") or []:
                out.append((day, line))
        pages += 1
        if not body.get("has_more") or not body.get("next_page") or pages > 50:
            break
        page = body["next_page"]
    return out


def sync_anthropic(con, days: int | None = None, session=None, own_txn: bool = True) -> dict:
    """Pull Anthropic's bill for the last `days` UTC days and replace those days in provider_costs.

    own_txn=False when the caller already holds a transaction (tests): the day swap then joins it."""
    if not anthropic_configured():
        return {"provider": "anthropic", "skipped": "no admin key"}
    if not tables_ready(con):
        return {"provider": "anthropic", "skipped": "migration 055 not applied"}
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
        except Exception as e:
            con.run("""insert into kryex.provider_cost_sync (provider, last_error, last_error_at)
                       values ('anthropic', :e, now())
                       on conflict (provider) do update set last_error = excluded.last_error,
                                                           last_error_at = excluded.last_error_at""",
                    e=str(e)[:500])
            log.warning("anthropic cost sync failed: %s", e)
            return {"provider": "anthropic", "error": str(e)[:300]}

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
                             "desc": (r.get("description") or "")[:500], "amount": usd}

        if own_txn:
            con.run("begin")
        try:
            con.run("delete from kryex.provider_costs where provider = 'anthropic' and day >= :a and day < :b",
                    a=start, b=end_excl)
            for v in rows.values():
                con.run("""insert into kryex.provider_costs
                             (provider, day, line, workspace_id, model, cost_type, token_type, description, amount_usd)
                           values ('anthropic', :d, :l, :w, :m, :ct, :tt, :ds, :a)""",
                        d=v["day"], l=v["line"], w=v["ws"], m=v["model"], ct=v["cost_type"],
                        tt=v["token_type"], ds=v["desc"], a=v["amount"])
            con.run("""insert into kryex.provider_cost_sync (provider, last_ok, last_error, covered_from, covered_to)
                       values ('anthropic', now(), null, :a, :t)
                       on conflict (provider) do update set
                           last_ok = now(), last_error = null,
                           covered_from = least(coalesce(kryex.provider_cost_sync.covered_from, excluded.covered_from),
                                                excluded.covered_from),
                           covered_to = excluded.covered_to""", a=start, t=today)
            if own_txn:
                con.run("commit")
        except Exception:
            if own_txn:
                con.run("rollback")
            raise
        total = sum((v["amount"] for v in rows.values()), Decimal(0))
        return {"provider": "anthropic", "days": days, "lines": len(rows), "usd": float(total)}
    finally:
        try:
            con.run("select pg_advisory_unlock(:k)", k=_LOCK_KEY)
        except Exception:
            pass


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
