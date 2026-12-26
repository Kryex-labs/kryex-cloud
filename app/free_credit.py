"""Free credit: Kryex's free models measured in dollars, not tokens.

Every person gets the same daily amount (e.g. $0.15) to spend on the models staff put in the credit (Kryex Admin >
Access & quotas > Free credit). One pot for all of them, so a cheap model simply lasts longer than a dear one, and
the most Kryex can spend on free use in a day is exactly people x amount. Each call costs what the provider billed
for it (Hopscotch's and OpenRouter's own figure; the model's list price only when a provider gives none).

The day is the calendar day in UTC: everyone's amount starts again at midnight UTC. Until 2026-12-26 it ran 24 hours
from each person's first call, so someone who used it up one evening was still refused the whole next morning ("you've
used today's free usage" -- yesterday's), and each day's start drifted later. A window set to another length than 24
hours still runs from the first call.

  settings(con)                    {daily_usd, hours, models}: the rule (free-users org settings, cached briefly)
  save(con, raw, actor)            staff change it (validated, audited)
  rule_for(con, model_key)         the rule when this model draws from the credit and it is on, else None
  state(con, user_id, rule)        {unit, used, limit, left, reset_at, hours, low}: where the person stands now
  after(info, cost)                the same with one more call's cost added (what the app shows after a reply)
  charge(con, user_id, usd, rule)  add a call's cost to the person's window (a new window when the old one ended)
  blocked_body(info, key, name)    the 429 when the credit is spent: plain words + own key / OpenRouter
  call_cost(...) / estimate(...)   a call's dollars when the provider didn't say (list price)
  snapshot(con, user_id)           the Usage page: the credit, and what each model has cost in this window

Models in the credit are governed by dollars only: their token limits don't apply and they never draw on the token
pool. A model taken out of the credit goes back to its token limit. Own-key calls never come here.
"""
from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timedelta, timezone

log = logging.getLogger("kryex.free_credit")

SETTINGS_KEY = "free_credit"
DEFAULTS = {"daily_usd": 0.0, "hours": 24, "models": []}
MAX_USD = 100.0
LOW_SHARE = 0.25                     # under a quarter left: the app says so and offers own key / OpenRouter
_TTL = 20.0                          # seconds an instance keeps the rule (a staff change on another instance)
_SETTINGS = {"at": 0.0, "v": None}
_MODELS = {"at": 0.0, "v": {}}       # model key -> (provider, upstream_model, base_url), for list-price estimates
# A call no price is known for at all (neither the provider nor a list price): charged at this rate rather than
# nothing, so free use can never go unmetered. $/token.
FALLBACK_IN, FALLBACK_OUT = 0.5e-6, 2.0e-6
# An everyday Chat reply, in tokens at the full input price: what the model list uses to say about how many replies a
# day's credit buys on each model (gateway.list_models free_credit_replies). Set so it gives what people really got in the
# 30 days to 2026-12-26: a call cost $0.0024 on Haiku and $0.05-0.08 on Sonnet, and everyone who used Sonnet alone was out
# after 3. (6,000 in, 700 out before: the app promised "about 8 replies a day" on Sonnet.)
TYPICAL_REPLY = (18000, 1500)


def _now():
    return datetime.now(timezone.utc)


def clean(raw) -> dict:
    """The rule from whatever was stored or sent: amount 0..$100 (0 = off), window 1..168 hours, up to 50 model keys."""
    raw = raw if isinstance(raw, dict) else {}
    out = dict(DEFAULTS)
    try:
        usd = float(raw.get("daily_usd", 0) or 0)
        if usd == usd and 0 <= usd <= MAX_USD:
            out["daily_usd"] = round(usd, 4)
    except (TypeError, ValueError):
        pass
    try:
        out["hours"] = min(168, max(1, int(raw.get("hours", 24) or 24)))
    except (TypeError, ValueError):
        pass
    ms = raw.get("models")
    if isinstance(ms, list):
        seen = []
        for m in ms:
            k = str(m or "").strip()[:200]
            if k and k not in seen:
                seen.append(k)
        out["models"] = seen[:50]
    return out


def settings(con) -> dict:
    if _SETTINGS["v"] is not None and time.time() - _SETTINGS["at"] < _TTL:
        return _SETTINGS["v"]
    from . import policy as _policy
    try:
        r = con.run("select settings->'free_credit' from kryex.orgs where id = cast(:o as uuid)", o=_policy.FREE_ORG)
        raw = r[0][0] if r else None
        if isinstance(raw, str):
            raw = json.loads(raw)
    except Exception:
        # One failed read doesn't change the rule: the last one read stays (and is read again on the next call). Before,
        # free usage read as "off" for 20 seconds and people were held to token limits that aren't theirs.
        if _SETTINGS["v"] is not None:
            return _SETTINGS["v"]
        raw = None
    v = clean(raw)
    _SETTINGS.update(at=time.time(), v=v)
    return v


def kryex_models(con) -> list:
    """Kryex's own models staff can put in the credit: [{key, display_name, enabled, org}] (both Kryex orgs)."""
    from . import policy as _policy
    rows = con.run("""select key, display_name, enabled, org_id::text from kryex.gateway_models
                       where org_id is null or org_id in (cast(:f as uuid), cast(:d as uuid))
                       order by lower(display_name), key""", f=_policy.FREE_ORG, d=_policy.DEFAULT_ORG)
    return [{"key": k, "display_name": n, "enabled": bool(e), "org": o} for k, n, e, o in rows]


def save(con, raw: dict, actor: str) -> dict:
    """Staff set the amount, the window and the models. Unknown model keys are refused (ValueError)."""
    from . import policy as _policy
    v = clean({**settings(con), **(raw or {})})
    known = {m["key"] for m in kryex_models(con)}
    bad = [k for k in v["models"] if k not in known]
    if bad:
        raise ValueError(f"not one of Kryex's own models: {', '.join(bad)}")
    con.run("""update kryex.orgs set settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{free_credit}', cast(:v as jsonb), true)
                where id = cast(:o as uuid)""", v=json.dumps(v), o=_policy.FREE_ORG)
    _policy.audit_event(con, "admin", actor, "platform.free_credit.updated", v, org_id=_policy.FREE_ORG)
    _SETTINGS.update(at=0.0, v=None)
    return v


def rule_for(con, model_key: str) -> dict | None:
    """The rule when `model_key` draws from the free credit and the credit is on; None otherwise (tokens as before)."""
    if not model_key or str(model_key).startswith("own:"):
        return None
    try:
        s = settings(con)
    except Exception:
        return None
    return s if s["daily_usd"] > 0 and model_key in s["models"] else None


def _day_start(now) -> datetime:
    """Midnight UTC of `now`'s day (whatever zone `now` is in)."""
    return now.astimezone(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)


def _daily(hours) -> bool:
    return int(hours or 24) == 24


def _cut(hours, now) -> datetime:
    """A window that started at or before this moment is over (`window_start <= :cut` in the statements below). A 24-hour
    window is today's: one that started before midnight UTC is over the moment the day changes."""
    if _daily(hours):
        return _day_start(now) - timedelta(microseconds=1)
    return now - timedelta(hours=int(hours))


def _running(start, hours, now) -> bool:
    """Whether a window that started at `start` still counts (None: no window yet)."""
    return start is not None and start > _cut(hours, now)


def _window(row, hours: int, now) -> tuple:
    """(used, reset_at) for a (window_start, used_usd) row or None: a window that ended reads as zero."""
    live = bool(row) and _running(row[0], hours, now)
    used = float(row[1] or 0) if live else 0.0
    if _daily(hours):
        return used, _day_start(now) + timedelta(days=1)
    return used, (row[0] if live else now) + timedelta(hours=int(hours))


def info(used: float, rule: dict, reset_at, extra: float = 0.0, base=None) -> dict:
    """limit = this person's daily amount (`base`: their own one, else everyone's) + what staff added to this window."""
    base = float(rule["daily_usd"]) if base is None else float(base)
    extra = round(max(0.0, float(extra or 0)), 6)
    limit = round(base + extra, 6)
    used = round(max(0.0, float(used)), 6)
    left = round(max(0.0, limit - used), 6)
    return {"unit": "usd", "used": used, "limit": limit, "left": left,
            "reset_at": reset_at.isoformat() if hasattr(reset_at, "isoformat") else str(reset_at),
            "hours": int(rule["hours"]), "low": left < limit * LOW_SHARE, "base": round(base, 6), "extra": extra}


def state(con, user_id: str, rule: dict, now=None) -> dict:
    """Where the person stands: their window, what staff added to it, their own daily amount -- one query."""
    now = now or _now()
    try:
        r = con.run("""select w.window_start, w.used_usd, w.extra_usd, o.daily_usd
                         from (select cast(:u as uuid) as uid) x
                         left join kryex.user_credit_window w on w.user_id = x.uid
                         left join kryex.user_credit_override o on o.user_id = x.uid""", u=user_id)
        ws, used_raw, extra_raw, daily = r[0] if r else (None, None, None, None)
    except Exception:      # migration 099 not applied yet: everyone's amount, no extras
        r = con.run("select window_start, used_usd from kryex.user_credit_window where user_id = cast(:u as uuid)", u=user_id)
        ws, used_raw, extra_raw, daily = (r[0][0], r[0][1], 0, None) if r else (None, None, 0, None)
    used, reset_at = _window((ws, used_raw) if ws is not None else None, rule["hours"], now)
    running = _running(ws, rule["hours"], now)
    out = info(used, rule, reset_at, extra=float(extra_raw or 0) if running else 0.0,
               base=float(daily) if daily is not None else None)
    out["own_amount"] = daily is not None          # staff set this person's own daily amount
    out["started_at"] = ws.isoformat() if running and hasattr(ws, "isoformat") else None     # first use this window
    return out


def spent(st: dict) -> bool:
    """Nothing left. A person staff set to $0 (their own amount) has nothing to spend from the start."""
    return bool(st) and st["used"] >= st["limit"]


def after(st: dict | None, cost, now=None) -> dict | None:
    """The credit as it stands once this call is paid for (what the app shows when the reply ends)."""
    if not st:
        return st
    try:
        c = max(0.0, float(cost or 0))
    except (TypeError, ValueError):
        c = 0.0
    rule = {"daily_usd": st.get("base", st["limit"]), "hours": st.get("hours", 24)}
    try:      # the window ended while the call ran (a long reply across midnight UTC): it is the new one's first call
        now = now or _now()
        if now >= datetime.fromisoformat(str(st["reset_at"])):
            return info(c, rule, _window(None, rule["hours"], now)[1])
    except (TypeError, ValueError):
        pass
    return info(st["used"] + c, rule, st["reset_at"], extra=st.get("extra", 0.0))


def charge(con, user_id: str, usd, rule: dict, now=None) -> None:
    """Add a call's cost to the person's window; the first call after a window ended opens a new one."""
    try:
        c = max(0.0, float(usd or 0))
    except (TypeError, ValueError):
        c = 0.0
    now = now or _now()
    args = dict(u=user_id, now=now, c=round(c, 6), cut=_cut(rule["hours"], now))
    try:
        con.run("""insert into kryex.user_credit_window (user_id, window_start, used_usd)
                   values (cast(:u as uuid), :now, :c)
                   on conflict (user_id) do update set
                     window_start = case when kryex.user_credit_window.window_start <= :cut then :now
                                         else kryex.user_credit_window.window_start end,
                     used_usd     = case when kryex.user_credit_window.window_start <= :cut then :c
                                         else kryex.user_credit_window.used_usd + :c end,
                     extra_usd    = case when kryex.user_credit_window.window_start <= :cut then 0
                                         else kryex.user_credit_window.extra_usd end""", **args)
    except Exception:      # migration 099 not applied yet (no extra_usd)
        con.run("""insert into kryex.user_credit_window (user_id, window_start, used_usd)
                   values (cast(:u as uuid), :now, :c)
                   on conflict (user_id) do update set
                     window_start = case when kryex.user_credit_window.window_start <= :cut then :now
                                         else kryex.user_credit_window.window_start end,
                     used_usd     = case when kryex.user_credit_window.window_start <= :cut then :c
                                         else kryex.user_credit_window.used_usd + :c end""", **args)


# ── one person (Kryex Admin > Access & quotas > a person > Free usage) ─────────────────────────────────────────────
def _usd(v, lo=0.0, hi=MAX_USD) -> float:
    try:
        v = float(v)
    except (TypeError, ValueError):
        raise ValueError("an amount in dollars")
    if v != v or v < lo or v > hi:
        raise ValueError(f"between ${lo:g} and ${hi:g}")
    return round(v, 4)


def add_extra(con, user_id: str, usd, rule: dict, now=None) -> None:
    """Staff give this person more for the window that is running (one opens now if none is). It ends with the
    window; the next one is their normal amount again. Always enough to let them go on: for someone already past their
    amount (a last long reply can end well past it) it counts from what they have used, so "Give $0.05 more" is $0.05."""
    x = _usd(usd, 0.01, MAX_USD)
    now = now or _now()
    con.run("""insert into kryex.user_credit_window (user_id, window_start, used_usd, extra_usd)
               values (cast(:u as uuid), :now, 0, :x)
               on conflict (user_id) do update set
                 window_start = case when kryex.user_credit_window.window_start <= :cut then :now
                                     else kryex.user_credit_window.window_start end,
                 used_usd     = case when kryex.user_credit_window.window_start <= :cut then 0
                                     else kryex.user_credit_window.used_usd end,
                 extra_usd    = case when kryex.user_credit_window.window_start <= :cut then :x
                                     else greatest(kryex.user_credit_window.extra_usd,
                                                   kryex.user_credit_window.used_usd - coalesce(
                                                       (select o.daily_usd from kryex.user_credit_override o
                                                         where o.user_id = cast(:u as uuid)), cast(:base as numeric))) + :x end""",
            u=user_id, now=now, x=x, cut=_cut(rule["hours"], now), base=float(rule["daily_usd"]))


def set_daily(con, user_id: str, usd, actor: str = "") -> None:
    """This person's own daily amount (None: back to the amount everyone gets)."""
    if usd is None:
        con.run("delete from kryex.user_credit_override where user_id = cast(:u as uuid)", u=user_id)
        return
    d = _usd(usd, 0.0, MAX_USD)
    con.run("""insert into kryex.user_credit_override (user_id, daily_usd, updated_by) values (cast(:u as uuid), :d, :a)
               on conflict (user_id) do update set daily_usd = :d, updated_by = :a, updated_at = now()""",
            u=user_id, d=d, a=str(actor or "")[:200])


def reset(con, user_id: str) -> None:
    """Start this person over now: nothing used, their full amount (any extra given ends too)."""
    con.run("delete from kryex.user_credit_window where user_id = cast(:u as uuid)", u=user_id)


def money(v: float) -> str:
    """$0.15 / $0.04 / <$0.01 -- how the amount reads in a sentence."""
    v = float(v or 0)
    if v <= 0:
        return "$0"
    if v < 0.01:
        return "<$0.01"
    return f"${v:,.2f}"


def blocked_body(st: dict, model_key: str, model_name: str = "", unavailable: bool = False) -> dict:
    """The 429 for a spent credit. `detail` is what every app shows; `code` lets the app offer its own key /
    Connect OpenRouter. No alternatives: every model in the credit shares it. The way forward is the person's own key:
    no refill time in the words (Deepak, 2026-11-26: "don't show the refill to the free users, they should be bringing
    their key"); `reset_at` stays in the structured fields for Kryex staff tools.
    unavailable: the model asked for is not in the credit but can't answer (its provider refused Kryex or is down), and
    every model that could stand in for it is in the credit, which is spent (gateway._free_fallback)."""
    # "daily quota exhausted" is how every Kryex Code since 0.2.30 recognises a Kryex limit that waiting can't clear:
    # without it an older app reads the 429 as a provider rate limit and retries it.
    if float(st.get("limit") or 0) <= 0:      # staff set this person's own amount to $0
        detail = ("Free usage isn't on for your account (daily quota exhausted: $0). "
                  "Add your own key or connect OpenRouter to keep going.")
    else:
        detail = (f"You've used today's free usage (daily quota exhausted: {money(st['limit'])}). "
                  "Add your own key or connect OpenRouter to keep going.")
    if unavailable:
        detail = f"{model_name or model_key} isn't available right now. {detail}"
    return {"detail": detail,
            "code": "free_credit_used", "model": model_key, "model_name": model_name or model_key,
            "scope": "credit", "unit": "usd", "used": st["used"], "limit": st["limit"], "left": 0.0,
            "reset_at": st["reset_at"], "alternatives": [], "actions": ["own_key", "openrouter"],
            **({"unavailable": True} if unavailable else {})}


def call_cost(provider: str, upstream_model: str, base_url: str, usage: dict) -> float | None:
    """A call's dollars from its token counts (the model's list price), or None when no price is known."""
    if not isinstance(usage, dict):
        return None
    try:
        from .chat import hopscotch as _hs
        if _hs.is_hopscotch(base_url):
            return _hs.cost(upstream_model, _hs.normalize_usage(usage))
    except Exception:
        pass
    try:
        from .chat import prices as _prices
        return _prices.calculated(provider or "", upstream_model, usage, base_url=base_url or "")
    except Exception:
        return None


def _model_row(con, model_key: str):
    if time.time() - _MODELS["at"] > 300:
        _MODELS.update(at=time.time(), v={})
    if model_key not in _MODELS["v"]:
        r = con.run("select provider, upstream_model, base_url from kryex.gateway_models where key = :k", k=model_key)
        _MODELS["v"][model_key] = tuple(r[0]) if r else ("", "", "")
    return _MODELS["v"][model_key]


def estimate(con, model_key: str, tin: int, tout: int, cached=None, cache_write=None, cache_write_1h=None) -> float:
    """What a call cost when the provider didn't say (Anthropic never does; a reply cut off before its usage arrived):
    list price, else the fallback rate. cache_write_1h: the part of the writes kept for an hour, which costs more (until
    2026-12-26 it was counted like the rest: 11% too little on Haiku, 20% on Sonnet). Never None: free use is always
    metered."""
    usage = {"prompt_tokens": int(tin or 0), "completion_tokens": int(tout or 0),
             "prompt_tokens_details": {"cached_tokens": int(cached or 0), "cache_write_tokens": int(cache_write or 0),
                                       "cache_write_1h_tokens": int(cache_write_1h or 0)}}
    try:
        provider, upstream, base = _model_row(con, model_key)
        c = call_cost(provider, upstream, base, usage)
        if c is not None:
            return float(c)
    except Exception as e:
        log.info("free credit estimate: no list price for %s (%s)", model_key, e)
    return int(tin or 0) * FALLBACK_IN + int(tout or 0) * FALLBACK_OUT


def snapshot(con, user_id: str, now=None) -> dict | None:
    """For the Usage page: the credit now and what each of its models has cost this person in the current window.
    None when the credit is off."""
    s = settings(con)
    if not s["daily_usd"] > 0 or not s["models"]:
        return None
    now = now or _now()
    st = state(con, user_id, s, now)
    by_model = []
    try:
        if st["used"] > 0 and st.get("started_at"):
            # The call that opens a window is recorded a moment before its charge sets the window's start: a minute's
            # margin -- never before midnight, that was yesterday's usage.
            start = datetime.fromisoformat(st["started_at"]) - timedelta(minutes=1)
            if _daily(s["hours"]):
                start = max(start, _day_start(now))
            rows = con.run("""select model, coalesce(sum(cost_usd), 0), count(*) from kryex.gateway_usage
                               where user_id = cast(:u as uuid) and ts >= :s and model = any(:ms)
                                 and coalesce(client, '') <> 'server'
                               group by model order by 2 desc""", u=user_id, s=start, ms=s["models"])
            by_model = [{"key": k, "usd": round(float(c or 0), 6), "calls": int(n)} for k, c, n in rows]
    except Exception as e:
        log.info("free credit snapshot by model skipped: %s", e)
    return {**st, "models": list(s["models"]), "by_model": by_model, "everyone_usd": float(s["daily_usd"])}
