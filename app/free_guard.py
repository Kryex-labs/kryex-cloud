"""Kryex's free plan, kept from being flooded or running away. Kryex's own free models and the free-users org only.

Natural use never meets any of this. Every limit sits well above the busiest genuine free user so far (October 2026:
at most 27 model calls in a minute and 249 in an hour), and Kryex Code waits and retries on its own when it's asked to
slow down. People's own models and keys are never touched.

1. Pace (per account): at most per_minute (60) calls a minute and per_hour (600) an hour to Kryex's free models.
   Past that: 429 {"code": "rate_limited", "retry_after", "message"} with a Retry-After header.
2. Flood (per account): an account that keeps going after being told to slow down (flood_refusals = 30 refused calls
   in 10 minutes -- a script, not a person) has its free models paused for pause_hours (3), with one email saying why
   and until when; Kryex staff are told. The third pause within 7 days switches them off until staff look.
3. Circuit breaker (the whole free plan): today's spend on Kryex's free models (the recorded cost, plus an estimate for
   calls the provider hasn't priced yet). Past pause_top_usd ($150) the top models (keys containing a top_models word,
   "opus") pause for every free account until midnight UTC; past everyday_only_usd ($250) only the everyday model still
   runs. 403 {"code": "free_plan_busy", ...} naming what still works (403: waiting won't help, so the app doesn't
   retry). Kryex staff get one email per level per day.
4. Sign-in pace (per IP): at most signin_per_10min (150) sign-in starts and licence requests from one IP in 10 minutes;
   past that, 429 with a plain message. A class of 30 signing in together (about 3 requests each) stays below it.

5. Network guard (per IP, every endpoint): a network getting refused_per_minute (300) refused answers (401/403/404/
   405) in a minute -- something sweeping the API, not a person -- is blocked entirely for auto_block_hours (1)
   (user_admin.block_network, kind ip_all), and Kryex staff get one email. A person's app with an expired sign-in
   gets a handful of refusals, nowhere near it. Trusted networks are never blocked.
6. Coupons: at most coupon_tries_per_hour (10) redeem attempts per account.

Growth never trips any of this by itself:
  * the pace and flood limits are per account, so more people means nothing for any one of them;
  * the circuit breaker's amounts are for base_users (5) regular free accounts and grow with them: with 50 regular
    accounts active today they are 10x. "Regular" = active today, account at least 3 days old, free models on -- so a
    burst of brand-new accounts (the farming pattern) doesn't raise the ceiling;
  * trusted_networks (IPs: a college running a workshop, an office) are exempt from the sign-in pace and from the
    "new free accounts per network per day" rule (new_free_per_network_day, 3; app/free_access.py).

Settings: orgs.settings->'free_guard' on the free-users org overrides DEFAULTS (Kryex Admin > Sign-ups > Free plan
safety). Every check fails open: if the counters can't be read, the call goes through.
"""
import json
import logging
import time
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException

log = logging.getLogger("kryex.free_guard")

DEFAULTS = {"per_minute": 60, "per_hour": 600, "flood_refusals": 30, "pause_hours": 3,
            "pause_top_usd": 150, "everyday_only_usd": 250, "base_users": 5, "top_models": ["opus"],
            "signin_per_10min": 150, "new_free_per_network_day": 3, "new_free_per_domain_day": 3, "trusted_networks": [], "block_hosting_signups": 1, "block_hosting_calls": 1,
            "hosting_extra_networks": [], "new_domain_days": 90, "trusted_email_domains": [],
            "refused_per_minute": 300, "auto_block_hours": 1, "coupon_tries_per_hour": 10,
            "free_accounts_per_network_hour": 10, "voice_per_minute": 60, "voice_per_hour": 1500,
            "share_emails_per_hour": 40, "share_emails_per_day": 150, "share_storage_mb": 300}
LIMITS = {"free_accounts_per_network_hour": (0, 100_000), "voice_per_minute": (5, 10_000), "voice_per_hour": (30, 100_000),
          "share_emails_per_hour": (5, 100_000), "share_emails_per_day": (10, 1_000_000), "share_storage_mb": (10, 1_000_000),
          "per_minute": (10, 10_000), "per_hour": (60, 100_000), "flood_refusals": (5, 10_000), "pause_hours": (1, 72),
          "pause_top_usd": (0, 1_000_000), "everyday_only_usd": (0, 1_000_000), "base_users": (0, 100_000),
          "signin_per_10min": (10, 100_000), "new_free_per_network_day": (0, 100_000), "new_free_per_domain_day": (0, 100_000), "block_hosting_signups": (0, 1), "block_hosting_calls": (0, 1), "new_domain_days": (0, 3650),
          "refused_per_minute": (50, 100_000), "auto_block_hours": (1, 720), "coupon_tries_per_hour": (3, 1_000)}
_TTL = 60.0
_SETTINGS = {"at": 0.0, "v": None}
_SPEND = {"at": 0.0, "usd": 0.0, "regular": 0}


def _now():
    return datetime.now(timezone.utc)


def clean(raw) -> dict:
    out = dict(DEFAULTS)
    raw = raw if isinstance(raw, dict) else {}
    for k, (lo, hi) in LIMITS.items():
        if k in raw:
            try:
                out[k] = max(lo, min(hi, int(raw[k])))
            except (TypeError, ValueError):
                pass
    tm = raw.get("top_models")
    if isinstance(tm, list):
        out["top_models"] = [str(x).strip().lower()[:60] for x in tm if str(x).strip()][:10]
    tn = raw.get("trusted_networks")
    if isinstance(tn, list):
        out["trusted_networks"] = sorted({str(x).strip().lower()[:64] for x in tn if str(x).strip()})[:200]
    hx = raw.get("hosting_extra_networks")
    if isinstance(hx, list):                     # CIDR ranges staff treat as hosting (e.g. a VPN provider's)
        out["hosting_extra_networks"] = sorted({str(x).strip().lower()[:64] for x in hx if str(x).strip()})[:500]
    te = raw.get("trusted_email_domains")
    if isinstance(te, list):                     # company domains staff vouch for (new domain, team sign-ups)
        out["trusted_email_domains"] = sorted({str(x).strip().lower().lstrip("@.")[:120] for x in te if str(x).strip()})[:500]
    return out


def trusted(con, ip: str) -> bool:
    return bool(ip) and ip.strip().lower() in settings(con)["trusted_networks"]


def settings(con) -> dict:
    if _SETTINGS["v"] is not None and time.time() - _SETTINGS["at"] < _TTL:
        return _SETTINGS["v"]
    from . import policy as _policy
    try:
        r = con.run("select settings->'free_guard' from kryex.orgs where id = cast(:o as uuid)", o=_policy.FREE_ORG)
        raw = r[0][0] if r else None
        if isinstance(raw, str):
            raw = json.loads(raw)
    except Exception as e:
        # The settings hold the trusted offices and campuses: one failed read must not refuse them for a minute.
        log.warning("free plan settings not read (%s): keeping the last ones", type(e).__name__)
        if _SETTINGS["v"] is not None:
            _SETTINGS["at"] = time.time()
            return _SETTINGS["v"]
        raw = None
    v = clean(raw)
    _SETTINGS.update(at=time.time(), v=v)
    return v


def save_settings(con, raw: dict, actor: str) -> dict:
    from . import policy as _policy
    v = clean({**settings(con), **(raw or {})})
    con.run("""update kryex.orgs set settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{free_guard}', cast(:v as jsonb), true)
                where id = cast(:o as uuid)""", v=json.dumps(v), o=_policy.FREE_ORG)
    _policy.audit_event(con, "admin", actor, "platform.free_guard.updated", v, org_id=_policy.FREE_ORG)
    _SETTINGS.update(at=0.0, v=None)
    return v


def _bump(con, keys_sql: list) -> dict:
    """Add one to each (key, bucket SQL) counter; {key: new count}. One round trip."""
    vals = ", ".join(f"(:k{i}, {b}, 1)" for i, (_, b) in enumerate(keys_sql))
    params = {f"k{i}": k for i, (k, _) in enumerate(keys_sql)}
    rows = con.run(f"""insert into kryex.rate_counters (key, bucket, n) values {vals}
                       on conflict (key, bucket) do update set n = kryex.rate_counters.n + 1
                       returning key, n""", **params)
    if int(time.time()) % 97 == 0:          # now and then, drop yesterday's counters
        try:
            con.run("delete from kryex.rate_counters where bucket < now() - interval '1 day'")
        except Exception:
            pass
    return {k: int(n) for k, n in rows}


_MIN, _HOUR = "date_trunc('minute', now())", "date_trunc('hour', now())"
_TEN = "date_bin('10 minutes', now(), timestamptz '2000-01-01')"


def exempt(con, user_id: str) -> bool:
    """A design partner's work account whose partner skips the free plan's safety rules (app/partner_groups.py,
    free_plan_exempt). Fails closed to "not exempt": the rules apply as before."""
    try:
        from . import partner_groups as _pg
        return _pg.free_plan_exempt(con, user_id)
    except Exception:
        return False


def _free_user(con, user_id: str) -> dict | None:
    from . import policy as _policy
    r = con.run("select coalesce(org_id::text, ''), coalesce(email, '') from kryex.profiles where user_id = cast(:u as uuid)",
                u=user_id)
    if not r or r[0][0] != _policy.FREE_ORG:
        return None
    if exempt(con, user_id):
        return None
    return {"user_id": user_id, "email": r[0][1]}


def check_call(con, user_id: str, model_key: str, ip: str, side_model: str, names: dict, count: bool = True) -> None:
    """Before a call to one of Kryex's free models (gateway.chat_completions). Raises 429 or returns. count=False: a
    request already counted (another model answers it in its place): every check but the pace."""
    try:
        who = _free_user(con, user_id)
        if not who:
            return
        cfg = settings(con)
        _circuit(con, cfg, model_key, side_model, names)
        _network_accounts(con, cfg, user_id, ip)
        if not count:
            return
        n = _bump(con, [(f"m:{user_id}", _MIN), (f"h:{user_id}", _HOUR)])
    except HTTPException:
        raise
    except Exception as e:
        log.warning("free guard skipped for %s: %s", user_id, e)
        return
    over_min, over_hour = n.get(f"m:{user_id}", 0) > cfg["per_minute"], n.get(f"h:{user_id}", 0) > cfg["per_hour"]
    if not (over_min or over_hour):
        return
    now = _now()
    if over_hour:
        retry = int(((now.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)) - now).total_seconds()) + 1
        msg = (f"This account has sent {cfg['per_hour']} requests to Kryex's free models this hour, the most the free "
               f"plan allows. Please wait {retry} seconds (about {max(1, retry // 60)} minutes), or keep going right away "
               f"with your own model or API key (Settings → Models).")
    else:
        retry = 61 - now.second
        # "Please wait N seconds": the words Kryex Code reads as the server's own retry hint (and waits exactly that).
        msg = (f"Requests are coming faster than Kryex's free plan allows ({cfg['per_minute']} a minute). "
               f"Please wait {retry} seconds; Kryex Code continues on its own.")
    try:
        # A refused call doesn't count against the window, so a person's app that waits never locks itself out.
        con.run("""update kryex.rate_counters set n = n - 1
                    where (key = :m and bucket = date_trunc('minute', now())) or (key = :h and bucket = date_trunc('hour', now()))""",
                m=f"m:{user_id}", h=f"h:{user_id}")
        refused = _bump(con, [(f"r:{user_id}", _TEN)]).get(f"r:{user_id}", 0)
        if refused >= cfg["flood_refusals"]:
            _pause(con, who, ip, cfg)
    except Exception as e:
        log.warning("flood check skipped for %s: %s", user_id, e)
    raise HTTPException(429, detail={"code": "rate_limited", "retry_after": retry, "message": msg},
                        headers={"Retry-After": str(retry)})


def _network_accounts(con, cfg: dict, user_id: str, ip: str) -> None:
    """Many different free accounts using the free models from one network (/24, /64) in the same hour: what a proxy
    pooling farmed accounts looks like, and what the sign-up rules can't see once the accounts exist (made before a rule,
    or one at a time). The first free_accounts_per_network_hour (10) accounts of the hour carry on; one more is refused
    until the hour turns. Staff-trusted networks (an office, a university) are never counted."""
    lim = cfg.get("free_accounts_per_network_hour") or 0
    if not lim or not ip or trusted(con, ip):
        return
    from .web_client import is_egress
    if is_egress(ip):
        return              # web machines are counted by their person's browser network (gateway._free_caller_ip)
    from . import free_access as _free_access
    if _free_access.in_networks(ip, cfg.get("trusted_networks") or []):
        return
    net = _free_access.network_prefix(ip)
    if not net:
        return
    me = f"na:{net}:{user_id}"
    r = con.run("""select count(*) filter (where key = :me), count(*) from kryex.rate_counters
                    where key like :p and bucket = date_trunc('hour', now())""", me=me, p=f"na:{net}:%")
    mine, total = int(r[0][0] or 0), int(r[0][1] or 0)
    if not mine and total >= lim:
        log.warning("free guard: %s accounts already on network %s this hour; refused %s", total, net, user_id)
        # 403 in the circuit breaker's shape (_circuit), which every app shows at once. As a 429 with a wait of up to an
        # hour, the desktop tried again ten times, a minute apart, and then said something was wrong with the provider.
        raise HTTPException(403, detail={
            "code": "free_plan_busy", "reason": "network_accounts",
            "access": "no access to this model for free accounts right now",
            "message": ("Too many different accounts are using Kryex's free models from this network right now. Your own "
                        "model or API key still works (Settings → Models). Working from an office or campus? Email "
                        "support@kryexlabs.com and we'll trust your network.")})
    _bump(con, [(me, _HOUR)])


def voice_check(con, user_id: str, ip: str) -> None:
    """Before a voice-dictation chunk (Kryex pays for transcription): an account whose free models are off, or a blocked
    or hosting network, gets nothing; everyone is paced (voice_per_minute / voice_per_hour). Raises 403/429."""
    from . import free_access as _free_access
    _free_access.gate(con, user_id, ip)
    cfg = settings(con)
    n = _bump(con, [(f"vm:{user_id}", _MIN), (f"vh:{user_id}", _HOUR)])
    if n.get(f"vm:{user_id}", 0) > cfg["voice_per_minute"] or n.get(f"vh:{user_id}", 0) > cfg["voice_per_hour"]:
        retry = 61 - _now().second if n.get(f"vh:{user_id}", 0) <= cfg["voice_per_hour"] else 3600
        raise HTTPException(429, detail={"code": "quota_exceeded", "retry_after": retry,
                                         "message": f"Voice dictation is busy for this account. Please wait {retry} seconds."},
                            headers={"Retry-After": str(retry)})


def share_emails(con, user_id: str, n: int) -> None:
    """Before a share emails `n` people (artifact or session shares). Each invite is an email from Kryex's domain, so
    sharing is not a way to send mail in bulk: share_emails_per_hour (40) / share_emails_per_day (150) per account.
    Raises 429 (nothing sent, nothing saved); otherwise counts the n emails."""
    if n <= 0:
        return
    cfg = settings(con)
    h, d = f"semail-h:{user_id}", f"semail-d:{user_id}"
    r = con.run("""select coalesce(sum(n) filter (where key = :h and bucket = date_trunc('hour', now())), 0),
                          coalesce(sum(n) filter (where key = :d and bucket = date_trunc('day', now())), 0)
                     from kryex.rate_counters where key in (:h, :d)""", h=h, d=d)
    used_h, used_d = int(r[0][0] or 0), int(r[0][1] or 0)
    if used_h + n > cfg["share_emails_per_hour"] or used_d + n > cfg["share_emails_per_day"]:
        per_day = used_d + n > cfg["share_emails_per_day"]
        raise HTTPException(429, f"You've invited {used_d if per_day else used_h} people by email "
                                 f"{'today' if per_day else 'in the last hour'} — the most sharing allows is "
                                 f"{cfg['share_emails_per_day'] if per_day else cfg['share_emails_per_hour']}. "
                                 f"Try again {'tomorrow' if per_day else 'later'}, or send the link yourself.")
    con.run("""insert into kryex.rate_counters (key, bucket, n) values (:h, date_trunc('hour', now()), :n),
                                                                  (:d, date_trunc('day', now()), :n)
               on conflict (key, bucket) do update set n = kryex.rate_counters.n + excluded.n""", h=h, d=d, n=n)


def share_storage(con, user_id: str, adding: int, except_artifact: str = "") -> None:
    """Before a share stores `adding` bytes: one account's live shares (artifacts + sessions, not revoked or expired)
    stay within share_storage_mb (300). `except_artifact`: the artifact whose share this replaces. Raises 413."""
    cap = settings(con)["share_storage_mb"] * 1024 * 1024
    r = con.run("""select coalesce((select sum(html_chars) from kryex.artifact_shares
                                     where owner_id = cast(:u as uuid) and revoked_at is null
                                       and (expires_at is null or expires_at > now()) and local_artifact_id <> :a), 0)
                        + coalesce((select sum(payload_bytes) from kryex.session_shares
                                     where owner_id = cast(:u as uuid) and revoked_at is null and expires_at > now()), 0)""",
                u=user_id, a=except_artifact or "")
    used = int(r[0][0] or 0)
    if used + adding > cap:
        raise HTTPException(413, f"Your shared artifacts and sessions take {used / 1048576:.0f} MB; sharing allows "
                                 f"{cap // 1048576} MB per account. Stop sharing some (Settings → Shared) and try again.")


def _pause(con, who: dict, ip: str, cfg: dict) -> None:
    """A flood: the account's free models pause for pause_hours (the third time in 7 days: off until staff look)."""
    from . import free_access as _free_access, device_rule as _device_rule
    st = _free_access.get(con, who["user_id"])
    if _free_access.active(st):
        return                                           # already paused or off
    before = con.run("""select count(*) from kryex.audit_events
                         where kind = 'platform.account.free_models_off' and payload->>'user_id' = :u
                           and payload->>'reason' in ('rate_abuse', 'rate_abuse_repeat') and ts > now() - interval '7 days'""",
                     u=who["user_id"])[0][0]
    repeat = int(before or 0) >= 2
    until = None if repeat else _now() + timedelta(hours=cfg["pause_hours"])
    st = _free_access.set_off(con, who["user_id"], True, "kryex-free-plan", reason="rate_abuse_repeat" if repeat else "rate_abuse",
                              manual=False, notify=True, until=until)
    _device_rule.record(con, {"user_id": who["user_id"], "email": who["email"]}, "", ip, st["reason"], None,
                        _free_access.message(st))


# ── circuit breaker ──────────────────────────────────────────────────────────
def spend_today(con) -> float:
    """Kryex's free models today (UTC), all free accounts: the recorded cost, plus each unpriced call (Anthropic's bill
    arrives hourly) estimated at its model's cost per token over the last 7 days. Cached for a minute per instance."""
    if time.time() - _SPEND["at"] < _TTL:
        return _SPEND["usd"]
    from . import policy as _policy
    try:
        r = con.run("""with rates as (
                           select model, sum(cost_usd) / nullif(sum(tokens_in + tokens_out), 0) as r
                             from kryex.gateway_usage
                            where ts > now() - interval '7 days' and cost_usd is not null and status = 'ok'
                            group by model)
                       select coalesce(sum(coalesce(g.cost_usd, (g.tokens_in + g.tokens_out) * coalesce(rt.r, 0))), 0)
                         from kryex.gateway_usage g
                         join kryex.profiles p on p.user_id = g.user_id
                         left join rates rt on rt.model = g.model
                        where p.org_id = cast(:fo as uuid) and g.status = 'ok'
                          and g.ts >= date_trunc('day', now() at time zone 'utc') at time zone 'utc'""", fo=_policy.FREE_ORG)
        usd = float(r[0][0] or 0)
        # Regular free accounts active today: what the circuit breaker's amounts grow with. Brand-new accounts and
        # accounts without free models don't count, so a burst of fresh accounts can't raise the ceiling.
        n = con.run("""select count(distinct g.user_id)
                         from kryex.gateway_usage g
                         join kryex.profiles p on p.user_id = g.user_id
                         join auth.users u on u.id = g.user_id
                        where p.org_id = cast(:fo as uuid) and g.status = 'ok'
                          and g.ts >= date_trunc('day', now() at time zone 'utc') at time zone 'utc'
                          and u.created_at < now() - interval '3 days'
                          and coalesce(p.settings->'free_models'->>'off', 'false') <> 'true'""", fo=_policy.FREE_ORG)
        regular = int(n[0][0] or 0)
    except Exception as e:
        log.warning("free spend estimate failed: %s", e)
        return _SPEND["usd"]
    _SPEND.update(at=time.time(), usd=usd, regular=regular)
    return usd


def thresholds(con, cfg: dict) -> tuple:
    """(pause top models at $, everyday model only at $) for today: the set amounts, grown with regular accounts."""
    spend_today(con)
    scale = max(1.0, _SPEND["regular"] / cfg["base_users"]) if cfg["base_users"] else 1.0
    return round(cfg["pause_top_usd"] * scale, 2), round(cfg["everyday_only_usd"] * scale, 2)


def level(con, cfg: dict | None = None) -> int:
    """0 normal, 1 the top models paused, 2 only the everyday model runs."""
    cfg = cfg or settings(con)
    usd = spend_today(con)
    top, everyday = thresholds(con, cfg)
    lvl = 2 if everyday and usd >= everyday else 1 if top and usd >= top else 0
    if lvl:
        _tell_staff(lvl, usd, cfg, top, everyday)
    return lvl


def paused(model_key: str, lvl: int, cfg: dict, side_model: str) -> bool:
    if lvl >= 2:
        return model_key != side_model
    if lvl >= 1:
        k = (model_key or "").lower()
        return any(w and w in k for w in cfg["top_models"])
    return False


def _midnight_text() -> str:
    return "00:00 UTC (05:30 in India)"


def _circuit(con, cfg: dict, model_key: str, side_model: str, names: dict) -> None:
    lvl = level(con, cfg)
    if not paused(model_key, lvl, cfg, side_model):
        return
    name = names.get(model_key, model_key)
    still = [names.get(k, k) for k in names if k != model_key and not paused(k, lvl, cfg, side_model)]
    alt = (f"{', '.join(still[:3])} still work{'s' if len(still) == 1 else ''}, and so does your own model or API key "
           f"(Settings → Models).") if still else "Your own model or API key still works (Settings → Models)."
    # 403, not 429: waiting a few seconds won't help, so the app shouldn't retry; "access" makes Kryex Code 0.2.34 read it
    # as an access problem (pick another model) rather than compressing the conversation. No time in the words: a free
    # user is never told when it comes back -- what still works and their own model or key is the way on (Deepak,
    # 2026-11-26 and 2026-12-01; the apps show this message as it is).
    raise HTTPException(403, detail={
        "code": "free_plan_busy", "level": lvl, "model": model_key,
        "access": "no access to this model for free accounts right now",
        "message": f"Kryex's free plan is very busy today, so {name} is paused for free accounts. {alt}"})


_TOLD: set = set()


def _tell_staff(lvl: int, usd: float, cfg: dict, top: float, everyday: float) -> None:
    day = _now().date().isoformat()
    if (day, lvl) in _TOLD:                  # once per level per day per instance (the email log dedupes across instances)
        return
    _TOLD.add((day, lvl))
    try:
        from . import notify as _notify
        from .feedback_api import NOTIFY_TO
        for addr in NOTIFY_TO:
            _notify.send_async("free_circuit", addr, {"level": lvl, "spent": round(usd, 2), "day": day,
                                                      "pause_top_usd": top, "everyday_only_usd": everyday,
                                                      "regular_users": _SPEND["regular"],
                                                      "top_models": cfg["top_models"]},
                               ref=f"free-circuit-{day}-{lvl}")
    except Exception as e:
        log.info("free circuit email skipped: %s", e)


def status(con) -> dict:
    """For Kryex Admin: the settings, today's spend and level, and accounts paused right now."""
    from . import free_access as _free_access, policy as _policy
    cfg = settings(con)
    _SPEND["at"] = 0.0
    usd = spend_today(con)
    top, everyday = thresholds(con, cfg)
    lvl = 2 if everyday and usd >= everyday else 1 if top and usd >= top else 0
    rows = con.run("""select user_id::text, email, settings->'free_models' from kryex.profiles
                       where org_id = cast(:fo as uuid) and settings->'free_models'->>'reason' in ('rate_abuse', 'rate_abuse_repeat')
                         and settings->'free_models'->>'off' = 'true'""", fo=_policy.FREE_ORG)
    paused_now = []
    for uid, email, st in rows:
        st = json.loads(st) if isinstance(st, str) else (st or {})
        if _free_access.active(st):
            paused_now.append({"user_id": uid, "email": email or "", "reason": st.get("reason"), "until": st.get("until") or ""})
    return {"settings": cfg, "spent_today_usd": round(usd, 2), "level": lvl, "paused": paused_now,
            "regular_users_today": _SPEND["regular"], "pause_top_usd_today": top, "everyday_only_usd_today": everyday}


# ── sign-in pace (per IP) ────────────────────────────────────────────────────
SIGNIN_MESSAGE = ("Too many sign-in attempts from your network in the last few minutes. Please wait {m} minutes and try "
                  "again. Still stuck? Email support@kryexlabs.com.")


def check_signin(con, ip: str) -> None:
    """/auth/session/init, /auth/oauth/init and /license/exchange: 429 past signin_per_10min from one IP."""
    if not ip:
        return
    try:
        cfg = settings(con)
        if ip.strip().lower() in cfg["trusted_networks"]:
            return
        n = _bump(con, [(f"s:{ip}", _TEN)]).get(f"s:{ip}", 0)
    except Exception as e:
        log.warning("sign-in pace skipped for %s: %s", ip, e)
        return
    if n <= cfg["signin_per_10min"]:
        return
    now = _now()
    nxt = now.replace(minute=(now.minute // 10) * 10, second=0, microsecond=0) + timedelta(minutes=10)
    retry = int((nxt - now).total_seconds()) + 1
    raise HTTPException(429, detail={"code": "signin_rate_limited", "retry_after": retry,
                                     "message": SIGNIN_MESSAGE.format(m=max(1, (retry + 59) // 60))},
                        headers={"Retry-After": str(retry)})


# ── network guard (every endpoint) ───────────────────────────────────────────
_REFUSED: dict = {}          # ip -> [minute_epoch, count], in memory: a flood must not add a DB write per refused request
_REFUSED_LOCK = __import__("threading").Lock()


def note_refused(db, ip: str) -> None:
    """main.py's network guard, after a refused answer (401/403/404/405): count it per IP per minute IN MEMORY (no DB
    write on the hot path -- a flood of refusals must not exhaust the shared pool). At refused_per_minute the network is
    blocked entirely for auto_block_hours and staff are told (one DB write, once). Per instance, so the effective
    threshold scales with instances; that is fine. Never raises."""
    if not ip:
        return
    from .web_client import is_egress
    if is_egress(ip):
        return              # every Kryex web user's machine shares this address (app/web_client.py): never counted
    try:
        # Settings are cached in memory (_SETTINGS, 60s); only touch the DB when that cache is cold, so a flood of
        # refusals doesn't add a DB hit per request.
        cfg = _SETTINGS["v"]
        if cfg is None:
            try:
                with db() as con:
                    cfg = settings(con)
            except Exception:
                cfg = DEFAULTS
        if ip.strip().lower() in cfg.get("trusted_networks", []):
            return
        minute = int(time.time()) // 60
        with _REFUSED_LOCK:
            row = _REFUSED.get(ip)
            if not row or row[0] != minute:
                if len(_REFUSED) > 20000:
                    _REFUSED.clear()
                row = _REFUSED[ip] = [minute, 0]
            row[1] += 1
            n = row[1]
        if n != cfg["refused_per_minute"]:
            return                                      # in memory, no DB, until the line is crossed exactly once
        with db() as con:
            from . import user_admin as _user_admin, policy as _policy
            new = _user_admin.block_network(con, ip, f"automatic: {n} refused requests in a minute", "kryex-network-guard",
                                            hours=cfg["auto_block_hours"])
            _policy.audit_event(con, "system", "kryex-network-guard", "platform.network.blocked",
                                {"ip": ip, "refused_in_a_minute": n, "hours": cfg["auto_block_hours"]}, org_id=_policy.DEFAULT_ORG)
            if new:
                try:
                    from . import notify as _notify
                    from .feedback_api import NOTIFY_TO
                    for addr in NOTIFY_TO:
                        _notify.send_async("network_blocked", addr, {"ip": ip, "count": n, "hours": cfg["auto_block_hours"]},
                                           ref=f"network-blocked-{ip}-{_now().strftime('%Y-%m-%dT%H')}")
                except Exception as e:
                    log.info("network-blocked email skipped: %s", e)
    except Exception as e:
        log.warning("network guard skipped for %s: %s", ip, e)


def check_coupon(con, user_id: str) -> None:
    """/coupons/redeem: at most coupon_tries_per_hour attempts per account."""
    try:
        cfg = settings(con)
        n = _bump(con, [(f"cp:{user_id}", _HOUR)]).get(f"cp:{user_id}", 0)
    except Exception as e:
        log.warning("coupon pace skipped for %s: %s", user_id, e)
        return
    if n > cfg["coupon_tries_per_hour"]:
        raise HTTPException(429, detail={"code": "coupon_rate_limited",
                                         "message": "Too many coupon attempts on this account. Please try again in an hour."})
