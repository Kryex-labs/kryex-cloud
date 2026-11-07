"""Automatic extra usage ("top-ups"): a request for more of a model is answered on the spot, within the org's rules.

Someone who spends their limit asks for more from Kryex Code (the limit sheet, the 70% strip, Settings > Usage). If their
org allows it, they get extra tokens right away instead of waiting for an admin:

    orgs.settings -> 'auto_more_usage' = {
        "enabled":          true | false,   # default: on for Kryex's own free users (FREE_ORG), off for every other org
        "extra_percent":    50,             # a top-up = this share of their current limit (10-200) ...
        "per_day":          1,              # ... at most this many per person per model per 24 hours (1-10)
        "models":           {"<model key>": {"amount": tokens, "per_day": n}},   # per-model top-ups (override the two above)
        "org_daily_tokens": 0,              # all top-ups in the org per 24 hours; 0 = no token budget
        "daily_usd":        0               # what the org's people may cost per UTC day before top-ups pause; 0 = none
    }

Kryex's free-users org gets FREE_DEFAULTS when it has set nothing: generous Haiku, small Opus / Sonnet, $60 a day.

A design partner's work accounts (app/partner_groups.py, migration 072) follow their partner's plan instead, for the
models in it: {"amount", "per_day", "max"} -- never past "max" tokens a day (the limit plus top-ups), and not paused by
the org's daily budget or token budget. Their other models keep the org's rules. with_partner_plan() merges the two.
On a plan model an ask is granted however much is left (within per_day and max), and auto_topup() tops up on its own
the moment the limit is reached (the gateway calls it before answering 429), so nobody waits for a click or an admin.

A top-up is the same thing an admin's "Give extra until it resets" is (quota.add_bonus): extra on the limit that governs
the model, ending when that limit next resets. The request is resolved as granted by 'auto', audited, and pushed to the
person's app. Past the rules (top-ups used up, a budget spent, nothing to add to) the request stays with the admin exactly
as before. Never raises: any problem means "not automatic".
"""
import logging

from . import dbtx as _dbtx
from . import quota as _quota
from . import policy as _policy

log = logging.getLogger("kryex.auto_usage")

DEFAULTS = {"extra_percent": 50, "per_day": 1, "org_daily_tokens": 0, "daily_usd": 0}
LIMITS = {"extra_percent": (10, 200), "per_day": (1, 10), "org_daily_tokens": (0, 10**12), "daily_usd": (0, 100_000)}
MODEL_LIMITS = {"amount": (1_000, 10**12), "per_day": (1, 10)}
MIN_EXTRA = 1_000
ASK_FROM = 0.7                      # the same point Kryex Code starts offering "Ask for more"
BUDGET_ALERT_AT = 0.8               # staff hear about the free budget at 80% (and when it is spent)

# Kryex's free users, until staff change it: Haiku is the everyday workhorse, Sonnet / Opus for the bigger pieces.
FREE_DEFAULTS = {
    "models": {
        "kryex/claude-haiku-5-5":  {"amount": 50_000_000, "per_day": 3},
        "kryex/claude-sonnet-5-5": {"amount": 4_000_000, "per_day": 2},
        "kryex/claude-opus-5-5":   {"amount": 2_000_000, "per_day": 2},
    },
    "daily_usd": 60,
}


def _clean_models(raw) -> dict:
    out = {}
    if not isinstance(raw, dict):
        return out
    for key, rule in list(raw.items())[:200]:
        if not isinstance(key, str) or not key.strip() or not isinstance(rule, dict):
            continue
        r = {}
        for k, (lo, hi) in MODEL_LIMITS.items():
            try:
                r[k] = max(lo, min(hi, int(rule.get(k))))
            except (TypeError, ValueError):
                r = None
                break
        if r:
            out[key.strip()[:200]] = r
    return out


def clean_settings(raw, org_id: str = "") -> dict:
    """The org's rules with defaults filled in and numbers clamped. `enabled` defaults to on only for the free-users org,
    which also gets FREE_DEFAULTS for anything it hasn't set."""
    raw = raw if isinstance(raw, dict) else {}
    free = org_id == _policy.FREE_ORG
    out = {"enabled": bool(raw["enabled"]) if isinstance(raw.get("enabled"), bool) else free}
    for k, d in DEFAULTS.items():
        lo, hi = LIMITS[k]
        d = FREE_DEFAULTS.get(k, d) if free else d
        try:
            v = int(raw.get(k, d))
        except (TypeError, ValueError):
            v = d
        out[k] = max(lo, min(hi, v))
    out["models"] = _clean_models(raw["models"]) if isinstance(raw.get("models"), dict) else (
        _clean_models(FREE_DEFAULTS["models"]) if free else {})
    return out


def org_settings(con, org_id: str) -> dict:
    try:
        r = con.run("select settings->'auto_more_usage' from kryex.orgs where id = cast(:o as uuid)", o=org_id)
        return clean_settings(r[0][0] if r else None, org_id)
    except Exception:
        return clean_settings(None, org_id)


def _resets_text(st) -> str:
    return _quota.reset_text(st)


def spent_today_usd(con, org_id: str) -> float:
    """What the org's people have cost since midnight UTC (the gateway's recorded cost of their calls)."""
    try:
        r = con.run("""select coalesce(sum(g.cost_usd), 0) from kryex.gateway_usage g
                         join kryex.profiles p on p.user_id = g.user_id
                        where coalesce(p.org_id, cast(:d as uuid)) = cast(:o as uuid)
                          and g.ts >= date_trunc('day', now() at time zone 'utc') at time zone 'utc'""",
                    o=org_id, d=_policy.DEFAULT_ORG)
        return float(r[0][0] or 0)
    except Exception:
        return 0.0


def _partner_member(con, user_id: str) -> bool:
    """In a design partner's group in any way (work email, manual, or linked by computer / network), not excluded."""
    try:
        return bool(con.run("""select 1 from kryex.partner_group_members
                                where user_id = cast(:u as uuid) and not excluded limit 1""", u=str(user_id)))
    except Exception:
        return False


def with_partner_plan(con, user_id: str, rules: dict, org_id: str = "") -> dict:
    """The org's rules with this person's partner plan laid over them (app/partner_groups.py): the plan's models go in
    "partner_models" and switch top-ups on for those models even when the org has them off. Never raises.

    Kryex's free org can switch top-ups off for the public (enabled: false) while a design partner's people keep them:
    a member without a plan of their own (a personal account linked by computer / network) keeps the free org's
    top-up rules ("partner_member")."""
    try:
        from . import partner_groups as _pg
        plan = _pg.member_plan(con, user_id)
    except Exception:
        plan = None
    if plan and plan.get("models"):
        return {**rules, "partner_models": plan["models"], "partner": plan.get("slug") or ""}
    if org_id == _policy.FREE_ORG and not rules.get("enabled") and _partner_member(con, user_id):
        return {**rules, "partner_member": True}
    return rules


def rules_for(con, user_id: str, org_id: str) -> dict:
    return with_partner_plan(con, user_id, org_settings(con, org_id), org_id)


def _plan_rule(rules: dict, model_key: str) -> dict | None:
    return (rules.get("partner_models") or {}).get(model_key)


def _on_for(rules: dict, model_key: str) -> bool:
    return bool(_plan_rule(rules, model_key)) or bool(rules.get("enabled")) or bool(rules.get("partner_member"))


def _rule_for(rules: dict, model_key: str, base: int) -> tuple:
    """(amount, per_day) for one top-up of this model."""
    pm = _plan_rule(rules, model_key)
    if pm:
        return int(pm["amount"]), int(pm["per_day"])
    m = (rules.get("models") or {}).get(model_key)
    if m:
        return int(m["amount"]), int(m["per_day"])
    return max(MIN_EXTRA, round(base * rules["extra_percent"] / 100)), int(rules["per_day"])


def _capped(rules: dict, model_key: str, limit: int, amount: int) -> int:
    """A partner plan's daily maximum: the top-up shrinks to what is left under "max" (0 = nothing left)."""
    pm = _plan_rule(rules, model_key)
    if not pm or not int(pm.get("max") or 0):
        return amount
    room = int(pm["max"]) - int(limit)
    return amount if room >= amount else (room if room >= MIN_EXTRA else 0)


def _used_today(con, user_id: str, model_key: str) -> int:
    return int(con.run("""select count(*) from kryex.access_requests
                           where user_id = cast(:u as uuid) and model_key = :m and resolved_by = 'auto'
                             and resolved_at > now() - interval '24 hours'""", u=user_id, m=model_key)[0][0])


def topup_status(con, user_id: str, org_id: str, model_key: str, st: dict | None = None) -> dict | None:
    """What the app shows next to a limit: {used, max, amount, left, auto, paused}. None when this org doesn't top up
    automatically or the model has no limit to add to. `paused`: the org's daily budget is spent (asks go to an admin)."""
    try:
        rules = rules_for(con, user_id, org_id)
        if not _on_for(rules, model_key):
            return None
        st = st or _quota.states(con, user_id, [model_key])[model_key]
        if not int(st.get("limit") or 0):
            return None
        amount, per_day = _rule_for(rules, model_key, int(st.get("base_limit") or st.get("limit") or 0))
        amount = _capped(rules, model_key, int(st.get("limit") or 0), amount)
        used = min(_used_today(con, user_id, model_key), per_day)
        in_plan = bool(_plan_rule(rules, model_key))
        paused = (not in_plan) and bool(rules["daily_usd"]) and spent_today_usd(con, org_id) >= rules["daily_usd"]
        return {"used": used, "max": per_day, "left": per_day - used, "amount": amount,
                "auto": not paused and used < per_day and amount > 0, "paused": paused}
    except Exception as e:
        log.info("top-up status for %s on %s skipped: %s", user_id, model_key, e)
        return None


def topup_statuses(con, user_id: str, org_id: str, model_states: dict, rules: dict | None = None) -> dict:
    """topup_status for many models at once ({model key: state} -> {model key: status}) in a fixed number of queries,
    however many models there are (the Usage page polls this). Only models with a limit of their own."""
    try:
        rules = with_partner_plan(con, user_id, rules or org_settings(con, org_id), org_id)
        keys = [k for k, s in model_states.items() if int(s.get("limit") or 0) and _on_for(rules, k)]
        if not keys:
            return {}
        used = {r[0]: int(r[1]) for r in con.run(
            """select model_key, count(*) from kryex.access_requests
                where user_id = cast(:u as uuid) and model_key = any(:ks) and resolved_by = 'auto'
                  and resolved_at > now() - interval '24 hours' group by 1""", u=user_id, ks=keys)}
        org_paused = None
        out = {}
        for k in keys:
            s = model_states[k]
            amount, per_day = _rule_for(rules, k, int(s.get("base_limit") or s.get("limit") or 0))
            amount = _capped(rules, k, int(s.get("limit") or 0), amount)
            n = min(used.get(k, 0), per_day)
            if _plan_rule(rules, k):
                paused = False                                   # a partner plan isn't paused by the org's budget
            else:
                if org_paused is None:
                    org_paused = bool(rules["daily_usd"]) and spent_today_usd(con, org_id) >= rules["daily_usd"]
                paused = org_paused
            out[k] = {"used": n, "max": per_day, "left": per_day - n, "amount": amount,
                      "auto": not paused and n < per_day and amount > 0, "paused": paused}
        return out
    except Exception as e:
        log.info("top-up statuses for %s skipped: %s", user_id, e)
        return {}


def try_grant(con, user_id: str, org_id: str, model_key: str, request_id: int) -> dict | None:
    """Answer request `request_id` (pending, kind more_usage) automatically if the org's rules allow it.
    Returns {amount, until, message, topups} when granted, else None (the request stays with the admin)."""
    try:
        rules = rules_for(con, user_id, org_id)
        if not _on_for(rules, model_key):
            return None
        in_plan = bool(_plan_rule(rules, model_key))
        st = _quota.states(con, user_id, [model_key])[model_key]
        limit, used = int(st.get("limit") or 0), int(st.get("used") or 0)
        if not limit or (not in_plan and used < limit * ASK_FROM):
            return None                                   # no limit to add to, or plenty left (a partner plan: any ask)
        base = int(st.get("base_limit") or limit)
        amount, per_day = _rule_for(rules, model_key, base)
        amount = _capped(rules, model_key, limit, amount)
        if amount <= 0:
            return None                                   # the partner plan's most for a day is reached: an admin decides
        n = _used_today(con, user_id, model_key)
        if n >= per_day:
            return None
        if rules["org_daily_tokens"] and not in_plan:
            spent = con.run("""select coalesce(sum(r.decided_amount), 0) from kryex.access_requests r
                                 join kryex.profiles p on p.user_id = r.user_id
                                where coalesce(p.org_id, cast(:d as uuid)) = cast(:o as uuid)
                                  and r.resolved_by = 'auto' and r.resolved_at > now() - interval '24 hours'""",
                            o=org_id, d=_policy.DEFAULT_ORG)[0][0]
            if int(spent or 0) + amount > rules["org_daily_tokens"]:
                return None
        if rules["daily_usd"] and not in_plan and spent_today_usd(con, org_id) >= rules["daily_usd"]:
            return None                                   # today's budget is spent: an admin decides
        # The extra and the answered request land together, or not at all.
        tx = _dbtx.begin(con)
        try:
            until = _quota.add_bonus(con, user_id, model_key, st, amount, request_id=request_id, granted_by="auto")
            done = con.run("""update kryex.access_requests
                                 set status = 'granted', resolved_at = now(), resolved_by = 'auto',
                                     decided_mode = 'extra', decided_amount = :a, decided_until = :t
                               where id = :i and status = 'pending' returning id""", a=amount, t=until, i=request_id)
            if not done:
                _dbtx.rollback(con, tx)
                return None
            _dbtx.commit(con, tx)
        except Exception:
            _dbtx.rollback(con, tx)
            raise
        resets = _resets_text(st)
        left = per_day - n - 1
        message = (f"You've used more than {_quota.fmt_tokens(limit)} tokens, so we've added {_quota.fmt_tokens(amount)} more "
                   f"to keep you going ({n + 1} of {per_day} top-ups today). Your usage restores at {resets}.")
        _policy.audit_event(con, "system", "auto_more_usage", "model_request.auto_extra",
                            {"request_id": request_id, "user_id": user_id, "model_key": model_key, "amount": amount,
                             "until": until.isoformat() if hasattr(until, "isoformat") else str(until),
                             "limit_before": limit, "used": used, "scope": st.get("scope"),
                             "topup": n + 1, "topups_per_day": per_day, "rules": rules,
                             "partner": rules.get("partner") if in_plan else ""}, org_id=org_id)
        try:
            _policy.bump_manifest(con, user_id)
            _policy.notify_user_event(user_id, {"type": "model_request", "id": request_id, "status": "granted"})
        except Exception:
            pass
        return {"amount": amount, "until": until.isoformat() if hasattr(until, "isoformat") else str(until),
                "message": message, "topups": {"used": n + 1, "max": per_day, "left": left}}
    except Exception as e:
        log.warning("auto more-usage for %s on %s skipped: %s", user_id, model_key, e)
        return None


def auto_topup(con, user_id: str, model_key: str) -> dict | None:
    """A partner plan's work account has reached its limit on a model in the plan: top up now, by the plan's rules
    (try_grant), as if they had asked. The answered request is recorded like any other top-up. Returns the grant, or
    None (not on a plan, or the plan's top-ups / daily maximum are used up -- then the request waits for an admin,
    once, however many calls are refused). Never raises."""
    try:
        from . import partner_groups as _pg
        plan = _pg.member_plan(con, user_id)
        if not plan or model_key not in (plan.get("models") or {}):
            return None
        o = con.run("select coalesce(org_id, cast(:d as uuid))::text from kryex.profiles where user_id = cast(:u as uuid)",
                    u=user_id, d=_policy.DEFAULT_ORG)
        org_id = o[0][0] if o else _policy.DEFAULT_ORG
        r = con.run("""insert into kryex.access_requests (user_id, model_key, kind, note)
                       values (cast(:u as uuid), :m, 'more_usage', 'Topped up automatically when the limit was reached')
                       on conflict (user_id, model_key, kind) where status = 'pending' do nothing
                       returning id""", u=user_id, m=model_key)
        if r:
            rid = r[0][0]
        else:
            p = con.run("""select id from kryex.access_requests
                            where user_id = cast(:u as uuid) and model_key = :m and kind = 'more_usage' and status = 'pending'
                            order by created_at desc limit 1""", u=user_id, m=model_key)
            if not p:
                return None
            rid = p[0][0]
        return try_grant(con, user_id, org_id, model_key, rid)
    except Exception as e:
        log.warning("automatic top-up for %s on %s skipped: %s", user_id, model_key, e)
        return None


def restore_message(st) -> str:
    """For a request that stays with the admin: where they stand, in friendly words (no "cap", no "blocked")."""
    limit = int(st.get("limit") or 0)
    if not limit:
        return ""
    return (f"You've used more than {_quota.fmt_tokens(min(int(st.get('used') or 0), limit))} tokens. "
            f"Your usage restores at {_resets_text(st)}.")
