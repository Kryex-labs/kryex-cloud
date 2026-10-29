"""Automatic extra usage: a request for more of a model is answered on the spot, within the org's rules.

Someone who spends their limit asks for more from Kryex Code (the limit sheet, the 70% strip, Settings > Usage). If their
org allows it, they get extra tokens right away instead of waiting for an admin:

    orgs.settings -> 'auto_more_usage' = {
        "enabled":          true | false,   # default: on for Kryex's own free users (FREE_ORG), off for every other org
        "extra_percent":    50,             # each grant = this share of their current limit (10-200)
        "per_day":          1,              # automatic grants per person per 24 hours (1-10); then it goes to an admin
        "org_daily_tokens": 0               # all automatic grants in the org per 24 hours; 0 = no org-wide budget
    }

A grant is the same thing an admin's "Give extra until it resets" is (quota.add_bonus): extra on the limit that governs the
model, ending when that limit next resets. The request is resolved as granted by 'auto', audited, and pushed to the
person's app. Past the rules (a second ask today, the org budget spent, no limit to add to) the request stays with the
admin exactly as before. Never raises: any problem means "not automatic".
"""
import logging

from . import dbtx as _dbtx
from . import quota as _quota
from . import policy as _policy

log = logging.getLogger("kryex.auto_usage")

DEFAULTS = {"extra_percent": 50, "per_day": 1, "org_daily_tokens": 0}
LIMITS = {"extra_percent": (10, 200), "per_day": (1, 10), "org_daily_tokens": (0, 10**12)}
MIN_EXTRA = 1_000
ASK_FROM = 0.7                      # the same point Kryex Code starts offering "Ask for more"


def clean_settings(raw, org_id: str = "") -> dict:
    """The org's rules with defaults filled in and numbers clamped. `enabled` defaults to on only for the free-users org."""
    raw = raw if isinstance(raw, dict) else {}
    out = {"enabled": bool(raw["enabled"]) if isinstance(raw.get("enabled"), bool) else (org_id == _policy.FREE_ORG)}
    for k, d in DEFAULTS.items():
        lo, hi = LIMITS[k]
        try:
            v = int(raw.get(k, d))
        except (TypeError, ValueError):
            v = d
        out[k] = max(lo, min(hi, v))
    return out


def org_settings(con, org_id: str) -> dict:
    try:
        r = con.run("select settings->'auto_more_usage' from kryex.orgs where id = cast(:o as uuid)", o=org_id)
        return clean_settings(r[0][0] if r else None, org_id)
    except Exception:
        return clean_settings(None, org_id)


def _resets_text(st) -> str:
    return _quota.reset_text(st)


def try_grant(con, user_id: str, org_id: str, model_key: str, request_id: int) -> dict | None:
    """Answer request `request_id` (pending, kind more_usage) automatically if the org's rules allow it.
    Returns {amount, until, message} when granted, else None (the request stays with the admin)."""
    try:
        rules = org_settings(con, org_id)
        if not rules["enabled"]:
            return None
        st = _quota.states(con, user_id, [model_key])[model_key]
        limit, used = int(st.get("limit") or 0), int(st.get("used") or 0)
        if not limit or used < limit * ASK_FROM:
            return None                                   # no limit to add to, or plenty left
        n = con.run("""select count(*) from kryex.access_requests
                        where user_id = cast(:u as uuid) and resolved_by = 'auto' and resolved_at > now() - interval '24 hours'""",
                    u=user_id)[0][0]
        if n >= rules["per_day"]:
            return None
        base = int(st.get("base_limit") or limit)
        amount = max(MIN_EXTRA, round(base * rules["extra_percent"] / 100))
        if rules["org_daily_tokens"]:
            spent = con.run("""select coalesce(sum(r.decided_amount), 0) from kryex.access_requests r
                                 join kryex.profiles p on p.user_id = r.user_id
                                where coalesce(p.org_id, cast(:d as uuid)) = cast(:o as uuid)
                                  and r.resolved_by = 'auto' and r.resolved_at > now() - interval '24 hours'""",
                            o=org_id, d=_policy.DEFAULT_ORG)[0][0]
            if int(spent or 0) + amount > rules["org_daily_tokens"]:
                return None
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
        message = (f"You've used more than {_quota.fmt_tokens(limit)} tokens, so we've added {_quota.fmt_tokens(amount)} more "
                   f"to keep you going. Your usage restores at {resets}.")
        _policy.audit_event(con, "system", "auto_more_usage", "model_request.auto_extra",
                            {"request_id": request_id, "user_id": user_id, "model_key": model_key, "amount": amount,
                             "until": until.isoformat() if hasattr(until, "isoformat") else str(until),
                             "limit_before": limit, "used": used, "scope": st.get("scope"), "rules": rules}, org_id=org_id)
        try:
            _policy.bump_manifest(con, user_id)
            _policy.notify_user_event(user_id, {"type": "model_request", "id": request_id, "status": "granted"})
        except Exception:
            pass
        return {"amount": amount, "until": until.isoformat() if hasattr(until, "isoformat") else str(until),
                "message": message}
    except Exception as e:
        log.warning("auto more-usage for %s on %s skipped: %s", user_id, model_key, e)
        return None


def restore_message(st) -> str:
    """For a request that stays with the admin: where they stand, in friendly words (no "cap", no "blocked")."""
    limit = int(st.get("limit") or 0)
    if not limit:
        return ""
    return (f"You've used more than {_quota.fmt_tokens(min(int(st.get('used') or 0), limit))} tokens. "
            f"Your usage restores at {_resets_text(st)}.")
