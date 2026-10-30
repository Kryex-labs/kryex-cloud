"""Kryex's free plan: one account per computer, and a computer that belonged to a suspended account stays off it.

Checked when a computer asks for a license (/license/exchange: every sign-in and every renewal), BEFORE the device is
registered to the account, and only for Kryex's own free users (the free-users org; admins and staff are never
stopped, nor are the computers listed in KRYEX_DEVICE_RULE_EXEMPT_DEVICES). Two rules, by the device id Kryex Code sends:

  * device_suspended   another account that used this computer is suspended -> no free account works on it
  * second_account     another free account already uses this computer (and got there first) -> this one is refused

A refusal is a 403 whose text the app shows as-is (every version), with how to reach support. The person gets one
email saying why, Kryex staff get one email with the accounts involved (both at most once a day per account, computer
and reason), and the attempt is an auth.token_issued.blocked audit event. Never raises: a failure to check lets the
sign-in through.
"""
import logging
import os

log = logging.getLogger("kryex.device_rule")

SUPPORT = os.environ.get("KRYEX_SUPPORT_EMAIL", "support@kryexlabs.com")
# Computers the rule never judges: Kryex's own development machines, where test accounts are created on purpose.
# By device id (the id Kryex Code sends), not IP -- a laptop on mobile data changes IP several times a day.
# Comma-separated, set on the server (e.g. KRYEX_DEVICE_RULE_EXEMPT_DEVICES=1413ea33...,abcd...).
def _exempt_devices() -> set:
    return {d.strip().lower() for d in os.environ.get("KRYEX_DEVICE_RULE_EXEMPT_DEVICES", "").split(",") if d.strip()}
MESSAGES = {
    "device_suspended": ("This computer was used by a Kryex account that has been suspended, so it can't be used with "
                         f"Kryex's free plan. If you think this is a mistake, email {SUPPORT} and we'll look into it."),
    "second_account": ("This computer already has a free Kryex account ({other}). Kryex's free plan is one account per "
                       "person and computer, so please sign in with that account. If you think this is a mistake, "
                       f"email {SUPPORT} and we'll sort it out."),
}


def mask(email: str) -> str:
    e = (email or "").strip()
    if "@" not in e:
        return "another account"
    name, dom = e.split("@", 1)
    return (name[:2] + "•••" if len(name) > 2 else name[:1] + "•••") + "@" + dom


_BANNED_COL = {"known": None}


def _has_banned_until(con) -> bool:
    """auth.users.banned_until exists on Supabase; a plain Postgres (tests) may not have it. Asked once."""
    if _BANNED_COL["known"] is None:
        try:
            _BANNED_COL["known"] = bool(con.run("""select 1 from information_schema.columns
                                                    where table_schema = 'auth' and table_name = 'users' and column_name = 'banned_until'"""))
        except Exception:
            return False
    return _BANNED_COL["known"]


def _is_staff(con, user_id: str, email: str) -> bool:
    try:
        return bool(con.run("""select 1 from kryex.platform_admins where user_id = cast(:u as uuid) and status <> 'revoked'
                               union all
                               select 1 from kryex.admins where (user_id = cast(:u as uuid) or lower(email) = :e) and status = 'active'""",
                            u=user_id, e=(email or "").lower()))
    except Exception:
        return False


def check(con, user: dict, device_id: str, ip: str, org_id: str) -> str | None:
    """The refusal message for this sign-in, or None to let it through."""
    try:
        from . import policy as _policy
        if not device_id or (org_id or _policy.DEFAULT_ORG) != _policy.FREE_ORG:
            return None
        if device_id.strip().lower() in _exempt_devices():
            return None
        uid, email = str(user["user_id"]), str(user.get("email") or "")
        if _is_staff(con, uid, email):
            return None
        mine = con.run("""select first_seen_at from kryex.devices where user_id = cast(:u as uuid) and device_id = :d""",
                       u=uid, d=device_id)
        my_first = mine[0][0] if mine else None
        banned = "(u.banned_until is not null and u.banned_until > now())" if _has_banned_until(con) else "false"
        others = con.run(
            f"""select d.user_id::text, coalesce(p.email, u.email, ''), coalesce(p.status, ''), p.org_id::text, d.first_seen_at,
                      {banned}
                       or exists (select 1 from kryex.blocked_identities b
                                   where b.kind = 'email' and lower(b.value) = lower(coalesce(p.email, u.email, '')))
                 from kryex.devices d
                 left join kryex.profiles p on p.user_id = d.user_id
                 left join auth.users u on u.id = d.user_id
                where d.device_id = :d and d.user_id <> cast(:u as uuid)""", d=device_id, u=uid)
        reason, other = None, None
        bad = [o for o in others if o[2] == "suspended" or o[5]]
        if bad:
            reason, other = "device_suspended", bad[0]
        else:
            earlier = [o for o in others if o[3] == _policy.FREE_ORG and o[2] == "active"
                       and (my_first is None or (o[4] is not None and o[4] < my_first))]
            if earlier:
                reason, other = "second_account", sorted(earlier, key=lambda o: o[4] or 0)[0]
        if not reason:
            return None
        msg = MESSAGES[reason].format(other=mask(other[1]))
        _record(con, user, device_id, ip, reason, other, others, msg)
        return msg
    except Exception as e:
        log.warning("free device rule skipped for %s: %s", user.get("user_id"), e)
        return None


def _record(con, user: dict, device_id: str, ip: str, reason: str, other, others, msg: str) -> None:
    from datetime import datetime, timezone
    from . import policy as _policy, notify as _notify
    uid, email = str(user["user_id"]), str(user.get("email") or "")
    day = datetime.now(timezone.utc).date().isoformat()
    try:
        # One audit row per person + computer + reason every 10 minutes: an app that keeps retrying the refused
        # sign-in (0.2.33 and older did, many times a minute) must not flood the audit log and the Security page.
        recent = con.run("""select 1 from kryex.audit_events
                             where kind = 'auth.token_issued.blocked' and actor_id = :e
                               and payload->>'device_id' = :d and payload->>'reason' = :r
                               and ts > now() - interval '10 minutes' limit 1""", e=email, d=device_id, r=reason)
    except Exception:
        recent = []
    if not recent:
        try:
            _policy.audit_event(con, "user", email, "auth.token_issued.blocked",
                                {"device_id": device_id, "ip": ip, "reason": reason, "other_user": other[0],
                                 "other_status": other[2]}, org_id=_policy.FREE_ORG)
        except Exception:
            pass
    try:
        _notify.send_async("device_blocked", email, {"reason": reason, "other": mask(other[1]), "message": msg,
                                                     "support": SUPPORT}, ref=f"device-block-{uid}-{device_id[:16]}-{reason}-{day}")
        try:
            from .feedback_api import NOTIFY_TO
        except Exception:
            NOTIFY_TO = [SUPPORT]
        accounts = [{"email": o[1], "status": o[2] or "-", "free": o[3] == _policy.FREE_ORG} for o in others][:10]
        for addr in NOTIFY_TO:
            _notify.send_async("device_rule_block", addr, {"email": email, "reason": reason, "device": device_id[:16],
                                                           "ip": ip, "accounts": accounts},
                               ref=f"device-rule-{uid}-{device_id[:16]}-{reason}-{day}")
    except Exception as e:
        log.info("device rule emails skipped: %s", e)
