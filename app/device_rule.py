"""Kryex's free plan: Kryex's free models are one account per computer.

Consulted by app/free_access.py when an account signs in for the FIRST time (before the computer is registered to it),
only for Kryex's own free users (the free-users org; admins and staff are never judged, nor are the computers listed
in KRYEX_DEVICE_RULE_EXEMPT_DEVICES). Two rules, by the device id Kryex Code sends:

  * device_suspended   another account that used this computer is suspended
  * second_account     another free account already used this computer before this one

Neither refuses the sign-in: the new account works with the person's own model or API key and just doesn't get
Kryex's free models (app/free_access.py says so in the app and by email). An existing account signing in on another
computer -- a friend's laptop, a family member's account on your own -- is never judged here.

Each decision is an auth.free_models_withheld audit event (the Security page's free_device_rule finding), and Kryex
staff get one email with the accounts involved. Never raises: a failure to check leaves the free models on.
"""
import logging
import os

log = logging.getLogger("kryex.device_rule")

SUPPORT = os.environ.get("KRYEX_SUPPORT_EMAIL", "support@kryexlabs.com")


# Computers the rule never judges: Kryex's own development machines, where test accounts are created on purpose.
# By device id (the id Kryex Code sends), not IP -- a laptop on mobile data changes IP several times a day.
# Comma-separated, set on the server (e.g. KRYEX_DEVICE_RULE_EXEMPT_DEVICES=1413ea33...,abcd...).
def exempt_devices() -> set:
    return {d.strip().lower() for d in os.environ.get("KRYEX_DEVICE_RULE_EXEMPT_DEVICES", "").split(",") if d.strip()}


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


def is_staff(con, user_id: str, email: str) -> bool:
    try:
        return bool(con.run("""select 1 from kryex.platform_admins where user_id = cast(:u as uuid) and status <> 'revoked'
                               union all
                               select 1 from kryex.admins where (user_id = cast(:u as uuid) or lower(email) = :e) and status = 'active'""",
                            u=user_id, e=(email or "").lower()))
    except Exception:
        return False


def verdict(con, user: dict, device_id: str, ip: str = "") -> dict | None:
    """Why this computer can't give this account Kryex's free models, or None.
    {"reason", "other": (user_id, email, status, org_id, first_seen, banned), "others": [...], "other_masked"}."""
    try:
        from . import policy as _policy
        if not device_id or device_id.strip().lower() in exempt_devices():
            return None
        uid = str(user["user_id"])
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
        bad = [o for o in others if o[2] == "suspended" or o[5]]
        if bad:
            return {"reason": "device_suspended", "other": bad[0], "others": others, "other_masked": mask(bad[0][1])}
        earlier = [o for o in others if o[3] == _policy.FREE_ORG and o[2] == "active"
                   and (my_first is None or (o[4] is not None and o[4] < my_first))]
        if earlier:
            first = sorted(earlier, key=lambda o: o[4] or 0)[0]
            return {"reason": "second_account", "other": first, "others": others, "other_masked": mask(first[1])}
        return None
    except Exception as e:
        log.warning("free device rule skipped for %s: %s", user.get("user_id"), e)
        return None


def record(con, user: dict, device_id: str, ip: str, reason: str, v: dict | None, msg: str) -> None:
    """Audit the decision (one row) and tell Kryex staff, with the accounts on that computer. Never raises."""
    from datetime import datetime, timezone
    from . import policy as _policy, notify as _notify
    uid, email = str(user["user_id"]), str(user.get("email") or "")
    other = (v or {}).get("other")
    others = (v or {}).get("others") or []
    try:
        _policy.audit_event(con, "user", email, "auth.free_models_withheld",
                            {"device_id": device_id, "ip": ip, "reason": reason,
                             "other_user": other[0] if other else "", "other_status": other[2] if other else ""},
                            org_id=_policy.FREE_ORG)
    except Exception:
        pass
    try:
        try:
            from .feedback_api import NOTIFY_TO
        except Exception:
            NOTIFY_TO = [SUPPORT]
        day = datetime.now(timezone.utc).date().isoformat()
        accounts = [{"email": o[1], "status": o[2] or "-", "free": o[3] == _policy.FREE_ORG} for o in others][:10]
        for addr in NOTIFY_TO:
            _notify.send_async("device_rule_block", addr, {"email": email, "reason": reason, "device": (device_id or "")[:16],
                                                           "ip": ip, "accounts": accounts, "message": msg},
                               ref=f"free-models-{uid}-{reason}-{day}")
    except Exception as e:
        log.info("free-model staff email skipped: %s", e)
