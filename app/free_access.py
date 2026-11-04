"""Kryex's free models, decided apart from the account itself.

The free plan's rules never refuse an account. What they decide is whether the account gets Kryex's own free models
(no owner, or owned by the free-users org: Kryex pays for those). Without them the account keeps everything else:
Kryex Code with the person's own model or API key, connectors, sessions. Suspending or blocking a person
(app/user_admin.py) stays the separate, stronger action for someone who misused Kryex.

Decided ONCE, at the account's first-ever sign-in (no computer registered to it yet), for the free-users org only and
never for staff or the computers in KRYEX_DEVICE_RULE_EXEMPT_DEVICES:
  second_account    that computer already has an earlier free account                  (app/device_rule.py)
  device_suspended  that computer was used by a suspended account                      (app/device_rule.py)
  network_blocked   the sign-in comes from an IP on Kryex's block list
  network_limit     new_free_per_network_day (3) other new free accounts already got the free models from the same IP
                    in the last 24 hours -- not for a network staff trust (app/free_guard.py settings)
  unofficial_client the client isn't Kryex Code (its device id is always 32 lowercase hex characters, every OS)
After that the account carries its free models to any computer: someone signing in on a friend's laptop, or with a
family member's account on their own, is never judged again. Accounts that existed before this rule are never judged.

Kryex Labs staff can switch the free models off (reason "staff") or back on; a staff decision is final.
Every call to a free model re-checks live (gateway.chat_completions): a withheld account, or a call from a blocked IP,
gets 403 {"code": "free_models_off", "message": ...}.

Stored on kryex.profiles.settings->'free_models': {"off", "reason", "note", "other", "by", "at", "manual"}.
"""
import json
import logging
import os
import re
from datetime import datetime, timezone

from fastapi import HTTPException

log = logging.getLogger("kryex.free_access")

SUPPORT = os.environ.get("KRYEX_SUPPORT_EMAIL", "support@kryexlabs.com")
_KRYEX_CODE_DEVICE = re.compile(r"^[0-9a-f]{32}$")
_OWN_KEY = "You can keep using Kryex Code with your own model or API key (Settings → Models)."

# Shown in the app on a free-model call and sent in the person's email. {other} is a masked email.
MESSAGES = {
    "second_account": ("This account doesn't include Kryex's free models: it was created on a computer that already has a "
                       "free Kryex account ({other}), and the free models are one account per computer. " + _OWN_KEY +
                       " Or sign in with {other} to use them. Think this is a mistake? Email " + SUPPORT + "."),
    "device_suspended": ("This account doesn't include Kryex's free models: it was created on a computer that was used by "
                         "a suspended Kryex account. " + _OWN_KEY + " Think this is a mistake? Email " + SUPPORT + "."),
    "network_blocked": ("Kryex's free models aren't available from this network. " + _OWN_KEY +
                        " Think this is a mistake? Email " + SUPPORT + "."),
    "network_limit": ("This account doesn't include Kryex's free models: several new accounts on your network already got "
                      "them today. " + _OWN_KEY + " On a shared network like an office or college? Email " + SUPPORT +
                      " and we'll switch them on."),
    "unofficial_client": ("Kryex's free models work in the Kryex Code app, and this account was created from another "
                          "client. " + _OWN_KEY + " Think this is a mistake? Email " + SUPPORT + "."),
    "staff": ("Kryex Labs switched off Kryex's free models for this account. " + _OWN_KEY +
              " Questions? Email " + SUPPORT + "."),
    # app/free_guard.py: an account that kept flooding the free models after being told to slow down. {until} is UTC.
    "rate_abuse": ("Kryex's free models are paused on this account until {until}, because it kept sending requests far "
                   "faster than Kryex Code does, even after being asked to slow down. " + _OWN_KEY +
                   " If you were just using Kryex Code, email " + SUPPORT + " and tell us: that shouldn't happen."),
    "rate_abuse_repeat": ("Kryex's free models are switched off on this account until Kryex Labs looks at it, because it "
                          "flooded them again after being paused twice this week. " + _OWN_KEY +
                          " Email " + SUPPORT + " to sort it out."),
}
REASON_LABELS = {"second_account": "Computer already had a free account",
                 "device_suspended": "Computer used by a suspended account",
                 "network_blocked": "Network on the block list",
                 "network_limit": "Too many new free accounts on one network",
                 "unofficial_client": "Created from a client that isn't Kryex Code",
                 "staff": "Switched off by Kryex Labs",
                 "rate_abuse": "Paused: kept flooding the free models",
                 "rate_abuse_repeat": "Off: flooded the free models again after two pauses"}


# ── Kryex Code only ──────────────────────────────────────────────────────────
# A Kryex account is used through the Kryex Code app. Every Kryex Code sends app_version "desktop" / "desktop-<version>"
# (app/src/backend.js) and a device id that is uuid4().hex (kryex_gateway.device_identity, every OS); in the month before
# this rule every genuine sign-in did, and the only other clients seen were a proxy pooling free accounts. So
# /license/exchange refuses anything else, and the gateway refuses a licence carrying a device id Kryex Code never makes.
# This stops a client that SAYS it isn't Kryex Code; one that imitates it perfectly still meets the free-model rules
# below. KRYEX_CODE_ONLY=0 on the server switches the refusal off (the free-model rules stay).
CODE_ONLY_MESSAGE = ("Kryex accounts work in the Kryex Code app. Download it from kryexlabs.com and sign in there. "
                     "Questions? Email " + SUPPORT + ".")


def code_only_enabled() -> bool:
    return os.environ.get("KRYEX_CODE_ONLY", "1").strip() != "0"


def is_kryex_code(device_id: str, app_version: str) -> bool:
    v = (app_version or "").strip().lower()
    return bool(_KRYEX_CODE_DEVICE.match((device_id or "").strip())) and (v == "desktop" or v.startswith("desktop-"))


def kryex_code_device(device_id: str) -> bool:
    """For a licence's device claim: absent (licences minted before device binding) or Kryex Code's shape."""
    return not device_id or bool(_KRYEX_CODE_DEVICE.match(device_id))


def refuse_other_client(con, user: dict, device_id: str, app_version: str, ip: str, org_id: str) -> None:
    """/license/exchange: 403 for a client that isn't Kryex Code, audited (once per person + reason every 10 minutes)."""
    if not code_only_enabled() or is_kryex_code(device_id, app_version):
        return
    from . import policy as _policy
    email = str(user.get("email") or "")
    try:
        recent = con.run("""select 1 from kryex.audit_events
                             where kind = 'auth.token_issued.blocked' and actor_id = :e and payload->>'reason' = 'not_kryex_code'
                               and ts > now() - interval '10 minutes' limit 1""", e=email)
        if not recent:
            _policy.audit_event(con, "user", email, "auth.token_issued.blocked",
                                {"device_id": (device_id or "")[:64], "ip": ip, "reason": "not_kryex_code",
                                 "app_version": (app_version or "")[:40]}, org_id=org_id or _policy.DEFAULT_ORG)
    except Exception:
        pass
    raise HTTPException(403, CODE_ONLY_MESSAGE)


def get(con, user_id: str) -> dict:
    """The stored decision ({} = never decided: the free models are on)."""
    try:
        r = con.run("select settings->'free_models' from kryex.profiles where user_id = cast(:u as uuid)", u=user_id)
        v = r[0][0] if r else None
        if isinstance(v, str):
            v = json.loads(v)
        return v if isinstance(v, dict) else {}
    except Exception:
        return {}


def active(st: dict) -> bool:
    """The free models are off right now: switched off, and not a pause whose time has passed."""
    if not st or not st.get("off"):
        return False
    until = str(st.get("until") or "")
    if not until:
        return True
    try:
        return datetime.fromisoformat(until) > datetime.now(timezone.utc)
    except ValueError:
        return True


def _until_text(st: dict) -> str:
    try:
        return datetime.fromisoformat(str(st.get("until"))).strftime("%H:%M UTC on %d %b")
    except (TypeError, ValueError):
        return "later today"


def message(st: dict) -> str:
    if not active(st):
        return ""
    msg = MESSAGES.get(st.get("reason") or "staff", MESSAGES["staff"]).format(other=st.get("other") or "your other account",
                                                                              until=_until_text(st))
    note = str(st.get("note") or "").strip()
    return f"{msg} Note from Kryex Labs: {note}" if note and st.get("reason") == "staff" else msg


def _write(con, user_id: str, st: dict) -> None:
    con.run("""update kryex.profiles
                  set settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{free_models}', cast(:v as jsonb), true)
                where user_id = cast(:u as uuid)""", u=user_id, v=json.dumps(st))


def set_off(con, user_id: str, off: bool, actor: str, reason: str = "staff", note: str = "", other: str = "",
            manual: bool = True, notify: bool = True, until: datetime | None = None) -> dict:
    """Switch the free models off or on for one account (staff: manual=True; the automatic rules: manual=False).
    Audited; the person gets one email when they are switched off (the reason and how to keep working)."""
    from . import policy as _policy
    row = con.run("select coalesce(p.email, u.email, ''), coalesce(p.org_id::text, '') from auth.users u "
                  "left join kryex.profiles p on p.user_id = u.id where u.id = cast(:u as uuid)", u=user_id)
    if not row:
        raise HTTPException(404, "No such account")
    email, org = row[0]
    was = get(con, user_id)
    st = {"off": bool(off), "reason": (reason if off else ""), "note": (note or "")[:300], "other": other[:120],
          "by": actor, "at": datetime.now(timezone.utc).isoformat(), "manual": bool(manual),
          "until": until.isoformat() if (off and until) else ""}
    _write(con, user_id, st)
    _policy.audit_event(con, "admin" if manual else "system", actor,
                        "platform.account.free_models_off" if off else "platform.account.free_models_on",
                        {"user_id": user_id, "email": email, "reason": st["reason"], "note": st["note"], "until": st["until"]},
                        org_id=org or _policy.FREE_ORG)
    # The person hears about a real change only: switched off (why, and how to keep working), or back on.
    if notify and email and active(was) != bool(off):
        try:
            from . import notify as _notify
            day = datetime.now(timezone.utc).date().isoformat()
            if off:
                _notify.send_async("free_models_off", email, {"reason": st["reason"], "message": message(st), "support": SUPPORT},
                                   ref=f"free-models-off-{user_id}-{st['reason']}-{day}")
            else:
                _notify.send_async("free_models_on", email, {"note": st["note"], "support": SUPPORT},
                                   ref=f"free-models-on-{user_id}-{day}")
        except Exception as e:
            log.info("free-models email skipped: %s", e)
    return st


def ip_blocked(ip: str) -> bool:
    """The IP is on Kryex's block list (kryex.blocked_identities, kind 'ip'): no free models from there."""
    if not ip:
        return False
    from . import user_admin
    from .main import db
    return user_admin.ip_listed(db, ip)


def _network_count(con, user_id: str, ip: str) -> int:
    """Other accounts created in the last 24 hours that signed in from this IP and kept the free models."""
    from . import policy as _policy
    r = con.run("""select count(distinct u.id)
                     from kryex.audit_events a
                     join auth.users u on lower(u.email) = lower(a.actor_id)
                     join kryex.profiles p on p.user_id = u.id
                    where a.org_id = cast(:fo as uuid) and a.kind = 'auth.token_issued'
                      and a.ts > now() - interval '24 hours' and a.payload->>'ip' = :ip
                      and u.created_at > now() - interval '24 hours' and u.id <> cast(:u as uuid)
                      and p.org_id = cast(:fo as uuid)
                      and coalesce(p.settings->'free_models'->>'off', 'false') <> 'true'""",
                fo=_policy.FREE_ORG, ip=ip, u=user_id)
    return int(r[0][0] or 0) if r else 0


def _network_limit_reached(con, user_id: str, ip: str) -> bool:
    """new_free_per_network_day other new free accounts already got the free models from this IP today -- unless staff
    trust the network (a college running a workshop, an office): Sign-ups > Free plan safety (app/free_guard.py)."""
    from . import free_guard as _free_guard
    cfg = _free_guard.settings(con)
    if ip.strip().lower() in cfg["trusted_networks"]:
        return False
    limit = cfg["new_free_per_network_day"]
    return limit > 0 and _network_count(con, user_id, ip) >= limit


def on_first_sign_in(con, user: dict, device_id: str, ip: str, org_id: str) -> str:
    """Called from /license/exchange BEFORE the computer is registered. Decides the free models for an account signing
    in for the first time (no computer registered to it yet) and returns the reason they were withheld ("" = kept).
    Never refuses the sign-in, never raises."""
    try:
        from . import policy as _policy, device_rule as _device_rule
        if (org_id or _policy.DEFAULT_ORG) != _policy.FREE_ORG:
            return ""
        uid, email = str(user["user_id"]), str(user.get("email") or "")
        if con.run("select 1 from kryex.devices where user_id = cast(:u as uuid) limit 1", u=uid):
            return ""                      # not the first sign-in: the account carries its decision anywhere
        if get(con, uid):
            return ""                      # already decided (e.g. by staff before the first sign-in)
        if _device_rule.is_staff(con, uid, email):
            return ""
        from . import partner_groups as _pg
        if _pg.exempt_work_email(con, email):
            return ""                      # a design partner's work email (their Gmail on the same computer is fine)
        if device_id and device_id.strip().lower() in _device_rule.exempt_devices():
            return ""                      # Kryex's own development machines: no free-plan rule applies
        reason, other = "", ""
        verdict = _device_rule.verdict(con, user, device_id, ip) if device_id else None
        if verdict:
            reason, other = verdict["reason"], verdict["other_masked"]
        elif ip and ip_blocked(ip):
            reason = "network_blocked"
        elif device_id and not _KRYEX_CODE_DEVICE.match(device_id):
            reason = "unofficial_client"
        elif ip and _network_limit_reached(con, uid, ip):
            reason = "network_limit"
        if not reason:
            return ""
        # The person hears it in their welcome email (app/notify.py), sent for this same first sign-in.
        st = set_off(con, uid, True, "kryex-free-plan", reason=reason, other=other, manual=False, notify=False)
        _device_rule.record(con, user, device_id, ip, reason, verdict, message(st))
        return reason
    except Exception as e:
        log.warning("free-model decision skipped for %s: %s", user.get("user_id"), e)
        return ""


def gate(con, user_id: str, ip: str) -> None:
    """Before a call to one of Kryex's free models: refuse (403 free_models_off) a free-users account whose free models
    are off, or any free-users call from a blocked IP. Org members are never affected: their models are their org's."""
    from . import policy as _policy
    r = con.run("select coalesce(org_id::text, ''), settings->'free_models' from kryex.profiles where user_id = cast(:u as uuid)",
                u=user_id)
    if not r or r[0][0] != _policy.FREE_ORG:
        return
    st = r[0][1]
    if isinstance(st, str):
        try:
            st = json.loads(st)
        except Exception:
            st = {}
    st = st if isinstance(st, dict) else {}
    # "access": Kryex Code 0.2.34 and older read a 403 mentioning access as an access problem (no compress-and-retry).
    if active(st):
        raise HTTPException(403, detail={"code": "free_models_off", "reason": st.get("reason") or "staff",
                                         "access": "no access to Kryex's free models", "message": message(st)})
    if ip and ip_blocked(ip):
        raise HTTPException(403, detail={"code": "free_models_off", "reason": "network_blocked",
                                         "access": "no access to Kryex's free models", "message": MESSAGES["network_blocked"]})


def view(st: dict) -> dict:
    """For the console: {off, reason, label, note, by, at, manual, until, message}."""
    st = st or {}
    on = active(st)
    return {"off": on, "reason": (st.get("reason") or "") if on else "", "label": REASON_LABELS.get(st.get("reason") or "", "") if on else "",
            "note": st.get("note") or "", "by": st.get("by") or "", "at": st.get("at") or "", "manual": bool(st.get("manual")),
            "until": (st.get("until") or "") if on else "", "message": message(st)}
