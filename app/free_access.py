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
  domain_limit      new_free_per_domain_day (3) other new free accounts with the same email domain got them in 24 h
                    -- never gmail.com / outlook.com / other public providers, or a design partner's work domain
After that the account carries its free models to any computer: someone signing in on a friend's laptop, or with a
family member's account on their own, is never judged again. Accounts that existed before this rule are never judged.

Kryex Labs staff can switch the free models off (reason "staff") or back on; a staff decision is final.
Every call to a free model re-checks live (gateway.chat_completions): a withheld account, or a call from a blocked IP,
gets 403 {"code": "free_models_off", "message": ...}.

Stored on kryex.profiles.settings->'free_models': {"off", "reason", "note", "other", "by", "at", "manual"}.
"""
import base64
import hashlib
import hmac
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
    "new_domain": ("This account doesn't include Kryex's free models: its email domain was registered only recently. " +
                   _OWN_KEY + " Company just set up its domain? Email " + SUPPORT + " and we'll switch them on."),
    "free_domain": ("This account doesn't include Kryex's free models: its email address is on a free domain service. " +
                    _OWN_KEY + " Sign up with your usual email (Gmail, Outlook, your company's) to get them, or email "
                    + SUPPORT + "."),
    "same_inbox": ("This account doesn't include Kryex's free models: another Kryex account ({other}) uses the same email "
                   "inbox, and the free models are one account per person. " + _OWN_KEY + " Or sign in with {other} to "
                   "use them. Think this is a mistake? Email " + SUPPORT + "."),
    "hosting_network": ("This account doesn't include Kryex's free models: it was set up from a cloud server or hosting "
                        "network rather than a personal computer. " + _OWN_KEY + " Working from a cloud workstation? "
                        "Email " + SUPPORT + " and we'll switch them on."),
    "domain_limit": ("This account doesn't include Kryex's free models: several new accounts with the same email domain "
                     "already got them today. " + _OWN_KEY + " Signing up a team from your company? Email " + SUPPORT +
                     " and we'll switch them on."),
    "staff": ("Kryex Labs switched off Kryex's free models for this account. " + _OWN_KEY +
              " Questions? Email " + SUPPORT + "."),
    # One computer kept making new accounts to get more free usage: its first account loses them too.
    "repeat_accounts": ("Kryex's free models are switched off for this account: several new accounts were created on the "
                        "same computer to get more free usage, and the free models are one account per computer. " +
                        _OWN_KEY + " Think this is a mistake? Email " + SUPPORT + "."),
    # A design partner's person on their personal account: their team's models are on the work account.
    "partner_personal": ("You're on {group}'s Kryex team, and {group}'s Kryex models are on your {group} work account. "
                         "Please sign in with your @{domain} email to use them. This personal account can keep using "
                         "Kryex Code with your own model or API key (Settings → Models). Not part of {group}? Email "
                         + SUPPORT + "."),
    # app/free_guard.py: an account that kept flooding the free models after being told to slow down. {until} is UTC.
    "rate_abuse": ("Kryex's free models are paused on this account until {until}, because it kept sending requests far "
                   "faster than Kryex Code does, even after being asked to slow down. " + _OWN_KEY +
                   " If you were just using Kryex Code, email " + SUPPORT + " and tell us: that shouldn't happen."),
    # app/checkins.py: Kryex asked (by email) what the person builds with Kryex Code and didn't hear back in time.
    "checkin_no_reply": ("Kryex's free models are paused on this account because we didn't hear back to our email "
                         "\"What are you building with Kryex Code?\". Answer the short form from that email and they come "
                         "back on right away. " + _OWN_KEY + " Can't find the email? Write to " + SUPPORT + "."),
    "rate_abuse_repeat": ("Kryex's free models are switched off on this account until Kryex Labs looks at it, because it "
                          "flooded them again after being paused twice this week. " + _OWN_KEY +
                          " Email " + SUPPORT + " to sort it out."),
}
REASON_LABELS = {"second_account": "Computer already had a free account",
                 "device_suspended": "Computer used by a suspended account",
                 "network_blocked": "Network on the block list",
                 "network_limit": "Too many new free accounts on one network",
                 "unofficial_client": "Created from a client that isn't Kryex Code",
                 "domain_limit": "Too many new free accounts with one email domain",
                 "same_inbox": "Another account uses the same email inbox",
                 "new_domain": "Email domain registered recently",
                 "free_domain": "Email on a free domain service",
                 "hosting_network": "Set up from a cloud server / hosting network",
                 "staff": "Switched off by Kryex Labs",
                 "repeat_accounts": "Kept making new accounts on one computer",
                 "partner_personal": "Design partner's personal account: use the work account",
                 "rate_abuse": "Paused: kept flooding the free models",
                 "rate_abuse_repeat": "Off: flooded the free models again after two pauses",
                 "checkin_no_reply": "Paused: didn't answer \"What are you building?\""}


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


def is_kryex_web(user: dict, device_id: str, app_version: str) -> bool:
    """Kryex Code on the web (kryex-web, app.kryexlabs.com): each person's cloud machine runs the same Kryex Code
    backend and identifies itself with app_version "web." + base64url(HMAC-SHA256(KRYEX_WEB_CLIENT_KEY,
    "<user id>:<device id>"))[:43], minted by the kryex-web broker for that person and that machine's device id.
    Recomputed here for the SIGNED-IN person, so it is worthless for any other account or device. Off (False)
    when KRYEX_WEB_CLIENT_KEY isn't set on the server."""
    key = os.environ.get("KRYEX_WEB_CLIENT_KEY", "")
    v = (app_version or "").strip()
    did = (device_id or "").strip()
    if not key or not v.startswith("web.") or not _KRYEX_CODE_DEVICE.match(did):
        return False
    uid = str(user.get("user_id") or user.get("sub") or "")
    if not uid:
        return False
    mac = hmac.new(key.encode(), f"{uid}:{did}".encode(), hashlib.sha256).digest()
    want = "web." + base64.urlsafe_b64encode(mac).decode().rstrip("=")[:43]
    return hmac.compare_digest(v, want)


def refuse_other_client(con, user: dict, device_id: str, app_version: str, ip: str, org_id: str) -> str:
    """/license/exchange: 403 for a client that isn't Kryex Code, audited (once per person + reason every 10 minutes).
    Returns the app version to record for the device ("web" for a verified web machine, never its credential)."""
    if is_kryex_web(user, device_id, app_version):
        return "web"
    if not code_only_enabled() or is_kryex_code(device_id, app_version):
        return app_version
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
                                                                              until=_until_text(st),
                                                                              group=st.get("group") or "your company",
                                                                              domain=st.get("domain") or "work")
    note = str(st.get("note") or "").strip()
    return f"{msg} Note from Kryex Labs: {note}" if note and st.get("reason") == "staff" else msg


def _write(con, user_id: str, st: dict) -> None:
    con.run("""update kryex.profiles
                  set settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{free_models}', cast(:v as jsonb), true)
                where user_id = cast(:u as uuid)""", u=user_id, v=json.dumps(st))


def set_off(con, user_id: str, off: bool, actor: str, reason: str = "staff", note: str = "", other: str = "",
            manual: bool = True, notify: bool = True, until: datetime | None = None, extra: dict | None = None) -> dict:
    """Switch the free models off or on for one account (staff: manual=True; the automatic rules: manual=False).
    Audited; the person gets one email when they are switched off (the reason and how to keep working).
    `extra`: more fields the reason's message needs (partner_personal: group, domain)."""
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
    if off and extra:
        st.update({k: str(v)[:120] for k, v in extra.items() if k in ("group", "domain")})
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


def network_prefix(ip: str) -> str:
    """The network an address belongs to for counting: /24 for IPv4, /64 for IPv6 (one IPv6 customer gets a whole
    /64, so counting single IPv6 addresses would count nothing). '' when it isn't an address."""
    import ipaddress
    try:
        a = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return ""
    return str(ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 64}", strict=False))


def in_networks(ip: str, entries) -> bool:
    """Whether `ip` is one of `entries` (exact addresses or CIDR ranges like 203.0.113.0/24). Never raises."""
    import ipaddress
    try:
        a = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return False
    for e in entries or []:
        e = str(e).strip().lower()
        try:
            if ("/" in e and a in ipaddress.ip_network(e, strict=False)) or (e and ipaddress.ip_address(e) == a):
                return True
        except ValueError:
            continue
    return False


def _recent_first_sign_ins(con, user_id: str, hours: int = 24) -> list:
    """Free-users accounts (other than this one) whose FIRST sign-in on Kryex Code was in the last `hours`, and that
    kept the free models: [(user_id, email, last_ip)]. Counted by first sign-in, not by when the account was created,
    so creating accounts today and signing in to them tomorrow doesn't slip past the limits."""
    from . import policy as _policy
    return con.run("""select p.user_id::text, lower(coalesce(p.email, '')), coalesce(d.last_ip, '')
                        from kryex.profiles p
                        join (select user_id, min(first_seen_at) as first_at from kryex.devices group by user_id) f
                          on f.user_id = p.user_id
                        left join kryex.devices d on d.user_id = p.user_id
                       where p.org_id = cast(:fo as uuid) and p.user_id <> cast(:u as uuid)
                         and f.first_at > now() - make_interval(hours => :h)
                         and coalesce(p.settings->'free_models'->>'off', 'false') <> 'true'""",
                   fo=_policy.FREE_ORG, u=user_id, h=hours)


def _network_count(con, user_id: str, ip: str) -> int:
    """Other accounts whose first sign-in in the last 24 hours came from this network (/24 or /64) and that kept the
    free models."""
    net = network_prefix(ip)
    if not net:
        return 0
    return len({uid for uid, _, last_ip in _recent_first_sign_ins(con, user_id) if network_prefix(last_ip) == net})


def _network_limit_reached(con, user_id: str, ip: str) -> bool:
    """new_free_per_network_day other new free accounts already got the free models from this IP today -- unless staff
    trust the network (a college running a workshop, an office): Sign-ups > Free plan safety (app/free_guard.py)."""
    from . import free_guard as _free_guard
    cfg = _free_guard.settings(con)
    if in_networks(ip, cfg["trusted_networks"]):
        return False
    limit = cfg["new_free_per_network_day"]
    return limit > 0 and _network_count(con, user_id, ip) >= limit


def _domain_count(con, user_id: str, domain: str) -> int:
    """Other free-users accounts whose first sign-in in the last 24 hours used this email domain (or a subdomain of
    it) and that kept the free models."""
    return len({uid for uid, email, _ in _recent_first_sign_ins(con, user_id)
                if email.endswith("@" + domain) or email.endswith("." + domain)})


_SECOND_LEVEL = {"co", "com", "net", "org", "gov", "ac", "edu", "ltd", "plc", "nic", "res"}


def _base_domain(domain: str) -> str:
    """The registrable part of a domain, so random subdomains count as one: mx.mint.shop -> mint.shop,
    a.b.example.co.in -> example.co.in."""
    labels = [x for x in (domain or "").strip(".").lower().split(".") if x]
    if len(labels) >= 3 and labels[-2] in _SECOND_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _domain_limit_reached(con, user_id: str, email: str) -> bool:
    """new_free_per_domain_day other new free accounts with this email's domain already got the free models today --
    never for a public mail provider (gmail.com, outlook.com, ...) or a design partner's work domain. Stops one person
    minting addresses on a domain they own and rotating networks and computers (2026-11-15, luna-ai.shop). Counted on
    the base domain, so x.fldubai.com and y.fldubai.com are the same domain."""
    from . import free_guard as _free_guard, user_admin as _user_admin
    full = (email or "").strip().lower().rsplit("@", 1)[-1] if "@" in (email or "") else ""
    dom = _base_domain(full)
    if not dom or "." not in dom or _user_admin.is_major_mail_domain(dom) or _user_admin.is_major_mail_domain(full):
        return False
    try:
        from . import partner_groups as _pg
        if _pg.exempt_work_email(con, email):
            return False
    except Exception:
        pass
    limit = int(_free_guard.settings(con).get("new_free_per_domain_day", 3) or 0)
    return limit > 0 and _domain_count(con, user_id, dom) >= limit


def _hosting(con, ip: str, when: str = "signup") -> str:
    """The hosting provider of `ip` when Kryex's free models aren't given out from there ('' otherwise): a cloud server
    or hosting network (app/hosting_networks.py), unless staff trust that network. `when` = signup | call, each with its
    own Free plan safety switch (block_hosting_signups / block_hosting_calls). Never raises."""
    try:
        from . import free_guard as _free_guard, hosting_networks as _hn
        cfg = _free_guard.settings(con)
        if not cfg.get("block_hosting_signups" if when == "signup" else "block_hosting_calls", 1):
            return ""
        if in_networks(ip, cfg.get("trusted_networks") or []):
            return ""
        return _hn.provider(ip, cfg.get("hosting_extra_networks") or [])
    except Exception as e:
        log.info("hosting check skipped for %s: %s", ip, e)
        return ""


def _email_domain(email: str) -> str:
    return (email or "").strip().lower().rsplit("@", 1)[-1] if "@" in (email or "") else ""


def _trusted_email_domain(con, email: str) -> bool:
    """A public mail provider, a design partner's work domain, or a domain staff trust (Free plan safety)."""
    from . import user_admin as _user_admin, free_guard as _free_guard
    full = _email_domain(email)
    base = _base_domain(full)
    if not full or _user_admin.is_major_mail_domain(full) or _user_admin.is_major_mail_domain(base):
        return True
    trusted = {str(d).strip().lower().lstrip("@.") for d in (_free_guard.settings(con).get("trusted_email_domains") or [])}
    if full in trusted or base in trusted:
        return True
    try:
        from . import partner_groups as _pg
        return bool(_pg.exempt_work_email(con, email))
    except Exception:
        return False


def prefetch_domain_age(con, email: str) -> None:
    """Look the email's domain age up (and cache it) BEFORE the first-sign-in lock, so the decision itself never waits
    on the network. Never raises."""
    try:
        if _trusted_email_domain(con, email):
            return
        from . import domain_age as _domain_age
        _domain_age.registered_at(con, _base_domain(_email_domain(email)))
    except Exception as e:
        log.info("domain age prefetch skipped: %s", e)


def _untrusted_domain(con, email: str) -> str:
    """'free_domain' / 'new_domain' when the email's domain is a free domain service or registered less than
    new_domain_days ago (unknown age never counts), else ''. Reads the cache only."""
    try:
        if _trusted_email_domain(con, email):
            return ""
        from . import domain_age as _domain_age, free_guard as _free_guard
        full = _email_domain(email)
        if _domain_age.free_domain_service(full):
            return "free_domain"
        days = int(_free_guard.settings(con).get("new_domain_days", 90) or 0)
        if days <= 0:
            return ""
        age = _domain_age.age_days(con, _base_domain(full), allow_fetch=False)
        return "new_domain" if age is not None and age < days else ""
    except Exception as e:
        log.info("domain check skipped: %s", e)
        return ""


def _same_inbox(con, user_id: str, email: str) -> str:
    """The masked address of an earlier free account that reaches the same inbox as `email` (a.b+x@gmail.com is
    ab@gmail.com) and kept the free models, or ''."""
    from . import policy as _policy, user_admin as _user_admin, device_rule as _device_rule
    canon = _user_admin.canonical_email(email)
    if not canon:
        return ""
    r = con.run(f"""select lower(p.email) from kryex.profiles p
                     where p.org_id = cast(:fo as uuid) and p.user_id <> cast(:u as uuid)
                       and coalesce(p.settings->'free_models'->>'off', 'false') <> 'true'
                       and exists (select 1 from kryex.devices d where d.user_id = p.user_id)
                       and {_user_admin.canonical_email_sql('p.email')} = :c
                     limit 1""", fo=_policy.FREE_ORG, u=user_id, c=canon)
    return _device_rule.mask(r[0][0]) if r else ""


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
        elif email and _same_inbox(con, uid, email):
            reason, other = "same_inbox", _same_inbox(con, uid, email)
        elif ip and _hosting(con, ip):
            reason = "hosting_network"
        elif email and _untrusted_domain(con, email):
            reason = _untrusted_domain(con, email)
        elif ip and _network_limit_reached(con, uid, ip):
            reason = "network_limit"
        elif email and _domain_limit_reached(con, uid, email):
            reason = "domain_limit"
        if not reason:
            return ""
        # The person hears it in their welcome email (app/notify.py), sent for this same first sign-in.
        st = set_off(con, uid, True, "kryex-free-plan", reason=reason, other=other, manual=False, notify=False)
        _device_rule.record(con, user, device_id, ip, reason, verdict, message(st))
        if reason == "second_account":
            repeat_accounts(con, uid, email, device_id)
        return reason
    except Exception as e:
        log.warning("free-model decision skipped for %s: %s", user.get("user_id"), e)
        return ""


def _repeat_after() -> int:
    try:
        return max(1, int(os.environ.get("KRYEX_REPEAT_ACCOUNTS_AFTER", "2")))
    except ValueError:
        return 2


def repeat_accounts(con, new_uid: str, new_email: str, device_id: str) -> list:
    """A computer that keeps making new accounts to get more free usage: once REPEAT_ACCOUNTS_AFTER (2) accounts made on
    it were refused the free models as second accounts, the account that still has them there loses them too (reason
    repeat_accounts, one email). Never touches: staff, a design partner's work account, an account staff switched back
    on by hand (their decision is final), accounts outside the free-users org, suspended accounts.
    Returns the emails switched off. Never raises."""
    try:
        from . import policy as _policy, device_rule as _device_rule, partner_groups as _pg
        if not device_id or device_id.strip().lower() in _device_rule.exempt_devices():
            return []
        rows = con.run("""select d.user_id::text, coalesce(p.email, ''), p.status, p.org_id::text, p.settings->'free_models'
                            from kryex.devices d join kryex.profiles p on p.user_id = d.user_id
                           where d.device_id = :d and d.user_id <> cast(:u as uuid)""", d=device_id, u=new_uid)
        refused = 1 + sum(1 for r in rows if isinstance(r[4], dict) and r[4].get("reason") == "second_account")
        if refused < _repeat_after():
            return []
        done = []
        for uid, email, status, org, st in rows:
            st = st if isinstance(st, dict) else {}
            if org != _policy.FREE_ORG or status != "active" or active(st):
                continue
            if st.get("manual") and st.get("off") is False:
                continue                                  # staff switched them back on: final
            if _device_rule.is_staff(con, uid, email) or _pg.exempt_work_email(con, email) or _pg.member_plan(con, uid):
                continue
            if con.run("""select 1 from kryex.partner_group_members where user_id = cast(:u as uuid)
                           and how = any(cast(:w as text[])) and not excluded limit 1""", u=uid, w=_pg.WORK):
                continue                                  # any design partner's work account
            set_off(con, uid, True, "kryex-free-plan", reason="repeat_accounts", other=_device_rule.mask(new_email),
                    manual=False, notify=True)
            try:
                _policy.bump_manifest(con, uid)
            except Exception:
                pass
            done.append(email)
        if done:
            log.info("repeat accounts on %s: free models off for %s", device_id[:8], done)
        return done
    except Exception as e:
        log.warning("repeat-accounts rule skipped for %s: %s", device_id, e)
        return []


def _partner_personal(con, user_id: str, st: dict) -> dict:
    """A design partner's person calling Kryex's free models from a PERSONAL account (linked to the group by computer or
    network): switched off once (reason partner_personal), with one email and the in-app message pointing them to their
    work account. Staff switching them back on by hand is final. Returns the (new) state."""
    if active(st) or (st.get("manual") and st.get("off") is False):
        return st
    try:
        from . import partner_groups as _pg, device_rule as _device_rule
        pp = _pg.personal_member(con, user_id)
        if not pp:
            return st
        email = con.run("select coalesce(email, '') from kryex.profiles where user_id = cast(:u as uuid)", u=user_id)
        if _device_rule.is_staff(con, user_id, email[0][0] if email else ""):
            return st
        new = set_off(con, user_id, True, "kryex-partner-rule", reason="partner_personal", manual=False, notify=True,
                      extra=pp)
        try:
            from . import policy as _policy
            _policy.bump_manifest(con, user_id)
        except Exception:
            pass
        return new
    except Exception as e:
        log.warning("partner personal rule skipped for %s: %s", user_id, e)
        return st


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
    st = _partner_personal(con, user_id, st)
    # "access": Kryex Code 0.2.34 and older read a 403 mentioning access as an access problem (no compress-and-retry).
    if active(st):
        raise HTTPException(403, detail={"code": "free_models_off", "reason": st.get("reason") or "staff",
                                         "access": "no access to Kryex's free models", "message": message(st)})
    if ip and ip_blocked(ip):
        raise HTTPException(403, detail={"code": "free_models_off", "reason": "network_blocked",
                                         "access": "no access to Kryex's free models", "message": MESSAGES["network_blocked"]})
    # A call from a cloud server / hosting network: where proxy servers pooling free accounts run (2026-11-01).
    # The Kryex web machines' own address counts as one too (whatever the hosting list says): a web licence is judged
    # by its person's browser network instead (app/web_client.py), so only something else could arrive with it here.
    from .web_client import is_egress as _is_web_egress
    if ip and (_is_web_egress(ip) or _hosting(con, ip, when="call")):
        raise HTTPException(403, detail={"code": "free_models_off", "reason": "hosting_network",
                                         "access": "no access to Kryex's free models",
                                         "message": ("Kryex's free models aren't available from cloud servers or hosting "
                                                     "networks. " + _OWN_KEY + " Working from a cloud workstation? Email "
                                                     + SUPPORT + " and we'll trust your network.")})


def view(st: dict) -> dict:
    """For the console: {off, reason, label, note, by, at, manual, until, message}."""
    st = st or {}
    on = active(st)
    return {"off": on, "reason": (st.get("reason") or "") if on else "", "label": REASON_LABELS.get(st.get("reason") or "", "") if on else "",
            "note": st.get("note") or "", "by": st.get("by") or "", "at": st.get("at") or "", "manual": bool(st.get("manual")),
            "until": (st.get("until") or "") if on else "", "message": message(st)}
