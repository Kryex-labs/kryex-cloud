"""Account control for Kryex Labs staff: revoke, block, delete, unblock.

  revoke_access(...)   suspend + sign out every device + revoke every connector
                       sign-in at the provider. Reversible (Reactivate).
  block(...)           revoke_access + ban the sign-in in Supabase (the login
                       itself is refused) + put the email on
                       kryex.blocked_identities, so even a fresh signup with
                       that email gets nothing from Kryex. Optionally the last
                       IP too, which (like every IP on the list) only withholds
                       Kryex's free models from that network: app/free_access.py.
  unblock(...)         lift all of that (the account stays suspended until
                       reactivated; data was never touched).
  delete_account(...)  permanent: connector sign-ins revoked at the providers,
                       every Kryex row about the person removed (most cascade
                       from kryex.profiles; grants, role bindings and feedback
                       are handled here), then the Supabase account deleted.
                       Optionally blocks the email first. The audit log is
                       append-only by design, so its history stays.

  is_blocked(email) is what sign-in (/license/exchange) and every governed call
  (gateway.license_user) consult; ip_listed(ip) is what the free models consult
  (app/free_access.py): a blocked IP never stops anyone using their own model or
  key. network_blocked(ip) is the stronger kind 'ip_all' (migration 064): every
  request from that network is refused (main.py's network guard) -- for a network
  that attacked or flooded Kryex's servers, set by staff or for an hour by
  app/free_guard.py. Blocks with an expires_at end by themselves. The whole
  block list is small and cached for 60 s, so the checks cost nothing on the
  hot path.

Admins (console or platform) can't be blocked or deleted from here: remove the
admin role first. That keeps anyone from locking Kryex staff out by accident.
"""
from __future__ import annotations

import logging
import threading
import time

import requests
from fastapi import HTTPException

log = logging.getLogger("kryex.user_admin")
BAN_DURATION = "876000h"            # ~100 years: Supabase's "banned until"

# ── block list cache ───────────────────────────────────────────────────────
_CACHE = {"at": 0.0, "emails": set(), "ips": set(), "ips_all": set(), "email_domains": set(), "emails_canon": set()}
_LOCK = threading.Lock()
_TTL = 60.0


def _load(con) -> None:
    try:
        rows = con.run("""select kind, lower(value) from kryex.blocked_identities
                           where expires_at is null or expires_at > now()""")
    except Exception:          # before migration 064 (no expires_at)
        rows = con.run("select kind, lower(value) from kryex.blocked_identities")
    with _LOCK:
        _CACHE["emails"] = {v for k, v in rows if k == "email"}
        _CACHE["ips"] = {v for k, v in rows if k == "ip"}
        _CACHE["ips_all"] = {v for k, v in rows if k == "ip_all"}
        _CACHE["email_domains"] = {v.lstrip("@.") for k, v in rows if k == "email_domain"}
        _CACHE["emails_canon"] = {canonical_email(v) for k, v in rows if k == "email"} - {""}
        _CACHE["at"] = time.time()


def invalidate() -> None:
    with _LOCK:
        _CACHE["at"] = 0.0


_LOADED_OK = {"v": False}      # has the cache ever been loaded successfully? (guards against serving an empty cache)


def _listed(db, kind: str, value: str | None) -> bool:
    """True when `value` is on the block list `kind`. Reads the in-memory cache; reloads from the DB only when the cache
    is stale (every _TTL). A blocked identity must NOT slip through because a reload failed: a failed reload keeps the
    last good cache (never falls open to an empty list) and retries soon. The cache is also loaded at startup
    (warm_cache), so a cold instance is never empty -- the hole that let an attacker's own blocked IP back in under
    flood on a fresh instance (confirmed live 2026-11-01)."""
    if not value:
        return False
    v = value.strip().lower()
    if time.time() - _CACHE["at"] > _TTL:
        try:
            with db() as con:
                _load(con)
            _LOADED_OK["v"] = True
        except Exception as e:
            log.warning("block list reload failed; serving the last cached list: %s", e)
            with _LOCK:
                _CACHE["at"] = time.time() - _TTL + 5     # keep the cache; retry in ~5s, don't stampede the pool
    with _LOCK:
        return v in _CACHE[kind]


def warm_cache(db, tries: int = 3) -> None:
    """Load the block list at instance startup, BEFORE serving traffic, so a cold instance never serves an empty cache
    (which would fail open). Best effort with a few quick retries; if it still can't, _listed will load on first use."""
    for i in range(max(1, tries)):
        try:
            with db() as con:
                _load(con)
            _LOADED_OK["v"] = True
            return
        except Exception as e:
            log.info("block list startup load attempt %s failed: %s", i + 1, e)
            time.sleep(0.5)


def _ensure_loaded(db) -> None:
    """Back-compat: warm the cache once if it has never loaded."""
    if not _LOADED_OK["v"]:
        warm_cache(db, tries=1)


_GMAIL = ("gmail.com", "googlemail.com")


def canonical_email(email: str) -> str:
    """One form for every address that reaches the same inbox: lower case, '+tag' dropped, and for Gmail the dots
    dropped and googlemail.com read as gmail.com (a.b+x@googlemail.com -> ab@gmail.com). '' for a non-address.
    Kept identical to CANONICAL_EMAIL_SQL."""
    e = (email or "").strip().lower()
    if "@" not in e:
        return ""
    local, dom = e.rsplit("@", 1)
    local = local.split("+", 1)[0]
    if dom in _GMAIL:
        local, dom = local.replace(".", ""), "gmail.com"
    return f"{local}@{dom}" if local and dom else ""


def canonical_email_sql(col: str) -> str:
    """canonical_email() as a SQL expression over the email column `col`."""
    e = f"lower(coalesce({col}, ''))"
    loc = f"regexp_replace(split_part({e}, '@', 1), '\\+.*$', '')"
    dom = f"split_part({e}, '@', 2)"
    return (f"(case when {dom} in ('gmail.com', 'googlemail.com') then replace({loc}, '.', '') || '@gmail.com' "
            f"else {loc} || '@' || {dom} end)")


def _domains_of(email: str) -> list:
    """The email's domain and every parent domain above it: a@x.fldubai.com -> [x.fldubai.com, fldubai.com] (never a
    bare TLD)."""
    e = (email or "").strip().lower()
    if "@" not in e:
        return []
    parts = e.rsplit("@", 1)[1].strip(".").split(".")
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


def is_blocked(db, email: str | None = None) -> bool:
    """True when the email -- or any address reaching the same inbox (a.b+x@gmail.com = ab@gmail.com) -- or its domain
    (or a parent domain) is on the block list: no Kryex at all."""
    if _listed(db, "emails", email):
        return True
    canon = canonical_email(email or "")
    if canon:
        with _LOCK:
            if canon in _CACHE.get("emails_canon", set()):
                return True
    doms = _domains_of(email or "")
    if not doms:
        return False
    _listed(db, "email_domains", doms[0])           # reloads a stale cache; then check every level
    with _LOCK:
        return any(d in _CACHE.get("email_domains", set()) for d in doms)


def ip_listed(db, ip: str | None) -> bool:
    """True when the IP is on the block list: no free Kryex models from there (own models and keys still work).
    A fully blocked network (ip_all) counts too."""
    return _listed(db, "ips", ip) or _listed(db, "ips_all", ip)


def network_blocked(db, ip: str | None) -> bool:
    """True when every request from this IP is refused (kind 'ip_all', not expired). Never for our own load balancer /
    proxies, even if a row for one exists (blocking it would lock out every user)."""
    from .client_ip import is_trusted_proxy
    from .web_client import is_egress
    if ip and (is_trusted_proxy(ip) or is_egress(ip)):
        return False
    return _listed(db, "ips_all", ip)


def cache_fresh() -> bool:
    return time.time() - _CACHE["at"] <= _TTL


# ── Supabase admin calls (replaced in tests) ───────────────────────────────
def _sb(method: str, path: str, json=None) -> requests.Response:
    from .main import SUPABASE_URL
    from .admin_api import _supabase_admin_headers
    return requests.request(method, f"{SUPABASE_URL}/auth/v1/admin{path}", headers=_supabase_admin_headers(),
                            json=json, timeout=15)


def _sb_ban(user_id: str, banned: bool) -> bool:
    try:
        r = _sb("PUT", f"/users/{user_id}", {"ban_duration": BAN_DURATION if banned else "none"})
        return r.status_code in (200, 201)
    except Exception as e:
        log.warning("supabase ban(%s)=%s failed: %s", user_id, banned, e)
        return False


def _sb_delete(user_id: str) -> tuple[bool, str]:
    try:
        r = _sb("DELETE", f"/users/{user_id}")
        if r.status_code in (200, 204, 404):            # 404: already gone
            return True, ""
        return False, f"{r.status_code}: {(r.text or '')[:200]}"
    except Exception as e:
        return False, str(e)[:200]


# ── helpers ────────────────────────────────────────────────────────────────
def _person(con, user_id: str) -> dict:
    row = con.run("""select p.user_id::text, coalesce(p.email, u.email), p.status, p.org_id::text
                       from auth.users u left join kryex.profiles p on p.user_id = u.id
                      where u.id = cast(:u as uuid)""", u=user_id)
    if not row:
        raise HTTPException(404, "No such account")
    uid, email, status, org = row[0]
    return {"user_id": user_id, "has_profile": uid is not None, "email": (email or "").lower(),
            "status": status or "", "org_id": org or ""}


def _refuse_admins(con, p: dict) -> None:
    if con.run("select 1 from kryex.platform_admins where user_id = cast(:u as uuid) and status <> 'revoked'", u=p["user_id"]):
        raise HTTPException(409, "This is a Kryex Labs platform admin. Remove that role first.")
    if con.run("select 1 from kryex.admins where (user_id = cast(:u as uuid) or lower(email) = :e) and status = 'active'",
               u=p["user_id"], e=p["email"]):
        raise HTTPException(409, "This person is a console admin of an organization. Remove their admin role first.")


def _audit(con, actor: str, kind: str, p: dict, extra: dict) -> None:
    from . import policy
    policy.audit_event(con, "admin", actor, kind, {"user_id": p["user_id"], "email": p["email"], **extra},
                       org_id=p["org_id"] or policy.DEFAULT_ORG)


def _add_block(con, kind: str, value: str, reason: str, actor: str) -> None:
    if not value:
        return
    if kind in ("ip", "ip_all"):
        from .web_client import is_egress
        if is_egress(value):
            return                    # the Kryex web machines' shared address: never blocked as one person
    con.run("""insert into kryex.blocked_identities (kind, value, reason, created_by)
               values (:k, :v, :r, :by) on conflict (kind, lower(value)) do nothing""",
            k=kind, v=value.strip().lower(), r=reason[:300], by=actor)


# ── actions ────────────────────────────────────────────────────────────────
def set_suspended(con, user_id: str, suspended: bool, actor: str, reason: str = "") -> dict:
    p = _person(con, user_id)
    if not p["has_profile"]:
        raise HTTPException(409, "This account never signed in to Kryex Code, so there is nothing to suspend.")
    was = con.run("select status from kryex.profiles where user_id = cast(:u as uuid)", u=user_id)
    con.run("update kryex.profiles set status = :s where user_id = cast(:u as uuid)",
            s="suspended" if suspended else "active", u=user_id)
    _audit(con, actor, "platform.account.suspended" if suspended else "platform.account.reactivated", p,
           {"reason": (reason or "")[:300]})
    # The person hears it from Kryex, with the reason staff gave and how to reach support (only on a real change).
    new = "suspended" if suspended else "active"
    if not was or was[0][0] != new:
        try:
            from . import notify as _notify
            _notify.account_status(p.get("email") or "", new, reason=reason or "")
        except Exception:
            pass
    return {"ok": True, "status": new}


def revoke_access(con, user_id: str, actor: str, reason: str = "") -> dict:
    from . import connectors
    p = _person(con, user_id)
    devices = 0
    if p["has_profile"]:
        con.run("update kryex.profiles set status = 'suspended' where user_id = cast(:u as uuid)", u=user_id)
        devices = len(con.run("""update kryex.devices set revoked_at = now(), revoked_by = :by
                                  where user_id = cast(:u as uuid) and revoked_at is null returning id""",
                              u=user_id, by=actor))
    conns = connectors.revoke_all_connections(con, user_id, "admin", actor, reason or "access revoked") if p["has_profile"] else 0
    _audit(con, actor, "platform.account.access_revoked", p, {"devices": devices, "connectors": conns, "reason": reason[:300]})
    return {"ok": True, "status": "suspended", "devices_revoked": devices, "connectors_revoked": conns}


def block(con, user_id: str, actor: str, reason: str = "", block_ip: bool = False) -> dict:
    p = _person(con, user_id)
    _refuse_admins(con, p)
    out = revoke_access(con, user_id, actor, reason or "blocked")
    _add_block(con, "email", p["email"], reason, actor)
    ip = ""
    if block_ip:
        row = con.run("""select last_ip from kryex.devices where user_id = cast(:u as uuid) and last_ip <> ''
                          order by last_seen_at desc nulls last limit 1""", u=user_id)
        ip = row[0][0] if row else ""
        _add_block(con, "ip", ip, reason, actor)
    banned = _sb_ban(user_id, True)
    invalidate()
    _audit(con, actor, "platform.account.blocked", p, {"ip": ip, "sign_in_banned": banned, "reason": reason[:300]})
    return {**out, "blocked_email": p["email"], "blocked_ip": ip, "sign_in_banned": banned}


def unblock(con, user_id: str, actor: str) -> dict:
    p = _person(con, user_id)
    con.run("delete from kryex.blocked_identities where kind = 'email' and lower(value) = :e", e=p["email"])
    ips = [r[0] for r in con.run("select last_ip from kryex.devices where user_id = cast(:u as uuid) and last_ip <> ''", u=user_id)]
    if ips:
        con.run("delete from kryex.blocked_identities where kind = 'ip' and lower(value) = any(:ips)", ips=[i.lower() for i in ips])
    unbanned = _sb_ban(user_id, False)
    invalidate()
    _audit(con, actor, "platform.account.unblocked", p, {"sign_in_unbanned": unbanned})
    return {"ok": True, "sign_in_unbanned": unbanned,
            "note": "Still suspended: use Reactivate to let them use Kryex again."}


def delete_account(con, user_id: str, actor: str, confirm_email: str, also_block: bool = False, reason: str = "") -> dict:
    from . import connectors
    p = _person(con, user_id)
    _refuse_admins(con, p)
    if (confirm_email or "").strip().lower() != p["email"]:
        raise HTTPException(422, "Type the person's email exactly to confirm a permanent delete.")
    conns = connectors.revoke_all_connections(con, user_id, "admin", actor, "account deleted") if p["has_profile"] else 0
    if also_block:
        _add_block(con, "email", p["email"], reason or "deleted and blocked", actor)
    # Rows not covered by the profiles cascade.
    con.run("delete from kryex.grants where principal_kind = 'user' and principal_id = cast(:u as uuid)", u=user_id)
    con.run("delete from kryex.role_bindings where principal_id = cast(:u as uuid)", u=user_id)
    con.run("update kryex.feedback set user_id = null, email = '' where user_id = cast(:u as uuid)", u=user_id)
    con.run("delete from kryex.profiles where user_id = cast(:u as uuid)", u=user_id)    # cascades the rest
    _audit(con, actor, "platform.account.deleted", p, {"connectors": conns, "blocked": bool(also_block), "reason": reason[:300]})
    ok, err = _sb_delete(user_id)
    invalidate()
    return {"ok": True, "kryex_data_deleted": True, "sign_in_account_deleted": ok,
            "sign_in_error": err, "connectors_revoked": conns, "blocked": bool(also_block)}


def list_blocks(con) -> list:
    return [{"id": int(r[0]), "kind": r[1], "value": r[2], "reason": r[3], "created_by": r[4],
             "created_at": r[5].isoformat(), "expires_at": r[6].isoformat() if r[6] else None} for r in con.run(
        """select id, kind, value, reason, created_by, created_at, expires_at from kryex.blocked_identities
            where expires_at is null or expires_at > now() order by created_at desc""")]


def add_block(con, kind: str, value: str, reason: str, actor: str) -> None:
    if kind not in ("email", "ip", "ip_all", "email_domain") or not (value or "").strip():
        raise HTTPException(422, "kind must be email, ip, ip_all or email_domain, with a value")
    if kind in ("ip", "ip_all"):
        from .web_client import is_egress
        if is_egress(value):
            raise HTTPException(422, "This is the shared address of every Kryex web user's cloud machine "
                                     "(app.kryexlabs.com), so blocking it would block all of them. Block the account "
                                     "instead, or the network its browser uses (its last IP in the device list).")
    if kind == "email_domain":
        value = value.strip().lower().lstrip("@.")
        if "." not in value or value in _MAJOR_MAIL_DOMAINS:
            raise HTTPException(422, "email_domain must be a real domain, and not a public mail provider like gmail.com")
    _add_block(con, kind, value, reason, actor)
    invalidate()


# Public mail providers: never blocked as a whole domain, and never judged by the per-domain new-account limit
# (app/free_access.py) -- thousands of unrelated people share them.
_MAJOR_MAIL_DOMAINS = frozenset({
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "yahoo.co.in",
    "ymail.com", "icloud.com", "me.com", "mac.com", "aol.com", "proton.me", "protonmail.com", "pm.me", "zoho.com",
    "zohomail.in", "gmx.com", "gmx.de", "mail.com", "yandex.com", "yandex.ru", "qq.com", "163.com", "126.com",
    "rediffmail.com", "fastmail.com", "tutanota.com", "hey.com"})


def is_major_mail_domain(domain: str) -> bool:
    return (domain or "").strip().lower() in _MAJOR_MAIL_DOMAINS


def block_network(con, ip: str, reason: str, actor: str, hours: float | None = None) -> bool:
    """Refuse every request from this IP (kind ip_all), for `hours` or until removed. True when newly added.
    Never blocks our own infrastructure (the load balancer / Google front ends, app/client_ip.py): that would lock out
    every user at once, which is what happened on 2026-11-01 when the auto-blocker blocked 34.107.225.42."""
    from .client_ip import is_trusted_proxy
    from .web_client import is_egress
    if is_trusted_proxy(ip):
        log.warning("refusing to block %s: it is Kryex's own load balancer / proxy", ip)
        return False
    if is_egress(ip):
        # Every Kryex web user's cloud machine shares this address (app/web_client.py): never one person to block.
        log.warning("refusing to block %s: it is the Kryex web machines' shared address", ip)
        return False
    rows = con.run("""insert into kryex.blocked_identities (kind, value, reason, created_by, expires_at)
                      values ('ip_all', :v, :r, :by, case when cast(:h as float8) is null then null
                                                          else now() + make_interval(secs => cast(:h as float8) * 3600) end)
                      on conflict (kind, lower(value)) do update
                         set expires_at = case when kryex.blocked_identities.expires_at is null then null
                                               else excluded.expires_at end,
                             reason = case when kryex.blocked_identities.expires_at is not null and kryex.blocked_identities.expires_at <= now()
                                           then excluded.reason else kryex.blocked_identities.reason end
                      returning (xmax = 0)""", v=ip.strip().lower(), r=reason[:300], by=actor, h=hours)
    invalidate()
    return bool(rows and rows[0][0])


def remove_block(con, block_id: int) -> bool:
    rows = con.run("delete from kryex.blocked_identities where id = :i returning id", i=block_id)
    invalidate()
    return bool(rows)
