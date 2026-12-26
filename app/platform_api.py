"""Platform-admin console: Kryex Labs' own internal surface for deciding
who gets to exist as a tenant at all.

Separate concern from admin_api.py (a console admin scoped to ONE org) and
org_api.py (that org's own connections/grants/structure) -- this is the one
layer above both: creating a brand-new org and handing its first admin the
keys. Mounted under /platform/*, gated by its own dependency
(platform_admin_auth), never admin_auth -- a real console admin for org A
must NOT be able to reach this just because they have a valid admin
session; platform access is a strictly smaller, separate set of people.
"""
import hmac
import os

import requests
from fastapi import APIRouter, Depends, Header, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel

from .admin_api import _find_or_invite_supabase_user, _send_invite_email
from .main import db, verify_supabase_bearer, SUPABASE_URL, ANON_KEY
from . import policy, tenancy, crypto_vault, oauth_broker

router = APIRouter(prefix="/platform")

PLATFORM_ADMIN_TOKEN = os.environ.get("PLATFORM_ADMIN_TOKEN", "")


def platform_admin_auth(x_platform_token: str = Header(None),
                        authorization: str = Header(None)) -> dict:
    """Same two-credential shape as admin_api.py's admin_auth (a legacy
    break-glass token, or a real per-person Bearer session) -- but checked
    against kryex.platform_admins, a completely separate table from
    kryex.admins. A valid console-admin session for some org is NOT
    sufficient here; this table is deliberately small (today: just the
    founder, bootstrapped via scripts/bootstrap_platform_admin.py)."""
    if x_platform_token and PLATFORM_ADMIN_TOKEN and hmac.compare_digest(x_platform_token.encode(), PLATFORM_ADMIN_TOKEN.encode()):
        return {"email": "platform", "user_id": None, "source": "token"}
    if authorization and authorization.startswith("Bearer "):
        ident = verify_supabase_bearer(authorization[7:])
        with db() as con:
            rows = con.run(
                """select status from kryex.platform_admins
                    where user_id = cast(:u as uuid) and status <> 'revoked'""",
                u=ident["user_id"])
            if rows:
                from . import console_auth
                console_auth.console_gate(con, ident["user_id"], ident["email"], ident.get("session_id", ""))
        if not rows:
            raise HTTPException(403, "This account is not a platform admin")
        return {"email": ident["email"], "user_id": ident["user_id"], "source": "session",
                "session_id": ident.get("session_id", "")}
    raise HTTPException(401, "Bad platform-admin credentials")


class PlatformSessionBody(BaseModel):
    email: str
    password: str


@router.post("/session")
def platform_session(body: PlatformSessionBody):
    """Password login for a platform admin -- deliberately separate from
    admin_api.py's /admin/session, which only ever succeeds for a real
    kryex.admins row (a console admin scoped to one org). A platform admin
    like the founder is explicitly NOT required to also be a console admin
    of any particular org (see platform_api.py's own module docstring), so
    reusing /admin/session's check would either wrongly reject them or
    require giving them a kryex.admins row they don't actually need just
    to log in -- conflating two separate authority levels for convenience.

    Same token shape as /admin/session's response (access_token,
    refresh_token, expires_in, email) so kryex-admin's existing session
    storage handles it identically -- org_id is simply absent, since a
    platform admin isn't scoped to one. The frontend login page tries
    /admin/session first and falls back to this only on a 403 (a real
    Supabase account that isn't a console admin), never retrying on a
    genuine 401 (wrong password)."""
    r = requests.post(
        f"{SUPABASE_URL}/auth/v1/token", params={"grant_type": "password"},
        headers={"apikey": ANON_KEY},
        json={"email": body.email.strip().lower(), "password": body.password},
        timeout=10)
    if r.status_code != 200:
        raise HTTPException(401, "Invalid email or password")
    tok = r.json()
    from . import console_auth
    ident0 = verify_supabase_bearer(tok["access_token"])
    with db() as con:
        if not con.run("""select 1 from kryex.platform_admins where user_id = cast(:u as uuid)
                           and status <> 'revoked'""", u=ident0["user_id"]):
            raise HTTPException(403, "This account is not a platform admin")
        if console_auth.mfa_enabled(con, ident0["user_id"]):
            ticket = console_auth.start_mfa_ticket(con, ident0["user_id"], tok, "platform")
            return {"ok": True, "mfa_required": True, "ticket": ticket}
        console_auth.register_session(con, ident0.get("session_id", ""), ident0["user_id"], "password")
    # Re-validates against kryex.platform_admins with the SAME dependency
    # every subsequent /platform/* request uses -- one place decides who
    # counts, not duplicated logic between login and enforcement.
    identity = platform_admin_auth(x_platform_token=None,
                                   authorization=f"Bearer {tok['access_token']}")
    return {"ok": True, "access_token": tok["access_token"],
            "refresh_token": tok.get("refresh_token", ""),
            "expires_in": tok.get("expires_in", 3600),
            "email": identity["email"]}


@router.get("/tenants", dependencies=[Depends(platform_admin_auth)])
def list_tenants():
    """Every org, with enough at a glance to know if it's actually set up:
    admin count (0 means an invite was sent but never completed), member
    count, when it was created."""
    with db() as con:
        rows = con.run(
            """select o.id, o.name, o.created_at,
                      (select count(*) from kryex.admins a
                        where a.org_id = o.id and a.status <> 'revoked')      as admins,
                      (select count(*) from kryex.profiles p
                        where p.org_id = o.id)                                as members,
                      (select count(*) from kryex.pending_org_invites i
                        where i.org_id = o.id)                                as pending
                 from kryex.orgs o
                order by o.created_at desc""")
    return {"tenants": [
        {"org_id": str(r[0]), "name": r[1], "created_at": str(r[2]),
         "admins": r[3], "members": r[4], "pending_invites": r[5]}
        for r in rows]}


@router.get("/signups", dependencies=[Depends(platform_admin_auth)])
def list_signups():
    """Every account across every org (Supabase auth.users), with what Kryex
    knows about each: devices, activity, org, stage. See app/signups.py."""
    from . import signups, signup_sources as _ss
    with db() as con:
        rows = signups.list_signups(con)
    # Where people came from and roughly where they are (migration 088): totals for the page's summary.
    return {"signups": rows, "sources": _ss.summary(rows), "generated_at": __import__("time").time()}


@router.get("/analytics", dependencies=[Depends(platform_admin_auth)])
def site_analytics_report(range: str = "24h", start: str = "", end: str = "", country: str = "", source: str = "",
                          page: str = "", kind: str = ""):
    """kryexlabs.com analytics for Kryex Labs staff (app/site_analytics.py, migration 089): visitors, sources,
    countries, pages, downloads, sign-ups and conversion for a range, with filters. Read-only."""
    from . import site_analytics as _sa
    import re as _re
    day = _re.compile(r"^\d{4}-\d{2}-\d{2}$")
    f = {"range": range if range in _sa.RANGES else "24h", "from": start if day.match(start or "") else "",
         "to": end if day.match(end or "") else "", "country": country[:2], "source": source[:40], "page": page[:100],
         "kind": kind}
    with db() as con:
        return {**_sa.report(con, f), "filters": f, "generated_at": __import__("time").time()}


@router.get("/analytics/live", dependencies=[Depends(platform_admin_auth)])
def site_analytics_live():
    """Who's on kryexlabs.com right now (last 5 minutes). Read-only."""
    from . import site_analytics as _sa
    with db() as con:
        return {**_sa.live(con), "generated_at": __import__("time").time()}


@router.get("/clients/people", dependencies=[Depends(platform_admin_auth)])
def client_people():
    """Desktop | Web for Kryex Labs staff (app/client_filter.py): which app every person uses, across every org, and
    how many Chat and Code sessions their web machine lists. Read-only."""
    from . import client_filter as _cf
    with db() as con:
        return {"people": _cf.people(con), **_cf.info(con)}


@router.get("/signups/{user_id}", dependencies=[Depends(platform_admin_auth)])
def signup_detail(user_id: str):
    from . import signups
    import uuid as _uuid
    try:
        _uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(404, "No such account")
    with db() as con:
        d = signups.signup_detail(con, user_id)
    if not d:
        raise HTTPException(404, "No such account")
    return d


# ── Account control (app/user_admin.py) ────────────────────────────────────
class EveryoneLimitsBody(BaseModel):
    limits: dict                       # {"opus": tokens, "sonnet": tokens, "haiku": tokens, "<model key>": tokens}
    hours: int = 24                    # every limit restores this long after a person's first use
    keep_extras: bool = False          # leave extra tokens staff already gave running until they end


class FreeCreditBody(BaseModel):
    daily_usd: float                   # dollars per person per window; 0 turns the free credit off
    hours: int = 24                    # 24 = the calendar day (starts again at midnight UTC); another length runs from
                                       # a person's first call in it
    models: list[str] = []             # Kryex's own model keys that draw from the credit (dollars, not tokens)


@router.get("/limits/free-credit", dependencies=[Depends(platform_admin_auth)])
def free_credit_get():
    """Kryex's free credit (app/free_credit.py): the amount, the window, which models draw from it, and the models
    staff can choose from."""
    from . import free_credit as _fc
    with db() as con:
        return {**_fc.settings(con), "available": _fc.kryex_models(con)}


@router.post("/limits/free-credit")
def free_credit_set(body: FreeCreditBody, admin: dict = Depends(platform_admin_auth)):
    """Set the free credit. Takes effect on the next call (each instance re-reads it within seconds); audited."""
    from . import free_credit as _fc
    with db() as con:
        try:
            v = _fc.save(con, {"daily_usd": body.daily_usd, "hours": body.hours, "models": body.models},
                         (admin or {}).get("email", ""))
        except ValueError as e:
            raise HTTPException(422, str(e))
        return {**v, "available": _fc.kryex_models(con)}


@router.get("/limits/everyone", dependencies=[Depends(platform_admin_auth)])
def everyone_limits_get():
    """Kryex's own models: what everyone gets, and every exception to it (app/everyone_limits.py)."""
    from . import everyone_limits as _el
    with db() as con:
        return _el.snapshot(con)


@router.post("/limits/everyone")
def everyone_limits_set(body: EveryoneLimitsBody, admin: dict = Depends(platform_admin_auth)):
    """Same limits for everyone: set the numbers and remove every personal limit, running extra, partner plan and
    automatic top-up, in one transaction. Returns what changed and what was removed (also in the audit log)."""
    from . import everyone_limits as _el
    with db() as con:
        try:
            done = _el.apply(con, body.limits, body.hours, (admin or {}).get("email", ""), body.keep_extras)
        except ValueError as e:
            raise HTTPException(422, str(e))
        return {**done, "now": _el.snapshot(con)}


class AccountActionBody(BaseModel):
    reason: str = ""
    block_ip: bool = False           # block: also block the last IP they used
    confirm_email: str = ""          # delete: must equal the account's email
    also_block: bool = False         # delete: keep the email from signing up again
    notify: bool = True              # free-models-off: email the person why (and how to keep working)


def _account_target(user_id: str, admin: dict) -> str:
    import uuid as _uuid
    try:
        _uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(404, "No such account")
    if admin.get("user_id") and str(admin["user_id"]) == user_id:
        raise HTTPException(409, "You can't do this to your own account.")
    return user_id


@router.post("/accounts/{user_id}/{action}")
def account_action(user_id: str, action: str, body: AccountActionBody | None = None,
                   admin: dict = Depends(platform_admin_auth)):
    """suspend | reactivate | revoke-access | block | unblock | delete | free-models-off | free-models-on | reset-learned.
    The free-models pair switches only Kryex's free models (app/free_access.py): the account keeps working with the
    person's own model or key."""
    from . import user_admin
    b = body or AccountActionBody()
    uid = _account_target(user_id, admin)
    actor = admin.get("email") or "platform"
    with db() as con:
        if action == "suspend":
            return user_admin.set_suspended(con, uid, True, actor, b.reason)
        if action == "reactivate":
            return user_admin.set_suspended(con, uid, False, actor, b.reason)
        if action == "revoke-access":
            return user_admin.revoke_access(con, uid, actor, b.reason)
        if action == "block":
            return user_admin.block(con, uid, actor, b.reason, b.block_ip)
        if action == "unblock":
            return user_admin.unblock(con, uid, actor)
        if action == "delete":
            return user_admin.delete_account(con, uid, actor, b.confirm_email, b.also_block, b.reason)
        if action in ("free-models-off", "free-models-on"):
            from . import free_access
            off = action == "free-models-off"
            if not con.run("select 1 from kryex.profiles where user_id = cast(:u as uuid)", u=uid):
                raise HTTPException(409, "This account never signed in to Kryex Code, so there is nothing to switch.")
            st = free_access.set_off(con, uid, off, actor, reason="staff" if off else "", note=b.reason, manual=True,
                                     notify=b.notify)
            return {"ok": True, "free_models": free_access.view(st)}
        if action == "reset-learned":
            # Clear what this person's Kryex Code has learned about models (app/client_repair.py) on its next sync.
            from . import client_repair
            if not con.run("select 1 from kryex.profiles where user_id = cast(:u as uuid)", u=uid):
                raise HTTPException(409, "This account never signed in to Kryex Code, so there is nothing to reset.")
            return {"ok": True, "stamp": client_repair.reset_user(con, uid, actor, b.reason)}
    raise HTTPException(404, "Unknown action")


@router.post("/reset-learned-all")
def reset_learned_all(body: AccountActionBody | None = None, admin: dict = Depends(platform_admin_auth)):
    """Clear what EVERY Kryex Code has learned about models, on its next sync (after fixing a bug that taught apps
    something wrong). Only learned notes; never keys, sessions or settings."""
    from . import client_repair
    with db() as con:
        return {"ok": True, **client_repair.reset_all(con, admin.get("email") or "platform", (body or AccountActionBody()).reason)}


@router.get("/free-guard", dependencies=[Depends(platform_admin_auth)])
def free_guard_status():
    """The free plan's safety (app/free_guard.py): limits, today's spend and circuit level, accounts paused now."""
    from . import free_guard
    with db() as con:
        return free_guard.status(con)


@router.put("/free-guard")
def free_guard_save(body: dict, admin: dict = Depends(platform_admin_auth)):
    from . import free_guard
    with db() as con:
        free_guard.save_settings(con, body or {}, admin.get("email") or "platform")
        return free_guard.status(con)


class BlockBody(BaseModel):
    kind: str                         # email | ip (free models only) | ip_all (every request refused)
    value: str
    reason: str = ""


@router.get("/blocks", dependencies=[Depends(platform_admin_auth)])
def list_blocks():
    from . import user_admin
    with db() as con:
        return {"blocks": user_admin.list_blocks(con)}


@router.post("/blocks")
def add_block(body: BlockBody, admin: dict = Depends(platform_admin_auth)):
    from . import user_admin
    actor = admin.get("email") or "platform"
    with db() as con:
        user_admin.add_block(con, body.kind, body.value, body.reason, actor)
        policy.audit_event(con, "admin", actor, "platform.block.added",
                           {"kind": body.kind, "value": body.value.strip().lower(), "reason": body.reason[:300]},
                           org_id=policy.DEFAULT_ORG)
    return {"ok": True}


@router.delete("/blocks/{block_id}")
def remove_block(block_id: int, admin: dict = Depends(platform_admin_auth)):
    from . import user_admin
    actor = admin.get("email") or "platform"
    with db() as con:
        ok = user_admin.remove_block(con, block_id)
        if ok:
            policy.audit_event(con, "admin", actor, "platform.block.removed", {"id": block_id},
                               org_id=policy.DEFAULT_ORG)
    if not ok:
        raise HTTPException(404, "No such block")
    return {"ok": True}


def _report_filters(frm, to, hours, org, user, model, provider, status, client="", surface=""):
    from . import usage_report, client_filter
    if org and not _is_uuid(org):
        raise HTTPException(400, "org must be an organization id")
    fl = usage_report.parse_filters(frm, to, hours, org, user, model, provider, status, client, surface)
    if fl["client"]:
        with db() as con:
            fl["client_col"] = client_filter.has_column(con, "gateway_usage", "client")
    return fl


def _is_uuid(v: str) -> bool:
    import uuid as _u
    try:
        _u.UUID(str(v))
        return True
    except ValueError:
        return False


def _filters_echo(fl: dict) -> dict:
    return {k: fl[k] for k in ("from", "to", "hours", "clamped", "org", "user", "model", "provider", "status",
                               "client", "surface")}


@router.get("/model-health", dependencies=[Depends(platform_admin_auth)])
def model_health_overview(hours: int | None = None, frm: str | None = Query(None, alias="from"), to: str | None = None,
                          org: str = "", user: str = "", model: str = "", provider: str = "", status: str = "", client: str = "", surface: str = ""):
    """Every model's calls, failures, response time and prompt-cache reads/writes under the filters,
    a per-day trend, the filter options, plus open and recently resolved model incidents
    (app/usage_report.py, app/model_health.py). Without from/to/hours: the last 7 UTC days."""
    from . import model_health, usage_report
    fl = _report_filters(frm, to, hours, org, user, model, provider, status, client, surface)
    with db() as con:
        inc = model_health.overview(con, 1)
        rep = usage_report.model_health(con, fl)
        opts = usage_report.options(con)
    if fl["model"]:
        inc["open"] = [i for i in inc["open"] if i["model"] == fl["model"]]
        inc["recent"] = [i for i in inc["recent"] if i["model"] == fl["model"]]
    return {"filters": _filters_echo(fl), "models": rep["models"], "series": rep["series"],
            "open": inc["open"], "recent": inc["recent"], "options": opts}


@router.get("/model-health/breakdown", dependencies=[Depends(platform_admin_auth)])
def model_health_breakdown(model: str, hours: int | None = None, frm: str | None = Query(None, alias="from"),
                           to: str | None = None, org: str = "", user: str = "", provider: str = "", status: str = "", client: str = "", surface: str = ""):
    """One model, under the same filters: the orgs and people behind its calls and failures."""
    from . import usage_report
    fl = _report_filters(frm, to, hours, org, user, model, provider, status, client, surface)
    with db() as con:
        return usage_report.model_breakdown(con, fl, model)


@router.get("/model-health/export", dependencies=[Depends(platform_admin_auth)])
def model_health_export(hours: int | None = None, frm: str | None = Query(None, alias="from"), to: str | None = None,
                        org: str = "", user: str = "", model: str = "", provider: str = "", status: str = "", client: str = "", surface: str = ""):
    from . import usage_report
    fl = _report_filters(frm, to, hours, org, user, model, provider, status, client, surface)
    with db() as con:
        body = usage_report.model_health_csv(con, fl)
    return Response(body, media_type="text/csv; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="kryex-model-health-{fl["from"]}-to-{fl["to"]}.csv"'})


@router.get("/spend", dependencies=[Depends(platform_admin_auth)])
def spend_overview(hours: int | None = None, frm: str | None = Query(None, alias="from"), to: str | None = None,
                   org: str = "", user: str = "", model: str = "", provider: str = "", status: str = "", client: str = "", surface: str = "",
                   payer: str = "kryex"):
    """Real money, only as providers report it: OpenRouter's own charge on each response, and Anthropic's
    bill from its cost API split over the calls at the rate Anthropic charged (its bill / its token count).
    payer: kryex (default) | org (orgs' own keys) | "" (both). Nothing is estimated (app/usage_report.py)."""
    from . import usage_report
    fl = _report_filters(frm, to, hours, org, user, model, provider, status, client, surface)
    with db() as con:
        rep = usage_report.spend(con, fl, payer)
        opts = usage_report.options(con)
    return {"filters": _filters_echo(fl), **rep, "options": opts}


@router.get("/spend/export", dependencies=[Depends(platform_admin_auth)])
def spend_export(hours: int | None = None, frm: str | None = Query(None, alias="from"), to: str | None = None,
                 org: str = "", user: str = "", model: str = "", provider: str = "", status: str = "", client: str = "", surface: str = "",
                 payer: str = "kryex"):
    from . import usage_report
    fl = _report_filters(frm, to, hours, org, user, model, provider, status, client, surface)
    with db() as con:
        body = usage_report.spend_csv(con, fl, payer)
    return Response(body, media_type="text/csv; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="kryex-spend-{fl["from"]}-to-{fl["to"]}.csv"'})


@router.post("/spend/sync")
def spend_sync(admin: dict = Depends(platform_admin_auth)):
    """Pull the providers' bills now (Anthropic's cost report) instead of waiting for the hourly job."""
    from . import provider_costs
    if not provider_costs.anthropic_configured():
        raise HTTPException(409, "No billing API is connected. Add an Anthropic Admin API key as ANTHROPIC_ADMIN_KEY.")
    with db() as con:
        res = provider_costs.sync_anthropic(con)
    if res.get("error"):
        raise HTTPException(502, res["error"])
    return {"ok": True, "result": res}


@router.post("/model-health/{incident_id}/resolve")
def model_health_resolve(incident_id: int, admin: dict = Depends(platform_admin_auth)):
    from . import model_health
    with db() as con:
        ok = model_health.resolve(con, incident_id, by=admin.get("email") or "platform")
        if ok:
            policy.audit_event(con, "admin", admin.get("email") or "platform", "platform.model_incident.resolved",
                               {"incident_id": incident_id}, org_id=policy.DEFAULT_ORG)
    if not ok:
        raise HTTPException(404, "No open incident with that id")
    return {"ok": True}


class OnboardTenantBody(BaseModel):
    org_name: str
    admin_email: str


@router.post("/tenants", dependencies=[Depends(platform_admin_auth)])
def onboard_tenant(body: OnboardTenantBody, request_admin: dict = Depends(platform_admin_auth)):
    """Create a new org and invite its first admin. That person becomes
    admin #0 the moment they complete signup (app/tenancy.py's
    join_org_as_admin, triggered from verify_supabase_user) -- there is no
    separate 'accept' step beyond the invite link itself, same pattern as
    every other invite flow in this codebase.

    request_admin re-resolves the caller's identity a second time (rather
    than reusing the router-level Depends) so this endpoint has the
    inviter's real user_id available for pending_org_invites.invited_by,
    which is NOT NULL -- the legacy break-glass token has no real
    user_id, so onboarding a tenant (unlike most break-glass actions)
    requires a real platform-admin session."""
    org_name = body.org_name.strip()
    email = body.admin_email.strip().lower()
    if not org_name:
        raise HTTPException(422, "org_name required")
    if not email or "@" not in email:
        raise HTTPException(422, "valid admin_email required")
    inviter_id = request_admin.get("user_id")
    if not inviter_id:
        raise HTTPException(400, "sign in with your own platform-admin account to onboard a tenant")

    with db() as con:
        # Multi-org admins are real, not a hypothetical (see
        # admin_api.py's _verify_admin_bearer docstring) -- a contractor
        # working with two design partners, or the same person testing
        # more than one tenant, is a normal case, not something to block.
        # This USED to reject any email that already had a kryex.profiles
        # row at all, which made it impossible to onboard someone as a
        # second org's admin if they'd ever signed up anywhere before.
        # Safe now that tenancy.join_org_as_admin no longer overwrites an
        # existing profile's org_id as a side effect of a second admin
        # invite -- only kryex.admins gains the new membership.
        org_id = tenancy.create_org(con, org_name)

        # LIVE GAP closed: this used to always call _issue_invite_link
        # directly, which generates a Supabase "invite" action_link --
        # Supabase itself REJECTS that for an account that already fully
        # exists and has a real password (confirmed live: 422
        # "email_exists"), exactly the case a multi-org admin invite now
        # legitimately hits. _find_or_invite_supabase_user already solves
        # this correctly for admin_api.py's own invite_admin (same
        # underlying problem, same fix, not duplicated): "linked" means a
        # real usable account already exists -- no link to send, no email
        # needed, they already know how to sign in. "invited" means a
        # fresh link genuinely is needed, same as before.
        _, method, invite_link = _find_or_invite_supabase_user(email)
        if method == "invited":
            _send_invite_email(email, invite_link, "Kryex Labs", kind="tenant_admin")

        con.run(
            """insert into kryex.pending_org_invites (email, org_id, invited_by, role)
               values (:e, cast(:o as uuid), cast(:by as uuid), 'admin')
               on conflict (email) do update
                   set org_id = excluded.org_id, invited_by = excluded.invited_by,
                       role = excluded.role, created_at = now()""",
            e=email, o=org_id, by=inviter_id)
        policy.audit_event(con, "admin", "platform", "tenant.onboarded",
                           {"org_id": org_id, "org_name": org_name,
                            "admin_email": email, "method": method},
                           org_id=org_id)
    return {"ok": True, "org_id": org_id, "org_name": org_name,
            "admin_email": email, "method": method}


# ── Kryex's own OAuth app registrations ("kryex_identity" mode for MCP
# connection OAuth) -- platform-admin-only, deliberately separate from any
# org's own console admin (see oauth_broker.py / migration 030's own
# comments for why this lives here instead of in an env var: at the scale
# this feature targets, a human editing Railway env vars per provider does
# not scale). Secrets never round-trip back to the browser once saved --
# every read is masked, same convention admin_api.py's model API keys
# already use.
@router.get("/oauth-apps", dependencies=[Depends(platform_admin_auth)])
def list_platform_oauth_apps():
    with db() as con:
        rows = con.run(
            """select provider, client_id, scopes, created_by, created_at, updated_at
               from kryex.oauth_platform_apps order by provider""")
    configured = {r[0]: {"provider": r[0], "client_id": r[1], "scopes": r[2],
                          "created_by": r[3], "created_at": str(r[4]), "updated_at": str(r[5])}
                  for r in rows}
    def _signin(key):
        c = oauth_broker.signin_app_creds(key)
        return {"provider": key, "client_id": c[0], "source": "signin_app",
                "note": "Uses the Kryex sign-in app (Secret Manager); nothing to paste here."} if c else None
    return {"apps": [
        {"id": key, "label": p["label"], "configured": key in configured or bool(_signin(key)),
         **(configured.get(key) or _signin(key) or {})}
        for key, p in oauth_broker.OAUTH_PROVIDERS.items()
    ]}


class PlatformOAuthAppBody(BaseModel):
    provider: str
    client_id: str
    client_secret: str
    scopes: str = ""


@router.post("/oauth-apps", dependencies=[Depends(platform_admin_auth)])
def upsert_platform_oauth_app(body: PlatformOAuthAppBody, admin: dict = Depends(platform_admin_auth)):
    if body.provider not in oauth_broker.OAUTH_PROVIDERS:
        raise HTTPException(400, f"unknown provider '{body.provider}'")
    if not body.client_id or not body.client_secret:
        raise HTTPException(400, "client_id and client_secret are both required")
    with db() as con:
        enc_blob, wrap_key_id = crypto_vault.encrypt_secret(con, oauth_broker.PLATFORM_ORG_ID, {"value": body.client_secret})
        con.run(
            """insert into kryex.oauth_platform_apps
                   (provider, client_id, client_secret_enc, client_secret_wrap_key_id, scopes, created_by)
               values (:p, :cid, :b, :w, :s, :by)
               on conflict (provider) do update set
                   client_id = excluded.client_id, client_secret_enc = excluded.client_secret_enc,
                   client_secret_wrap_key_id = excluded.client_secret_wrap_key_id,
                   scopes = excluded.scopes, updated_at = now()""",
            p=body.provider, cid=body.client_id, b=enc_blob, w=wrap_key_id,
            s=body.scopes, by=admin["email"])
        policy.audit_event(con, "admin", admin["email"], "platform.oauth_app.upserted", {"provider": body.provider})
    return {"ok": True}


class PlatformOAuthAppDeleteBody(BaseModel):
    provider: str


@router.post("/oauth-apps/delete", dependencies=[Depends(platform_admin_auth)])
def delete_platform_oauth_app(body: PlatformOAuthAppDeleteBody, admin: dict = Depends(platform_admin_auth)):
    with db() as con:
        rows = con.run("delete from kryex.oauth_platform_apps where provider = :p returning provider", p=body.provider)
        if not rows:
            raise HTTPException(404, "no app registered for this provider")
        policy.audit_event(con, "admin", admin["email"], "platform.oauth_app.deleted", {"provider": body.provider})
    return {"ok": True}


# ── Design-partner groups (app/partner_groups.py, migration 071) ───────────
# A filter across the console (Users, Access & quotas, Usage, Insights, Sign-ups). Changes nothing about access.
class PartnerGroupBody(BaseModel):
    name: str
    email_domains: list[str] = []
    ips: list[str] = []
    auto_tier: str = ""              # "" | pro | enterprise -- a domain account gets this plan once
    note: str = ""
    quota: dict | None = None        # the partner's plan (migration 072); None = leave it as it is
    free_plan_exempt: bool | None = None


class PartnerMemberBody(BaseModel):
    email: str


def _partner_gid(con, gid: str) -> str:
    import uuid as _uuid
    try:
        _uuid.UUID(gid)
    except ValueError:
        raise HTTPException(404, "No such group")
    if not con.run("select 1 from kryex.partner_groups where id = cast(:g as uuid)", g=gid):
        raise HTTPException(404, "No such group")
    return gid


def _partner_body(body: PartnerGroupBody) -> dict:
    from . import partner_groups as pg
    name = (body.name or "").strip()[:80]
    if not name:
        raise HTTPException(422, "Give the group a name")
    if body.auto_tier not in ("", "pro", "enterprise"):
        raise HTTPException(422, "auto_tier must be empty, pro or enterprise")
    return {"name": name, "domains": pg.clean_domains(body.email_domains), "ips": pg.clean_ips(body.ips),
            "tier": body.auto_tier or None, "note": (body.note or "").strip()[:300],
            "plan": pg.clean_plan(body.quota) if body.quota is not None else None, "exempt": body.free_plan_exempt}


def _save_plan(con, gid: str, b: dict) -> None:
    """The plan and the free-plan exemption, when the request carries them (migration 072)."""
    import json as _json
    from . import partner_groups as pg
    if (b["plan"] is None and b["exempt"] is None) or not pg._plan_ready(con):
        return
    if b["plan"] is not None:
        con.run("update kryex.partner_groups set quota = cast(:q as jsonb), updated_at = now() where id = cast(:g as uuid)",
                q=_json.dumps(b["plan"]), g=gid)
    if b["exempt"] is not None:
        con.run("update kryex.partner_groups set free_plan_exempt = :x, updated_at = now() where id = cast(:g as uuid)",
                x=bool(b["exempt"]), g=gid)
    pg._MEMBER_CACHE.clear()


@router.get("/partner-groups", dependencies=[Depends(platform_admin_auth)])
def list_partner_groups():
    from . import partner_groups as pg
    with db() as con:
        pg.refresh_if_stale(con)         # someone who signed in a minute ago is already in
        return pg.payload(con)


@router.post("/partner-groups", dependencies=[Depends(platform_admin_auth)])
def create_partner_group(body: PartnerGroupBody, admin: dict = Depends(platform_admin_auth)):
    from . import partner_groups as pg
    b = _partner_body(body)
    with db() as con:
        slug = pg.slug_for(b["name"])
        if con.run("select 1 from kryex.partner_groups where slug = :s", s=slug):
            raise HTTPException(409, f"A group called {b['name']} already exists")
        r = con.run("""insert into kryex.partner_groups (slug, name, email_domains, ips, auto_tier, note, created_by)
                       values (:s, :n, cast(:d as text[]), cast(:i as text[]), :t, :note, :by) returning id::text""",
                    s=slug, n=b["name"], d=b["domains"], i=b["ips"], t=b["tier"], note=b["note"],
                    by=admin.get("email") or "platform")
        _save_plan(con, r[0][0], b)
        policy.audit_event(con, "admin", admin.get("email") or "platform", "platform.partner_group.created",
                           {"id": r[0][0], "name": b["name"], "email_domains": b["domains"], "auto_tier": b["tier"],
                            "plan": b["plan"], "free_plan_exempt": b["exempt"]})
        pg.refresh(con)
        return pg.payload(con)


@router.put("/partner-groups/{gid}", dependencies=[Depends(platform_admin_auth)])
def update_partner_group(gid: str, body: PartnerGroupBody, admin: dict = Depends(platform_admin_auth)):
    from . import partner_groups as pg
    b = _partner_body(body)
    with db() as con:
        _partner_gid(con, gid)
        con.run("""update kryex.partner_groups set name = :n, email_domains = cast(:d as text[]), ips = cast(:i as text[]),
                          auto_tier = :t, note = :note, updated_at = now() where id = cast(:g as uuid)""",
                g=gid, n=b["name"], d=b["domains"], i=b["ips"], t=b["tier"], note=b["note"])
        _save_plan(con, gid, b)
        policy.audit_event(con, "admin", admin.get("email") or "platform", "platform.partner_group.updated",
                           {"id": gid, "name": b["name"], "email_domains": b["domains"], "ips": b["ips"],
                            "auto_tier": b["tier"], "plan": b["plan"], "free_plan_exempt": b["exempt"]})
        pg.refresh(con)
        return pg.payload(con)


@router.delete("/partner-groups/{gid}", dependencies=[Depends(platform_admin_auth)])
def delete_partner_group(gid: str, admin: dict = Depends(platform_admin_auth)):
    """The grouping goes; plans it gave stay as they are."""
    from . import partner_groups as pg
    with db() as con:
        _partner_gid(con, gid)
        slug = con.run("select slug from kryex.partner_groups where id = cast(:g as uuid)", g=gid)[0][0]
        r = con.run("delete from kryex.partner_groups where id = cast(:g as uuid) returning name", g=gid)
        pg.end_plan(con, slug)                     # its per-person limits go; people fall back to the model defaults
        policy.audit_event(con, "admin", admin.get("email") or "platform", "platform.partner_group.deleted",
                           {"id": gid, "name": r[0][0] if r else ""})
        return pg.payload(con)


@router.post("/partner-groups/{gid}/members", dependencies=[Depends(platform_admin_auth)])
def add_partner_member(gid: str, body: PartnerMemberBody, admin: dict = Depends(platform_admin_auth)):
    from . import partner_groups as pg
    email = (body.email or "").strip().lower()
    with db() as con:
        _partner_gid(con, gid)
        u = con.run("select user_id::text from kryex.profiles where lower(email) = :e", e=email)
        if not u:
            raise HTTPException(404, "No Kryex account with that email")
        con.run("""insert into kryex.partner_group_members (group_id, user_id, how, added_by)
                   values (cast(:g as uuid), cast(:u as uuid), 'manual', :by)
                   on conflict (group_id, user_id) do update set excluded = false, excluded_by = null""",
                g=gid, u=u[0][0], by=admin.get("email") or "platform")
        policy.audit_event(con, "admin", admin.get("email") or "platform", "platform.partner_group.member_added",
                           {"group_id": gid, "user_id": u[0][0]})
        return pg.payload(con)


@router.post("/partner-groups/{gid}/members/{user_id}/{action}", dependencies=[Depends(platform_admin_auth)])
def set_partner_member(gid: str, user_id: str, action: str, admin: dict = Depends(platform_admin_auth)):
    """exclude: out of the group, and never re-added by the refresh. include: back in."""
    from . import partner_groups as pg
    if action not in ("exclude", "include"):
        raise HTTPException(404, "Unknown action")
    import uuid as _uuid
    try:
        _uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(404, "No such member")
    with db() as con:
        _partner_gid(con, gid)
        r = con.run("""update kryex.partner_group_members set excluded = :x, excluded_by = :by
                        where group_id = cast(:g as uuid) and user_id = cast(:u as uuid) returning 1""",
                    x=action == "exclude", by=(admin.get("email") or "platform") if action == "exclude" else None,
                    g=gid, u=user_id)
        if not r:
            raise HTTPException(404, "No such member")
        policy.audit_event(con, "admin", admin.get("email") or "platform", f"platform.partner_group.member_{action}d",
                           {"group_id": gid, "user_id": user_id})
        pg._MEMBER_CACHE.clear()
        pg.refresh(con)                            # their plan limits follow at once (added back, or removed)
        return pg.payload(con)


@router.post("/partner-groups/{gid}/apply-plan", dependencies=[Depends(platform_admin_auth)])
def apply_partner_plan(gid: str, admin: dict = Depends(platform_admin_auth)):
    """Every work account gets the plan's limits now, replacing limits set by hand, in a fresh window."""
    from . import partner_groups as pg
    with db() as con:
        _partner_gid(con, gid)
        res = pg.apply_plan_to_all(con, gid, admin.get("email") or "platform")
        out = pg.payload(con)
        out["applied"] = res
        return out
