"""
Admin API — powers the kryex-admin panel (Vercel).

Auth is now two paths into the SAME dependency (admin_auth), not one:
  1. X-Admin-Token header matching ADMIN_TOKEN — the original v1 mechanism.
     Kept working forever as a break-glass credential, never disabled; every
     admin action taken through it is attributed to the literal string
     "admin" (unchanged from before this file's Phase 2 update, since there
     is no real person behind a shared secret to attribute it to).
  2. Authorization: Bearer <supabase access token> for a real, individual
     admin — verified via main.py's verify_supabase_bearer (NOT
     verify_supabase_user, which upserts a kryex.profiles/engineer row as a
     side effect that an admin-only account should never get) and checked
     against kryex.admins (migration 010) for a non-revoked row. Actions
     taken this way are attributed to that person's real email.

Both paths return the SAME identity shape from admin_auth(); every gated
endpoint declares `admin: dict = Depends(admin_auth)` as a real parameter
and threads it explicitly into get_current_admin_email(admin) and
_caller_org(con, admin) — see the LIVE INCIDENT note above _caller_org for
why this is a required explicit parameter rather than a ContextVar read
(a ContextVar set inside admin_auth's own dependency call never propagated
to the endpoint body under FastAPI's real threadpool dispatch, which is
exactly what this file used before and is why it's gone now).

Upstream api_key material is NEVER returned — masked to last 4 chars.
"""
import json
import hmac
import logging
import os
from datetime import date, datetime, timedelta

import requests
from fastapi import APIRouter, Depends, HTTPException, Header
from pydantic import BaseModel

from .main import db, current_tier, QUOTA_CLASSES, SUPABASE_URL, ANON_KEY, verify_supabase_bearer
from . import model_config as mc
from . import quota as quota_mod
from . import notify
from . import policy as _model_policy
from . import crypto_vault as _vault

log = logging.getLogger("kryex.admin")

router = APIRouter(prefix="/admin")

ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")
# Present in .env, unused until this file. Supabase's service-role key is
# what lets the bootstrap/invite endpoint below create or look up accounts
# server-side — the anon key (used everywhere else) can't do that.
SUPABASE_SERVICE_KEY = os.environ.get("SUPABASE_SERVICE_KEY", "")

# LIVE INCIDENT, not a hypothetical -- read before reviving a ContextVar
# for this purpose again. This used to be a ContextVar: admin_auth() (a
# FastAPI dependency) called .set(identity), and get_current_admin_email/
# _caller_org below called .get() to read it back inside the ENDPOINT
# body. That silently never worked for real HTTP traffic: FastAPI/Starlette
# dispatches a sync dependency and the sync endpoint body as SEPARATE calls
# to anyio.to_thread.run_sync, each of which runs inside its own COPIED
# context (contextvars.copy_context()) -- a `.set()` made inside one
# copy is invisible to a later, independently-copied context, even within
# the same request. Confirmed live: a real HTTP request from a real HDFC
# admin resolved to DEFAULT_ORG on every single call, because
# _current_admin.get() inside the endpoint body always saw the ContextVar's
# untouched default (None), never admin_auth's mutation. This was true for
# EVERY endpoint in this file and org_api.py that relied on it -- meaning
# org-scoping never actually worked for real production traffic despite
# passing every local test (those call functions directly, in one
# unbroken Python call stack, which never exercises FastAPI's dispatch at
# all and so never hit this).
#
# Fixed by threading the resolved identity explicitly: every gated
# endpoint now declares `admin: dict = Depends(admin_auth)` as a real
# parameter (not `dependencies=[Depends(admin_auth)]`), and passes it
# explicitly into these two functions. A dependency's RETURN VALUE is
# passed as a normal function argument across that same threadpool
# boundary -- ordinary Python argument passing, not a ContextVar -- so
# this is not subject to the same failure. The ContextVar itself is
# deliberately removed, not just unused, so nobody reaches for it again.


def get_current_admin_email(admin: dict | None) -> str:
    """What policy.audit_event() uses when its caller omits an explicit
    actor. `admin` is the identity returned by the CALLING endpoint's own
    Depends(admin_auth) -- see the LIVE INCIDENT note above for why this
    must be passed explicitly rather than read back from a ContextVar.
    Defaults to "unknown" when no identity is available, never silently to
    "admin" -- a gap here should be visible in the audit log, not quietly
    mis-attributed."""
    return admin["email"] if admin else "unknown"


def _caller_org(con, admin: dict | None) -> str:
    """The org every admin-gated endpoint scopes itself to — resolved from
    the CALLING admin's own identity, never from a client-supplied org_id.
    `admin` is the identity returned by the CALLING endpoint's own
    Depends(admin_auth) -- see the LIVE INCIDENT note above this function's
    sibling, get_current_admin_email, for why this is a required explicit
    parameter rather than a ContextVar read.

    LIVE GAP closed by this function, found while designing multi-tenant
    isolation: before this existed, most endpoints in this file and
    org_api.py resolved their org as `org_id or _default_org(con)` --
    trusting a client-controllable value first. With exactly one org in
    existence that was invisible; the moment a second org exists, any admin
    could pass a different org_id and see or act on another tenant's data.
    That's the same class of bug this whole session has been closing
    everywhere else (device policy, tool policy, admin invite lookups) --
    trusting the caller for something only the server should decide.

    A real per-admin session (_verify_admin_bearer's Bearer-token path)
    already resolved and verified this person's org_id server-side, against
    kryex.admins, at login -- that's the only trustworthy source. The
    legacy break-glass token has no real per-admin identity at all (see
    admin_auth's own docstring) and is explicitly org-agnostic by design,
    so it alone still falls back to _default_org() -- a shared secret with
    no identity behind it cannot be scoped any more precisely than that,
    which is exactly why every admin action taken through it is also
    attributed to the literal "admin" rather than a real person."""
    org = admin["org_id"] if admin and admin.get("org_id") else _default_org(con)
    # Audit events written later in this same endpoint body belong to this
    # org (policy.set_audit_org explains why this one is safe).
    _model_policy.set_audit_org(org)
    return org


# Every profiles-backed query in this file scopes through this ONE fragment.
#
# LIVE INCIDENT, not a hypothetical -- read before writing another
# profiles query without it. _caller_org above fixed which org an endpoint
# ACTS on, and org_api.py's queries were all scoped in the same pass. The
# model-gateway half of THIS file was not: users(), usage_summary(),
# list_devices(), access_requests(), coupons() and every per-user quota /
# entitlement / access mutation queried kryex.profiles with no org filter
# whatsoever. A freshly onboarded tenant admin (HDFC) signed in, landed
# correctly in their own org -- and the dashboard still showed the other
# tenant's 9 users, their token totals, and their recent activity by
# email, because none of these queries had ever needed an org filter when
# exactly one org existed.
#
# profiles.org_id is nullable and deliberately not backfilled (see
# migration 012 / MULTI-TENANT-ISOLATION.md): a NULL row is, by the same
# read-time convention used everywhere else in this codebase, treated as
# belonging to DEFAULT_ORG. Once every profile carries a real org_id the
# second half of this predicate becomes dead weight, not wrong.
_ORG_SCOPE = ("(p.org_id = cast(:org as uuid) or (p.org_id is null "
              "and cast(:org as uuid) = cast(:default_org as uuid)))")


def _org_args(oid: str) -> dict:
    """Bind params _ORG_SCOPE needs. Separate from the SQL so a caller
    can't accidentally supply one without the other."""
    from . import policy as _policy
    return {"org": oid, "default_org": _policy.DEFAULT_ORG}


def _assert_user_in_org(con, user_id: str, oid: str) -> None:
    """Gate every per-user mutation on the target actually being one of the
    caller's own people. Raises the SAME 404 a genuinely nonexistent user
    raises -- an admin in org A must not be able to tell the difference
    between 'no such user' and 'that user belongs to org B', since that
    distinction is itself a cross-tenant disclosure."""
    rows = con.run(
        f"select 1 from kryex.profiles p where p.user_id = cast(:u as uuid) and {_ORG_SCOPE}",
        u=user_id, **_org_args(oid))
    if not rows:
        raise HTTPException(404, "user not found")


def _verify_admin_bearer(token: str, org_hint: str = "") -> dict:
    """The Bearer-token half of admin_auth: verify against Supabase (no
    profiles side effect), then require a live kryex.admins row for THIS
    person -- in ONE OF the orgs they actually administer. A valid
    Supabase session alone is not enough — plenty of real Supabase
    accounts (every engineer) are not console admins.

    Multi-org admins, real not hypothetical: migration 010's own design
    note says a person administering more than one org (an MSP, an agency,
    a contractor working with two design partners) is real and meant to be
    cheap to support -- (user_id, org_id) is the uniqueness key on
    kryex.admins, not user_id alone. What was never actually built is any
    way to ACT AS a specific one of those orgs: this used to silently pick
    whichever org row was earliest (`order by created_at limit 1`), with
    no way for such a person to ever reach their other org through this
    console at all.

    `org_hint`, when given, is the caller's OWN prior choice (persisted
    client-side after login, resent on every request -- see
    admin_auth/get_current_admin_email's callers) -- it is NEVER trusted
    on its own; it only selects among rows this SAME Supabase-verified
    identity already owns in kryex.admins, looked up fresh right here. A
    hint that doesn't match any of this person's own orgs is rejected
    outright (403), not silently substituted -- that shape (a value that
    doesn't apply to you) is exactly what a probing attempt would look
    like, and the honest response is to refuse it, not guess.

    No hint, exactly one org: unchanged, silent, zero-friction -- true for
    every admin as of today. No hint, more than one org: still resolves
    (the earliest, as before) rather than hard-failing, so an
    already-authenticated multi-org admin who hasn't picked yet keeps
    working; the LOGIN response is what actually offers the choice (see
    admin_session below) -- this fallback is a safety net, not the UX.

    LIVE INCIDENT, not a hypothetical -- read before touching this again.
    The platform-admin tenant-onboarding flow (app/platform_api.py's
    onboard_tenant) creates a NEW org with no admin yet, and a
    kryex.pending_org_invites row (role='admin') pointing at it -- the
    kryex.admins row itself only gets created once that person actually
    completes their invite, via app/tenancy.py's join_org_as_admin. That
    function was originally wired ONLY into verify_supabase_user
    (app/main.py), which is the DESKTOP app's signup path -- it is never
    called by kryex-admin's own web login at all. The result: a genuinely
    fresh tenant admin who clicked their real invite link, set a real
    password, and signed into kryex-admin hit a bare 403 here, because no
    kryex.admins row existed yet and nothing on THIS path ever created one.
    Fixed by checking for exactly that pending invite before giving up --
    mirrors verify_supabase_user's own resolution, just reachable from the
    console login path too, not duplicated logic (both end up calling the
    same tenancy.join_org_as_admin)."""
    ident = verify_supabase_bearer(token)
    with db() as con:
        rows = con.run(
            """select org_id, status from kryex.admins
                where user_id = cast(:u as uuid) and status <> 'revoked'
                order by created_at""",
            u=ident["user_id"])
        # Checked unconditionally, not just when `rows` is empty: an
        # ALREADY-admin-somewhere-else account can genuinely be invited as
        # a SECOND org's admin (see tenancy.join_org_as_admin's own
        # docstring) -- the old `if not rows:` guard here meant that
        # invite would sit in kryex.pending_org_invites forever, since an
        # existing admin's login always found rows non-empty and never
        # looked for it. The extra `not in by_org` check below stops this
        # from re-running join_org_as_admin every single login once the
        # invite has already been consumed.
        by_org_ids = {str(r[0]) for r in rows}
        from . import tenancy
        invite = tenancy.pending_invite(con, ident["email"])
        if invite and not ident.get("email_confirmed", True):
            invite = None                  # only an account that proved it owns the invited address (2026-11-15 audit)
        if invite and invite["role"] == "admin" and invite["org_id"] not in by_org_ids:
            tenancy.join_org_as_admin(
                con, ident["user_id"], ident["email"],
                invite["org_id"], invite["invited_by"])
            rows = con.run(
                """select org_id, status from kryex.admins
                    where user_id = cast(:u as uuid) and status <> 'revoked'
                    order by created_at""",
                u=ident["user_id"])
        if not rows:
            raise HTTPException(403, "This account is not a console admin")

        by_org = {str(r[0]): r[1] for r in rows}
        if org_hint:
            if org_hint not in by_org:
                raise HTTPException(403, "You are not an admin of that organization")
            org_id = org_hint
        else:
            org_id = str(rows[0][0])   # earliest -- the pre-multi-org default, unchanged
        status = by_org[org_id]
        if status == "invited":
            # First successful real login proves the invite was accepted --
            # this is the only place status transitions to 'active', so an
            # admin never has to separately "confirm" anything.
            con.run("""update kryex.admins set status = 'active'
                        where user_id = cast(:u as uuid) and org_id = cast(:o as uuid)""",
                   u=ident["user_id"], o=org_id)
        org_names = con.run(
            """select id, name from kryex.orgs where id = any(cast(:ids as uuid[]))""",
            ids=list(by_org.keys())) if len(by_org) > 1 else []
        # Two-step verification / "Require SSO for the console" -- enforced on
        # every request, keyed on how THIS session signed in (app/console_auth.py).
        from . import console_auth
        console_auth.console_gate(con, ident["user_id"], ident["email"],
                                  ident.get("session_id", ""), org_id)
    return {"email": ident["email"], "user_id": ident["user_id"],
            "org_id": org_id, "source": "sso_or_password",
            "session_id": ident.get("session_id", ""),
            "available_orgs": [{"org_id": str(r[0]), "org_name": r[1]} for r in org_names]}


def admin_auth(x_admin_token: str = Header(None), authorization: str = Header(None),
               x_admin_org: str = Header(None)) -> dict:
    if x_admin_token and ADMIN_TOKEN and hmac.compare_digest(x_admin_token.encode(), ADMIN_TOKEN.encode()):
        identity = {"email": "admin", "user_id": None, "org_id": None, "source": "token"}
    elif authorization and authorization.startswith("Bearer "):
        identity = _verify_admin_bearer(authorization[7:], org_hint=x_admin_org or "")
    else:
        raise HTTPException(401, "Bad admin credentials")
    return identity


# ── Console admins ───────────────────────────────────────────────────────────
# Bootstrapping the very first real admin needs no separate script: the
# legacy X-Admin-Token already satisfies admin_auth above, so ops calls this
# same endpoint once, with that token, to seed admin #0. Every admin added
# after that can use either credential to add the next one.
class InviteAdminBody(BaseModel):
    email: str
    org_id: str = ""


def _supabase_admin_headers() -> dict:
    if not SUPABASE_SERVICE_KEY:
        raise HTTPException(500, "SUPABASE_SERVICE_KEY not configured")
    return {"apikey": SUPABASE_SERVICE_KEY,
            "Authorization": f"Bearer {SUPABASE_SERVICE_KEY}"}


KRYEX_ADMIN_URL = os.environ.get("KRYEX_ADMIN_URL", "https://kryex-admin.vercel.app")


def _find_or_invite_supabase_user(email: str) -> tuple[str, str, str]:
    """Returns (user_id, method, invite_link) for `email`, where method is
    "linked" (a REAL, already-usable account -- see LIVE INCIDENT #3 below
    for why this ONLY means "found in kryex.profiles," invite_link is "")
    or "invited" (a fresh invite link was issued, whether the underlying
    Supabase account is brand new or already existed; invite_link is a
    real, immediately usable URL).

    LIVE INCIDENT #1, not a hypothetical -- read before touching this again.
    An earlier version asked Supabase's admin "list users" endpoint with
    `params={"email": email}` and trusted `users[0]["id"]`. That query param
    does NOT filter server-side (confirmed live: two different invited
    emails both resolved to the SAME unrelated third account's id), so this
    was silently granting console-admin access to whatever account happened
    to be first in Supabase's unfiltered list -- a real privilege-escalation
    bug.

    LIVE INCIDENT #2, also not a hypothetical. `/auth/v1/invite` returned
    200 and `confirmation_sent_at` was genuinely set on the Supabase side --
    the API call itself was never the problem -- but the email never
    arrived. Supabase's own built-in/shared mailer (as opposed to a
    project's own configured SMTP) is well known to have a very low, easy
    to exhaust rate limit; there is no way to inspect or fix that from this
    codebase, it lives entirely in the Supabase project dashboard. Rather
    than depend on Supabase's mail delivery working at all, this calls
    `/auth/v1/admin/generate_link` instead of `/auth/v1/invite` -- it does
    the identical account-creation work, but hands back a real, immediately
    usable action_link synchronously in the API response.

    LIVE INCIDENT #3. An earlier version of THIS fix still called "linked"
    (implying "sign in with your existing password") on any EXACT email
    match found via Supabase's admin list, not just kryex.profiles matches.
    That's wrong for an account that exists ONLY because of a prior invite
    that was never completed (created via generate_link, no password ever
    set) -- telling that person to "sign in with your existing password"
    when they have none is the exact dead end this whole fix exists to
    close. kryex.profiles is only ever populated by a REAL successful
    Supabase verification (verify_supabase_user/verify_supabase_bearer), so
    it is the only trustworthy signal that a usable password exists. Any
    other case -- brand new, or a Supabase account stuck mid-invite --
    goes through _issue_invite_link uniformly, which handles both
    identically and correctly.
    """
    with db() as con:
        row = con.run("select user_id from kryex.profiles where lower(email) = :e",
                      e=email)
        if row:
            return str(row[0][0]), "linked", ""

    user_id, link = _issue_invite_link(email)
    return user_id, "invited", link


def _issue_invite_link(email: str) -> tuple[str, str]:
    """Ask Supabase for a fresh invite action_link for `email` -- works
    identically whether the account is brand new or already exists but has
    never completed setup (Supabase's generate_link handles both). This is
    ALSO what resend uses: calling it again for the same email issues a NEW
    one-time token, which supersedes whatever token the previous link was
    carrying -- Supabase's OTP verification keeps only the latest live
    token per (user, purpose), so the old link stops working the moment a
    new one is issued. There is no separate "recall the old email" action
    possible (no mail system supports that) -- this is the real mechanism
    for "the old one is dead," not just a UI label change."""
    r = requests.post(f"{SUPABASE_URL}/auth/v1/admin/generate_link",
                      headers=_supabase_admin_headers(),
                      json={"type": "invite", "email": email,
                            "redirect_to": f"{KRYEX_ADMIN_URL}/set-password"},
                      timeout=10)
    if r.status_code not in (200, 201):
        raise HTTPException(502, f"Could not issue an invite link for {email}: {r.text[:200]}")
    body = r.json()
    if (body.get("email") or "").strip().lower() != email:
        # Belt and suspenders: if Supabase's own response somehow doesn't
        # echo the email we asked for, something is wrong enough not to
        # trust the returned id or link either.
        raise HTTPException(502, "Supabase's response did not match the requested email")
    link = body.get("action_link") or ""
    if not link:
        raise HTTPException(502, "Supabase did not return an invite link")
    return body["id"], link


def _issue_recovery_link(email: str) -> str:
    """Same shape as _issue_invite_link, "recovery" type instead of
    "invite" -- Supabase's generate_link handles both identically from
    this code's point of view (synchronous action_link back, no
    dependency on Supabase's own mail delivery, same known-unreliable
    mailer every other invite/reset flow in this codebase already avoids).
    Unlike invite, recovery requires the account to already exist, which
    is exactly the case here -- this is only ever called for someone
    already signed in via a real password (see request_password_reset)."""
    r = requests.post(f"{SUPABASE_URL}/auth/v1/admin/generate_link",
                      headers=_supabase_admin_headers(),
                      json={"type": "recovery", "email": email,
                            "redirect_to": f"{KRYEX_ADMIN_URL}/set-password"},
                      timeout=10)
    if r.status_code not in (200, 201):
        raise HTTPException(502, f"Could not issue a reset link for {email}: {r.text[:200]}")
    body = r.json()
    if (body.get("email") or "").strip().lower() != email:
        raise HTTPException(502, "Supabase's response did not match the requested email")
    link = body.get("action_link") or ""
    if not link:
        raise HTTPException(502, "Supabase did not return a reset link")
    return link


INTERNAL_EMAIL_SECRET = os.environ.get("INTERNAL_EMAIL_SECRET", "")


def _send_invite_email(to_email: str, invite_link: str, invited_by: str,
                       kind: str = "console_admin") -> None:
    """Sends the invite over HTTPS to kryex-admin's own /api/admin/send-invite
    route (a Vercel serverless function), which does the actual SMTP send.

    `kind` picks the copy the recipient actually sees -- three real,
    different situations share this one send path:
      - "console_admin" (default): invited to operate kryex-admin itself
        for their org (the original, still most common case).
      - "team_member": invited to join an org as an engineer (app/org_api.py's
        /admin/team/invite).
      - "tenant_admin": invited by Kryex Labs to become the FIRST admin of
        a brand-new org (app/platform_api.py's tenant onboarding). Telling
        this person "you've been invited to Kryex Admin" would be actively
        wrong -- they're not joining someone else's console, a workspace
        was just created FOR them.

    LIVE INCIDENT, not a hypothetical -- read before reverting to a direct
    SMTP call from here again. This used to connect to Hostinger's SMTP
    directly from kryex-cloud (on Railway). Port 465 failed with
    "[Errno 101] Network is unreachable"; after forcing IPv4-only DNS
    resolution, it then failed with a plain timeout; falling back to port
    587 timed out identically. Confirmed via Railway's own docs/support
    forum: Railway blocks ALL outbound SMTP ports (25, 465, 587, 2525) on
    Free/Trial/Hobby plans, deliberately, to prevent spam abuse -- SMTP
    only works on their Pro plan and above. Not a bug, a platform policy;
    no port choice or socket trick fixes it.

    The actual fix is architectural: kryex-cloud never does the SMTP
    connection itself anymore. It makes one HTTPS POST (port 443, blocked
    nowhere, on any host, on any plan) to kryex-admin, which sends via the
    SAME Hostinger account already proven live for kryexlabs.com's contact
    form. This is what makes it genuinely host-agnostic -- kryex-cloud's
    own hosting choice becomes irrelevant to whether invite email works,
    because the SMTP connection was never kryex-cloud's problem to solve.
    If kryex-cloud moves to a different host entirely, this keeps working
    unchanged.

    Raises on any failure rather than swallowing it -- an admin needs to
    know definitively whether the email actually went out, not just that
    the link was generated. A generated-but-undelivered invite is exactly
    the dead end this whole feature exists to close."""
    if not INTERNAL_EMAIL_SECRET:
        raise HTTPException(500, "INTERNAL_EMAIL_SECRET is not configured")
    try:
        r = requests.post(
            f"{KRYEX_ADMIN_URL}/api/admin/send-invite",
            headers={"X-Internal-Secret": INTERNAL_EMAIL_SECRET},
            json={"to": to_email, "invite_link": invite_link,
                 "invited_by": invited_by, "kind": kind},
            timeout=15)
    except Exception as exc:
        raise HTTPException(502, f"Could not reach the invite-mail sender: {exc}")
    if r.status_code != 200:
        raise HTTPException(502, f"Invite email send failed: {r.text[:300]}")


@router.post("/admins")
def invite_admin(body: InviteAdminBody, admin: dict = Depends(admin_auth)):
    """Inviting the SAME email twice is not an error -- it's the recovery
    path. LIVE INCIDENT #3: an admin invited a genuinely new email, the
    Supabase-side invite call succeeded (confirmed: confirmation_sent_at
    was set) but the mail never arrived, and inviting that same email
    again just hit this table's ON CONFLICT clause and silently did
    nothing useful -- the console told the admin "this person is already
    an admin, they need to sign in," which they could never do, a real
    dead end with zero way forward. Fixed by checking for that exact shape
    (a non-revoked, non-active row already exists) BEFORE deciding what to
    do, and treating it as a resend -- see resend_admin_invite below, which
    shares this logic rather than duplicating it."""
    email = body.email.strip().lower()
    if not email or "@" not in email:
        raise HTTPException(422, "valid email required")
    with db() as con:
        oid = _caller_org(con, admin)  # org_id in the request body is now ignored for scoping -- see _caller_org
        if not oid:
            raise HTTPException(404, "no organization found")

        existing = con.run(
            """select status from kryex.admins
                where org_id = cast(:o as uuid) and email = :e and status <> 'revoked'""",
            o=oid, e=email)
        if existing:
            status = existing[0][0]
            if status == "active":
                return {"ok": True, "email": email, "org_id": oid,
                        "method": "already_active"}
            # status == "invited" and stuck -- this IS the resend path.
            return _resend_invite(oid, email, admin)

        user_id, method, invite_link = _find_or_invite_supabase_user(email)
        if method == "invited":
            # Sent BEFORE the row commits -- if delivery fails, the whole
            # request fails and nothing is written, so a failed send never
            # leaves a silent "invited" row the admin wrongly believes
            # reached anyone. The email itself is the source of truth here,
            # not our own bookkeeping.
            _send_invite_email(email, invite_link, get_current_admin_email(admin))
        added_by = (admin or {}).get("user_id")
        con.run(
            """insert into kryex.admins (user_id, org_id, email, added_by, status, invite_sent_at)
               values (cast(:u as uuid), cast(:o as uuid), :e,
                       cast(:by as uuid), 'invited', now())
               on conflict (user_id, org_id) where status <> 'revoked'
               do update set email = excluded.email""",
            u=user_id, o=oid, e=email, by=added_by)
        from . import policy as _policy
        # The link itself is NOT logged -- it's a live credential (anyone
        # holding it can complete the invite), and the audit trail is
        # readable by every admin, not just the one who ran this.
        _policy.audit_event(con, "admin", get_current_admin_email(admin), "console_admin.invited",
                            {"email": email, "org_id": oid, "method": method}, org_id=oid)
    return {"ok": True, "email": email, "org_id": oid, "method": method}


def _resend_invite(org_id: str, email: str, admin: dict | None) -> dict:
    """Shared by invite_admin (auto-resend on a stuck 'invited' row) and
    the dedicated /admins/resend endpoint (explicit Resend button). Always
    re-resolves the Supabase user_id rather than trusting kryex.admins'
    stored one -- cheap, and guards against the row's user_id having been
    wrong in the first place (see _find_or_invite_supabase_user's incident
    #1 docstring).

    Takes `admin` explicitly (the resolved identity from the CALLING
    endpoint's own Depends(admin_auth)) rather than reading the
    _current_admin ContextVar -- see the LIVE INCIDENT note on
    _caller_org/get_current_admin_email for why that ContextVar cannot be
    trusted to carry a value from a dependency into a helper called later
    in the same request under FastAPI's real threadpool dispatch."""
    user_id, link = _issue_invite_link(email)
    # Same ordering principle as invite_admin: send before committing, so a
    # failed send never leaves invite_sent_at looking freshly updated when
    # nothing actually went out.
    _send_invite_email(email, link, get_current_admin_email(admin))
    with db() as con:
        n = con.run(
            """update kryex.admins
                  set invite_sent_at = now(), user_id = cast(:u as uuid)
                where org_id = cast(:o as uuid) and email = :e and status = 'invited'
            returning id""",
            u=user_id, o=org_id, e=email)
        if not n:
            raise HTTPException(404, "no pending invite found for this email")
        from . import policy as _policy
        _policy.audit_event(con, "admin", get_current_admin_email(admin), "console_admin.invite_resent",
                            {"email": email, "org_id": org_id}, org_id=org_id)
    return {"ok": True, "email": email, "org_id": org_id, "method": "resent"}


class ResendAdminBody(BaseModel):
    email: str
    org_id: str = ""


@router.post("/admins/resend")
def resend_admin_invite(body: ResendAdminBody, admin: dict = Depends(admin_auth)):
    email = body.email.strip().lower()
    with db() as con:
        oid = _caller_org(con, admin)  # org_id in the request body is now ignored for scoping -- see _caller_org
    return _resend_invite(oid, email, admin)


@router.get("/admins")
def list_admins(org_id: str = "", admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)  # org_id query param is now ignored for scoping -- see _caller_org
        rows = con.run(
            """select email, status, created_at::text, revoked_at::text, invite_sent_at::text
                 from kryex.admins where org_id = cast(:o as uuid)
                order by created_at""", o=oid) if oid else []
    return {"org_id": oid,
            "admins": [{"email": r[0], "status": r[1], "created_at": r[2],
                       "revoked_at": r[3], "invite_sent_at": r[4]} for r in rows]}


class RevokeAdminBody(BaseModel):
    email: str
    org_id: str = ""


@router.post("/admins/revoke")
def revoke_admin(body: RevokeAdminBody, admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)  # org_id in the request body is now ignored for scoping -- see _caller_org
        n = con.run(
            """update kryex.admins set status = 'revoked', revoked_at = now()
                where org_id = cast(:o as uuid) and email = :e and status <> 'revoked'
            returning id""", o=oid, e=body.email.strip().lower())
        if not n:
            raise HTTPException(404, "admin not found or already revoked")
        from . import policy as _policy
        _policy.audit_event(con, "admin", get_current_admin_email(admin), "console_admin.revoked",
                            {"email": body.email, "org_id": oid}, org_id=oid)
    return {"ok": True}


class SetPasswordBody(BaseModel):
    access_token: str
    password: str


@router.post("/set-password")
def set_password(body: SetPasswordBody):
    """Completes the invite link flow (see _find_or_invite_supabase_user's
    docstring on why invites are a synchronous action_link now, not a
    dependency on Supabase's own mail delivery). The browser lands here
    with a real Supabase access_token in the URL hash fragment after
    clicking that link -- this exchanges it for a real password, so the
    person can log in normally afterward through the same /admin/session
    path everyone else uses. Not gated by admin_auth: the access_token
    itself, freshly minted by Supabase for this one invite, IS the
    credential proving this request is legitimate."""
    if len(body.password) < 8:
        raise HTTPException(422, "password must be at least 8 characters")
    r = requests.put(f"{SUPABASE_URL}/auth/v1/user",
                     headers={"apikey": ANON_KEY,
                              "Authorization": f"Bearer {body.access_token}"},
                     json={"password": body.password}, timeout=10)
    if r.status_code != 200:
        raise HTTPException(401, "Could not set password — the invite link may have expired")
    return {"ok": True}


@router.post("/password-reset/request")
def request_password_reset(admin: dict = Depends(admin_auth)):
    """Self-service password reset for the CALLER's own account only --
    deliberately takes no email in the request body. Taking an arbitrary
    email here would let anyone spam a reset link to any address; scoping
    it to the caller's own already-authenticated identity means this can
    only ever be used on yourself.

    Lands on the exact same /set-password page the invite flow already
    uses -- Supabase's "recovery" action_link and "invite" action_link are
    both just a one-time authenticated token in the URL hash fragment;
    /admin/set-password (above) never distinguished between them, so
    nothing there needed to change.

    Not usable via the legacy break-glass token -- there is no real
    account behind it to reset a password for."""
    email = (admin or {}).get("email")
    if not email or (admin or {}).get("source") == "token":
        raise HTTPException(400, "sign in with your own admin account to reset your password")
    link = _issue_recovery_link(email)
    _send_invite_email(email, link, "Kryex Admin", kind="password_reset")
    return {"ok": True}


class AdminSessionBody(BaseModel):
    email: str
    password: str


@router.post("/session")
def admin_session(body: AdminSessionBody):
    """Password login for a real admin account. Not gated by admin_auth --
    this IS how you get the credential admin_auth's Bearer-token branch then
    accepts. Verifies against Supabase directly (same password-grant shape
    as the desktop app's kryex_account.py), and additionally confirms a
    live kryex.admins row exists BEFORE handing back a session — a valid
    Supabase password alone (e.g. a plain engineer account) must not grant
    console access."""
    r = requests.post(
        f"{SUPABASE_URL}/auth/v1/token", params={"grant_type": "password"},
        headers={"apikey": ANON_KEY},
        json={"email": body.email.strip().lower(), "password": body.password},
        timeout=10)
    if r.status_code != 200:
        raise HTTPException(401, "Invalid email or password")
    tok = r.json()
    # Console sign-in rules (app/console_auth.py): an org may require SSO for
    # the console; an account with two-step verification answers its
    # authenticator code first (no session is handed back until it does).
    from . import console_auth
    ident0 = verify_supabase_bearer(tok["access_token"])
    with db() as con:
        is_admin = bool(con.run("""select 1 from kryex.admins where user_id = cast(:u as uuid)
                                    and status <> 'revoked'""", u=ident0["user_id"])) or bool(con.run(
            "select 1 from kryex.pending_org_invites where email = :e and role = 'admin'",
            e=ident0["email"]))
        if not is_admin:
            raise HTTPException(403, "This account is not a console admin")
        console_auth.password_login_precheck(con, ident0["user_id"], ident0["email"])
        if console_auth.mfa_enabled(con, ident0["user_id"]):
            ticket = console_auth.start_mfa_ticket(con, ident0["user_id"], tok, "console")
            return {"ok": True, "mfa_required": True, "ticket": ticket}
        console_auth.register_session(con, ident0.get("session_id", ""), ident0["user_id"], "password")
    # This also validates kryex.admins membership and flips invited->active
    # -- reusing _verify_admin_bearer means that logic lives in exactly one
    # place, not duplicated between login and every subsequent request.
    #
    # available_orgs is populated ONLY from here on: the password has
    # already been verified by Supabase two lines up, so revealing which
    # orgs this account administers is happening strictly AFTER real
    # authentication succeeded -- never before, never from an unauthenticated
    # probe. When it's empty (everyone today) or has exactly one entry, the
    # frontend proceeds straight through exactly as before; a multi-org
    # admin's login page shows a picker built from this list.
    identity = _verify_admin_bearer(tok["access_token"])
    # Real sign-in, tracked here specifically -- not inside
    # _verify_admin_bearer, which runs on EVERY authenticated request, not
    # just a login. Updates every one of this account's active org
    # memberships (not only the one org_id this response happens to
    # resolve to) -- "last login" describes the ACCOUNT signing in, not one
    # particular org, and a multi-org admin's picker choice comes after
    # this point anyway.
    with db() as con:
        con.run("""update kryex.admins set last_login_at = now()
                    where user_id = cast(:u as uuid) and status <> 'revoked'""",
               u=identity["user_id"])
        console_auth._audit_login(con, identity, "password")
    return {"ok": True, "access_token": tok["access_token"],
            "refresh_token": tok.get("refresh_token", ""),
            "expires_in": tok.get("expires_in", 3600),
            "email": identity["email"], "org_id": identity["org_id"],
            "available_orgs": identity.get("available_orgs") or []}


class AdminRefreshBody(BaseModel):
    refresh_token: str


@router.post("/session/refresh")
def admin_session_refresh(body: AdminRefreshBody):
    """Supabase access tokens expire (~1h); the legacy token never did, so
    the frontend needs this to keep an admin signed in without a fresh
    password prompt every hour."""
    r = requests.post(
        f"{SUPABASE_URL}/auth/v1/token", params={"grant_type": "refresh_token"},
        headers={"apikey": ANON_KEY},
        json={"refresh_token": body.refresh_token}, timeout=10)
    if r.status_code != 200:
        raise HTTPException(401, "Refresh failed — sign in again")
    tok = r.json()
    return {"ok": True, "access_token": tok["access_token"],
            "refresh_token": tok.get("refresh_token", body.refresh_token),
            "expires_in": tok.get("expires_in", 3600)}


# ── Users ────────────────────────────────────────────────────────────────────
@router.get("/whoami")
def whoami(admin: dict = Depends(admin_auth)):
    """Who the console is talking to, and which tenant it's showing.

    The console previously had no way to name the org it was displaying --
    fine when there was only ever one, actively confusing now that a fresh
    tenant admin's dashboard legitimately shows zeroes: without the org
    name they cannot tell 'my new empty org' from 'something is broken'.
    `is_new` drives the first-run welcome state (see the dashboard page):
    an org whose only member is the admin themselves, with nothing set up
    yet."""
    with db() as con:
        oid = _caller_org(con, admin)
        row = con.run("select name from kryex.orgs where id = cast(:o as uuid)", o=oid)
        members = con.run(
            f"select count(*) from kryex.profiles p where {_ORG_SCOPE}",
            **_org_args(oid))[0][0]
        conns = con.run(
            "select count(*) from kryex.connections where org_id = cast(:o as uuid)",
            o=oid)[0][0]
    # LIVE INCIDENT: this used to re-fetch `admin` from the _current_admin
    # ContextVar here, SHADOWING the correctly-passed parameter above with
    # a call guaranteed to return None under real HTTP dispatch (see the
    # ContextVar note above _caller_org) -- which is exactly why this
    # endpoint returned {"email": "admin", "org_id": DEFAULT_ORG} for every
    # real request regardless of who was actually asking. Just use the
    # parameter.
    return {"email": (admin or {}).get("email") or "admin", "org_id": oid,
            "org_name": row[0][0] if row else "Your organization",
            "members": members, "connections": conns,
            "is_new": members <= 1 and conns == 0,
            "available_orgs": (admin or {}).get("available_orgs") or []}


@router.get("/account")
def account(admin: dict = Depends(admin_auth)):
    """The Account page's own data -- who THIS PERSON is, distinct from
    whoami's 'which tenant is the console showing' (dashboard-focused).
    Not gated by _caller_org -- this is about the account itself, not one
    org's data, so it reports on ALL of this admin's active memberships,
    not just whichever org the X-Admin-Org header currently points at.

    Legacy break-glass token has no real identity behind it (see
    admin_auth's own docstring) -- returns the minimum honest shape rather
    than fabricating account data for a shared secret."""
    email = (admin or {}).get("email") or "admin"
    user_id = (admin or {}).get("user_id")
    if not user_id:
        return {"email": email, "user_id": None, "source": "token",
                "orgs": [], "last_login_at": None, "created_at": None,
                "is_platform_admin": False}
    with db() as con:
        rows = con.run(
            """select a.org_id, o.name, a.status, a.created_at, a.last_login_at
                 from kryex.admins a join kryex.orgs o on o.id = a.org_id
                where a.user_id = cast(:u as uuid) and a.status <> 'revoked'
                order by a.created_at""",
            u=user_id)
        is_platform_admin = bool(con.run(
            """select 1 from kryex.platform_admins
                where user_id = cast(:u as uuid) and status <> 'revoked'""",
            u=user_id))
    orgs = [{"org_id": str(r[0]), "org_name": r[1], "status": r[2],
             "created_at": str(r[3])} for r in rows]
    # "Last login" for the ACCOUNT, not any one org -- every row was
    # stamped together by the same admin_session call (see there), so the
    # latest across all of them is the same moment either way; max() just
    # avoids assuming rows[0] is the newest.
    last_logins = [r[4] for r in rows if r[4] is not None]
    return {"email": email, "user_id": user_id, "source": admin.get("source"),
            "orgs": orgs,
            "last_login_at": str(max(last_logins)) if last_logins else None,
            "created_at": min((o["created_at"] for o in orgs), default=None),
            "is_platform_admin": is_platform_admin}


@router.get("/users")
def users(admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        # One query for the whole roster. This used to run two more queries per
        # person (tier, granted models); with the database a region away that
        # was ~10 s for 27 people (2026-10-15). Same answers: the tier is the
        # highest live entitlement, as in main.current_tier.
        rows = con.run(f"""
            select p.user_id::text, p.email, p.status, p.created_at::text,
                   coalesce(u.tin,0), coalesce(u.tout,0),
                   greatest(u.last_ts, dv.last_seen, au.last_sign_in_at)::text,
                   coalesce(q.tokens_used,0),
                   p.settings->'kryex_code'->>'local_models_enabled',
                   (select e.tier from kryex.entitlements e
                     where e.user_id = p.user_id and e.starts_at <= now()
                       and (e.ends_at is null or e.ends_at > now())
                     order by case e.tier when 'enterprise' then 3 when 'pro' then 2 else 1 end desc
                     limit 1),
                   coalesce((select array_agg(a.model_key order by a.model_key)
                               from kryex.user_model_access a where a.user_id = p.user_id), '{{}}'),
                   u.last_ts::text
              from kryex.profiles p
              left join (select user_id, sum(tokens_in) tin, sum(tokens_out) tout,
                                max(ts) last_ts
                           from kryex.gateway_usage group by user_id) u
                     on u.user_id = p.user_id
              left join kryex.quota_counters q
                     on q.user_id = p.user_id and q.day = current_date
              left join (select user_id, max(last_seen_at) last_seen from kryex.devices group by user_id) dv
                     on dv.user_id = p.user_id
              left join auth.users au on au.id = p.user_id
             where {_ORG_SCOPE}
             order by p.created_at desc""", **_org_args(oid))
        from .main import DEFAULT_TIER as _default_tier
        out = []
        for r in rows:
            out.append({"user_id": r[0], "email": r[1], "status": r[2],
                        "created_at": r[3], "tier": r[9] or _default_tier,
                        "tokens_in": r[4], "tokens_out": r[5],
                        # Latest of: a Kryex model call, Kryex Code seen on a device, a sign-in -- the same
                        # "last active" as Sign-ups and Insights (someone working with their own model or key is
                        # active even with no Kryex model call). last_call is the Kryex model call alone.
                        "last_active": r[6], "last_call": r[11], "tokens_today": r[7],
                        "granted_models": list(r[10] or []),
                        "local_models_enabled": r[8] != "false"})
    return {"users": out}


# ── Per-user overview ────────────────────────────────────────────────────────
# ONE endpoint, not five. An admin answering "what can this person actually
# reach?" needs governed connections, model access, devices, open requests and
# recent activity together — assembling that from five round trips would make
# the page slow and, worse, capable of showing a half-consistent picture where
# one section loaded and another failed. Access answers must be whole or absent.
#
# Read-mostly on purpose. Every mutation here already has a home built around
# its own confirmations and audit trail (Connections for grants, Access &
# quotas for models, this page for devices because nothing else owns them).
# Duplicating those controls would mean two code paths to keep correct on
# something where being wrong means wrongly granting access.
@router.get("/user-overview")
def user_overview(user_id: str, audit_limit: int = 40, admin: dict = Depends(admin_auth)):
    if not user_id:
        raise HTTPException(422, "user_id is required")
    with db() as con:
        oid = _caller_org(con, admin)
        prof = con.run(
            f"""select p.user_id::text, p.email, p.status, p.created_at::text,
                      p.org_id::text, o.name
                 from kryex.profiles p
                 left join kryex.orgs o on o.id = p.org_id
                where p.user_id = cast(:u as uuid) and {_ORG_SCOPE}""",
            u=user_id, **_org_args(oid))
        if not prof:
            raise HTTPException(404, "user not found")
        r = prof[0]
        tier = current_tier(con, user_id)

        # ── Governed connections ────────────────────────────────────────────
        # Resolved through the SAME policy code the gateway uses at call time,
        # not a hand-rolled query. A separate reimplementation here would
        # eventually disagree with reality, and an access page that disagrees
        # with enforcement is worse than no page at all.
        connections = []
        try:
            from . import policy as _policy
            man = _policy.build_manifest(con, user_id)
            for c in man.get("granted", []):
                connections.append({
                    "connection": c.get("connection"), "type": c.get("type"),
                    "description": c.get("description", ""),
                    "capability": c.get("capability"),
                    "approve_first": bool(c.get("approve_first")),
                    "tools": [t.get("name") for t in (c.get("tools") or [])],
                    "granted": True})
            for c in man.get("no_access", []):
                connections.append({
                    "connection": c.get("connection"), "type": c.get("type"),
                    "description": c.get("description", ""),
                    "capability": "none", "approve_first": False,
                    "tools": [], "granted": False})
        except Exception:
            pass

        # ── Raw grants (what an admin edits on the Connections page) ────────
        grants = []
        try:
            for g in con.run(
                """select g.id, g.resource_kind, g.resource_id, g.capability,
                          g.approve_first, g.created_at::text, g.created_by,
                          c.name
                     from kryex.grants g
                     left join kryex.connections c
                            on c.id::text = g.resource_id
                    where g.principal_kind = 'user'
                      and g.principal_id = cast(:u as uuid)
                      and g.revoked_at is null
                    order by g.created_at desc""", u=user_id):
                grants.append({
                    "id": g[0], "resource_kind": g[1], "resource_id": g[2],
                    "capability": g[3], "approve_first": bool(g[4]),
                    "created_at": g[5], "created_by": g[6],
                    "resource_name": g[7] or g[2]})
        except Exception:
            pass

        # ── Models + quota ──────────────────────────────────────────────────
        models = [m[0] for m in con.run(
            "select model_key from kryex.user_model_access where user_id=:u order by 1",
            u=user_id)]
        quota = {}
        try:
            q = con.run(
                """select coalesce(tokens_used,0) from kryex.quota_counters
                    where user_id = :u and day = current_date""", u=user_id)
            quota["tokens_today"] = q[0][0] if q else 0
            # (A read of user_model_quota.daily_token_limit used to sit here. That
            # column no longer exists, so it always failed and was swallowed; per-model
            # limits are on Access & quotas. Nothing in the console read daily_limit.)
            quota["daily_limit"] = None
        except Exception:
            pass

        usage = {}
        try:
            u = con.run(
                """select coalesce(sum(tokens_in),0), coalesce(sum(tokens_out),0),
                          max(ts)::text, count(*)
                     from kryex.gateway_usage where user_id = :u""", u=user_id)
            if u:
                usage = {"tokens_in": u[0][0], "tokens_out": u[0][1],
                         "last_active": u[0][2], "calls": u[0][3]}
        except Exception:
            pass

        # ── Devices ─────────────────────────────────────────────────────────
        devices = []
        try:
            for d in con.run(
                """select device_id, label, platform, app_version,
                          first_seen_at, last_seen_at, last_ip, revoked_at
                     from kryex.devices where user_id = cast(:u as uuid)
                    order by last_seen_at desc nulls last""", u=user_id):
                _iso = lambda v: v.isoformat() if hasattr(v, "isoformat") else v
                devices.append({
                    "device_id": d[0], "label": d[1], "platform": d[2],
                    "app_version": d[3], "first_seen_at": _iso(d[4]),
                    "last_seen_at": _iso(d[5]), "last_ip": d[6], "revoked_at": _iso(d[7])})
        except Exception:
            pass

        # ── Permission mode ─────────────────────────────────────────────────
        # Three numbers, because an admin needs to know not just what applies
        # but WHY: the org-wide floor, this person's own override, and the
        # resolved answer. Showing only the effective value would leave them
        # unable to tell "everyone is on Manual" from "this one person is".
        permission = {"org": "", "user": "", "effective": "",
                      "modes": list(_MODE_ORDER),
                      "denied_tools_org": [], "denied_tools_user": [],
                      "denied_tools_effective": [],
                      "deny_destructive_tools_org": [], "deny_destructive_tools_user": [],
                      "deny_destructive_tools_effective": [],
                      "deniable_tools": list(_DENIABLE_TOOLS),
                      "command_categories": _cmd_rules.public_categories(),
                      "command_rules_org": {"categories": {}, "custom": []},
                      "command_rules_user": {"categories": {}, "custom": []},
                      "command_rules_effective": {"categories": {}, "custom": []},
                      # Effort levels ([] = unrestricted): org, this person's own, and
                      # what applies (policy.merge_effort_levels), plus the choices.
                      "effort_levels_org": [], "effort_levels_user": [],
                      "effort_levels_effective": [],
                      "effort_level_options": list(_effort_caps.LEVELS)}
        try:
            from . import policy as _policy
            org_pol = _policy.org_policy(con, r[4] or "") or {}
            usr_pol = _policy.user_code_policy(con, user_id) or {}
            eff_pol = _policy.effective_code_policy(con, r[4] or "", user_id) or {}
            permission["org"] = org_pol.get("min_permission_mode", "")
            permission["user"] = usr_pol.get("min_permission_mode", "")
            permission["effective"] = eff_pol.get("min_permission_mode", "")
            permission["denied_tools_org"] = org_pol.get("denied_tools", [])
            permission["denied_tools_user"] = usr_pol.get("denied_tools", [])
            permission["denied_tools_effective"] = eff_pol.get("denied_tools", [])
            permission["deny_destructive_tools_org"] = org_pol.get("deny_destructive_tools", [])
            permission["deny_destructive_tools_user"] = usr_pol.get("deny_destructive_tools", [])
            permission["deny_destructive_tools_effective"] = eff_pol.get("deny_destructive_tools", [])
            permission["command_rules_org"] = _policy._tier_command_rules(org_pol)
            permission["command_rules_user"] = _policy._tier_command_rules(usr_pol)
            permission["command_rules_effective"] = _cmd_rules.merge(
                permission["command_rules_org"], _policy._tier_command_rules(usr_pol))
            permission["effort_levels_org"] = org_pol.get("effort_levels", [])
            permission["effort_levels_user"] = usr_pol.get("effort_levels", [])
            permission["effort_levels_effective"] = eff_pol.get("effort_levels", [])
        except Exception:
            pass

        # ── Open access requests ────────────────────────────────────────────
        pending = []
        try:
            for a in con.run(
                """select a.id, a.subject->>'connection_id', a.subject->>'capability', a.subject->>'reason',
                          a.created_at::text, coalesce(c.name, a.subject->>'connection')
                     from kryex.approvals a
                     left join kryex.connections c on c.id::text = a.subject->>'connection_id'
                    where a.requested_by = cast(:u as uuid) and a.status = 'pending'
                      and a.kind = 'access_request'
                    order by a.created_at desc""", u=user_id):
                pending.append({"id": a[0], "resource_id": a[1],
                                "capability": a[2], "reason": a[3],
                                "created_at": a[4], "resource_name": a[5] or a[1]})
        except Exception:
            pass

        # ── This user's audit trail ─────────────────────────────────────────
        # Scoped to them and capped. An admin opening one person's profile
        # wants that person's history, not the org firehose filtered by eye.
        audit = []
        audit_error = ""
        try:
            for e in con.run(
                """select id, kind, payload, session_id, ts::text
                     from kryex.audit_events
                    where actor_id = :email or actor_id = :uid
                       or payload ->> 'user_id' = :uid
                    order by ts desc limit :lim""",
                    email=r[1], uid=user_id, lim=max(1, min(int(audit_limit), 200))):
                audit.append({"id": e[0], "kind": e[1], "payload": e[2],
                              "session_id": e[3], "created_at": e[4]})
        except Exception as exc:
            # Report rather than swallow. A silent empty list here reads as
            # "this user has no history", which is a factual claim we would be
            # making without knowing it is true -- and it hid a real column-name
            # bug (audit_events uses `ts`, not `created_at`) behind a plausible
            # answer. Sections may degrade; they may not lie.
            audit_error = f"{type(exc).__name__}: {exc}"[:200]

    return {
        "user": {"user_id": r[0], "email": r[1], "status": r[2],
                 "created_at": r[3], "org_id": r[4], "org_name": r[5],
                 "tier": tier},
        "connections": connections, "grants": grants,
        "models": models, "quota": quota, "usage": usage,
        "devices": devices, "pending_requests": pending, "audit": audit,
        "audit_error": audit_error,
        "permission": permission,
    }


class StatusBody(BaseModel):
    user_id: str
    status: str          # active | suspended


@router.post("/users/status")
def set_status(body: StatusBody, admin: dict = Depends(admin_auth)):
    if body.status not in ("active", "suspended"):
        raise HTTPException(422, "status must be active|suspended")
    with db() as con:
        _assert_user_in_org(con, body.user_id, _caller_org(con, admin))
        before = con.run("select status, email from kryex.profiles where user_id=:u", u=body.user_id)
        n = con.run("update kryex.profiles set status=:s where user_id=:u returning user_id",
                    s=body.status, u=body.user_id)
        if n and before and before[0][0] != body.status:
            notify.account_status(before[0][1], body.status)
    if not n:
        raise HTTPException(404, "user not found")
    return {"ok": True}


class LocalModelsBody(BaseModel):
    user_id: str
    enabled: bool


@router.post("/users/local-models")
def set_local_models(body: LocalModelsBody, admin: dict = Depends(admin_auth)):
    """Enable/disable a specific user's ability to configure and use their
    OWN model (own API key/endpoint, never touching Kryex Cloud) — separate
    from /users/status, which gates the whole product. A suspended user is
    already blocked from everything; this is for an otherwise-active user an
    org wants to keep on Kryex-managed models only (cost control, model
    governance, DLP — their own key is invisible to Kryex Cloud today).

    Same read-merge-write into settings->'kryex_code' as /user-policy, so a
    future per-user kryex_code key never gets silently clobbered by this one.
    Default (key absent) is enabled=true — this only ever narrows.
    """
    with db() as con:
        _assert_user_in_org(con, body.user_id, _caller_org(con, admin))
        rows = con.run("select settings from kryex.profiles where user_id = cast(:u as uuid)",
                       u=body.user_id)
        if not rows:
            raise HTTPException(404, "user not found")
        settings = rows[0][0] or {}
        if isinstance(settings, str):
            import json as _json
            settings = _json.loads(settings)
        kc = dict((settings.get("kryex_code") or {}) if isinstance(settings, dict) else {})
        if body.enabled:
            kc.pop("local_models_enabled", None)   # true is the default -- don't clutter the row
        else:
            kc["local_models_enabled"] = False

        n = con.run(
            """update kryex.profiles
                  set settings = jsonb_set(
                        coalesce(settings, '{}'::jsonb), '{kryex_code}',
                        cast(:kc as jsonb), true)
                where user_id = cast(:u as uuid)
            returning user_id""",
            u=body.user_id, kc=__import__("json").dumps(kc))
        if not n:
            raise HTTPException(404, "user not found")
        try:
            from . import policy as _policy
            _policy.audit_event(con, "admin", get_current_admin_email(admin), "local_models.updated",
                                {"user_id": body.user_id, "enabled": body.enabled})
            _policy.bump_manifest(con, body.user_id)
        except Exception:
            pass
    return {"ok": True, "user_id": body.user_id, "enabled": body.enabled}


# Tools a policy is actually allowed to deny. An explicit allowlist for the
# same reason min_permission_mode validates against _MODE_ORDER: a client
# should never receive a "denied tool" name it can't recognize, and a typo'd
# tool name here must not silently do nothing while the admin believes it's
# enforced. Starts with the one tool that has genuinely unbounded blast
# radius (arbitrary shell) -- read/list/search tools are deliberately left
# off this list; gating them costs developer trust for close to no security
# benefit, since they're read-only inside a repo already checked out locally.
_DENIABLE_TOOLS = ("run_command",)
from . import command_rules as _cmd_rules  # noqa: E402
from . import effort_caps as _effort_caps  # noqa: E402


def _validate_denied_tools(tools) -> list:
    tools = tools or []
    bad = [t for t in tools if t not in _DENIABLE_TOOLS]
    if bad:
        raise HTTPException(422, f"unknown/undeniable tool(s) {bad} — "
                                 f"allowed: {list(_DENIABLE_TOOLS)}")
    return sorted(set(tools))


def _validate_command_rules(raw):
    """None = the caller didn't send rules (older console): leave them as they are."""
    if raw is None:
        return None
    try:
        return _cmd_rules.validate(raw)
    except ValueError as e:
        raise HTTPException(422, f"command_rules: {e}")


def _apply_command_rules(kc: dict, rules, deny_destructive: list) -> None:
    """Store command rules on one tier. Once a tier has rules they replace its
    older single 'destructive commands' switch (the effective policy derives
    that switch for older desktops; see policy.effective_code_policy)."""
    if rules is None:
        if deny_destructive:
            kc["deny_destructive_tools"] = deny_destructive
        else:
            kc.pop("deny_destructive_tools", None)
        return
    kc["command_rules"] = rules
    kc.pop("deny_destructive_tools", None)


class UserPolicyBody(BaseModel):
    user_id: str
    min_permission_mode: str = ""      # "" clears the per-user override
    denied_tools: list[str] = []       # additive on top of the org list
    deny_destructive_tools: list[str] = []  # additive; blocks only destructive-looking calls
    command_rules: dict | None = None  # app/command_rules.py; can only make this person stricter
    # None leaves it unchanged, [] clears this person's override. Intersected with
    # the org's list (policy.merge_effort_levels).
    effort_levels: list[str] | None = None


@router.post("/user-policy")
def set_user_policy(body: UserPolicyBody, admin: dict = Depends(admin_auth)):
    """Set (or clear) one person's permission floor and denied-tool list.

    min_permission_mode can only TIGHTEN the org-wide setting — effective_
    code_policy always takes the stricter side — so granting someone a looser
    mode here is deliberately impossible. denied_tools and deny_destructive_
    tools work the same way by construction: each is a union with the org's
    own list (see effective_code_policy), so a per-user entry can only ADD a
    restriction, never remove one the org already set.
    """
    mode = (body.min_permission_mode or "").strip().lower()
    if mode and mode not in _MODE_ORDER:
        raise HTTPException(422, f"min_permission_mode must be one of {_MODE_ORDER} or empty")
    denied = _validate_denied_tools(body.denied_tools)
    deny_destructive = _validate_denied_tools(body.deny_destructive_tools)
    rules = _validate_command_rules(body.command_rules)
    effort_levels = _validate_effort_levels(body.effort_levels)
    with db() as con:
        # Read-merge-write rather than a blind jsonb_set of the whole
        # 'kryex_code' object: this endpoint only knows about two keys, and a
        # wholesale replace would silently wipe any other per-user kryex_code
        # setting a future feature adds. (jsonb_set's create_missing only
        # creates the LAST path element of a multi-level path, so a missing
        # 'kryex_code' parent otherwise no-ops a nested patch -- hit this
        # exact bug earlier building min_permission_mode; see its own note.)
        _assert_user_in_org(con, body.user_id, _caller_org(con, admin))
        rows = con.run("select settings from kryex.profiles where user_id = cast(:u as uuid)",
                       u=body.user_id)
        if not rows:
            raise HTTPException(404, "user not found")
        settings = rows[0][0] or {}
        if isinstance(settings, str):
            import json as _json
            settings = _json.loads(settings)
        kc = dict((settings.get("kryex_code") or {}) if isinstance(settings, dict) else {})
        if mode:
            kc["min_permission_mode"] = mode
        else:
            kc.pop("min_permission_mode", None)
        if denied:
            kc["denied_tools"] = denied
        else:
            kc.pop("denied_tools", None)
        _apply_command_rules(kc, rules, deny_destructive)
        _apply_effort_levels(kc, effort_levels)

        n = con.run(
            """update kryex.profiles
                  set settings = jsonb_set(
                        coalesce(settings, '{}'::jsonb), '{kryex_code}',
                        cast(:kc as jsonb), true)
                where user_id = cast(:u as uuid)
            returning user_id""",
            u=body.user_id, kc=__import__("json").dumps(kc))
        if not n:
            raise HTTPException(404, "user not found")
        try:
            from . import policy as _policy
            _policy.audit_event(con, "admin", get_current_admin_email(admin), "user_policy.updated",
                                {"user_id": body.user_id, "min_permission_mode": mode,
                                 "denied_tools": denied,
                                 "deny_destructive_tools": deny_destructive,
                                 **({"command_rules": rules} if rules is not None else {}),
                                 **({"effort_levels": effort_levels} if effort_levels is not None else {})})
            # Their manifest must re-render, or the change sits invisible until
            # that client's TTL happens to lapse.
            _policy.bump_manifest(con, body.user_id)
        except Exception:
            pass
    return {"ok": True, "user_id": body.user_id, "min_permission_mode": mode,
            "denied_tools": denied, "deny_destructive_tools": deny_destructive,
            **({"command_rules": rules} if rules is not None else {}),
            "effort_levels": _model_policy.valid_effort_levels(kc.get("effort_levels"))}


# ── Kryex Code org policy ────────────────────────────────────────────────────
# Org-wide settings for the desktop agent, delivered to every client inside the
# manifest it already fetches each turn. Stored in orgs.settings->'kryex_code',
# which is existing jsonb -- no migration, and nothing else in settings is
# disturbed because the update merges rather than replaces.
_MODE_ORDER = ("plan", "manual", "accept_edits", "auto", "bypass")


class CodePolicyBody(BaseModel):
    org_id: str = ""
    # "" clears the restriction. Any other value must be a known mode.
    min_permission_mode: str = ""
    denied_tools: list[str] = []
    deny_destructive_tools: list[str] = []
    command_rules: dict | None = None  # app/command_rules.py; None leaves them unchanged
    # Reasoning-effort levels members may pick (effort_caps.LEVELS). None = not sent
    # (an older console): leave it as it is. [] = no restriction.
    effort_levels: list[str] | None = None
    # Report usage of people's own model keys (metadata only; app/own_key_usage.py). None = not
    # sent (an older console): leave it as it is. Never on for the free-users org.
    own_key_usage_reporting: bool | None = None
    # Tamper-proofing (docs/POLICY-ENFORCEMENT.md). None = not sent (an older console): leave it as it is.
    # revoke_on_tamper: a Kryex Code whose signed policy check-in fails also loses this device's sign-in.
    # require_current_app: refuse Kryex Code older than 0.2.45 (it can't prove which rules it enforces).
    revoke_on_tamper: bool | None = None
    require_current_app: bool | None = None


def _validate_effort_levels(raw, field: str = "effort_levels", allowed=None):
    """None = the caller didn't send it: leave it unchanged. [] = no restriction.
    Otherwise every entry must be a known level (a typo is refused rather than
    silently dropped while the admin believes it's enforced); the result is
    de-duplicated and ordered low -> high."""
    if raw is None:
        return None
    allowed = tuple(allowed or _effort_caps.LEVELS)
    if not isinstance(raw, (list, tuple)):
        raise HTTPException(422, f"{field} must be a list of levels")
    bad = [x for x in raw if not isinstance(x, str) or str(x).strip().lower() not in allowed]
    if bad:
        raise HTTPException(422, f"{field}: unknown level(s) {bad} -- allowed: {list(allowed)}")
    got = {str(x).strip().lower() for x in raw}
    order = ("off", "on") + tuple(l for l in _effort_caps.LEVELS if l != "off")
    return [lvl for lvl in order if lvl in got]


def _apply_effort_levels(kc: dict, levels) -> None:
    if levels is None:
        return
    if levels:
        kc["effort_levels"] = levels
    else:
        kc.pop("effort_levels", None)


def _default_org(con) -> str:
    r = con.run("select id from kryex.orgs order by created_at limit 1")
    return str(r[0][0]) if r else ""


@router.get("/code-policy")
def get_code_policy(org_id: str = "", admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)  # org_id query param is now ignored for scoping -- see _caller_org
        rows = con.run("select settings from kryex.orgs where id = cast(:o as uuid)",
                       o=oid) if oid else []
        settings = (rows[0][0] if rows and rows[0][0] else {}) or {}
        if isinstance(settings, str):
            import json as _json
            settings = _json.loads(settings)
        kc = (settings.get("kryex_code") or {}) if isinstance(settings, dict) else {}
    has_rules = isinstance(kc.get("command_rules"), dict)
    return {"org_id": oid,
            "min_permission_mode": kc.get("min_permission_mode", ""),
            "modes": list(_MODE_ORDER),
            "denied_tools": kc.get("denied_tools", []),
            "deny_destructive_tools": kc.get("deny_destructive_tools", []),
            "deniable_tools": list(_DENIABLE_TOOLS),
            # What the org's commands policy is, as rules: its own once saved,
            # else what the older 'destructive commands' switch meant.
            "command_rules": _cmd_rules.normalize(kc["command_rules"]) if has_rules
                             else _cmd_rules.from_legacy("run_command" in (kc.get("deny_destructive_tools") or [])),
            "command_rules_saved": has_rules,
            "command_categories": _cmd_rules.public_categories(),
            # [] = no restriction. Applies to every model members use, their own keys too.
            "effort_levels": _model_policy.valid_effort_levels(kc.get("effort_levels")),
            "effort_level_options": list(_effort_caps.LEVELS),
            # Usage of people's own model keys (metadata only). Absent = on; always for the free plan (not adjustable).
            "own_key_usage_reporting": _own_key_reporting(oid, kc),
            "own_key_usage_reporting_available": oid != _model_policy.FREE_ORG,
            "revoke_on_tamper": bool(kc.get("revoke_on_tamper")),
            "require_current_app": bool(kc.get("require_current_app")),
            # Rules are checked on Kryex Cloud for Kryex models and the org's own; people's own keys and local models
            # never reach it -- the console recommends "Kryex models only" when anything is restricted.
            "rules_enforced_server_side": bool(kc.get("denied_tools") or kc.get("deny_destructive_tools")
                                               or isinstance(kc.get("command_rules"), dict))}


def _own_key_reporting(oid: str, kc: dict) -> bool:
    from . import own_key_usage as _oku
    return _oku.reporting_on(oid, kc.get("own_key_usage_reporting"))


@router.post("/code-policy")
def set_code_policy(body: CodePolicyBody, admin: dict = Depends(admin_auth)):
    mode = (body.min_permission_mode or "").strip().lower()
    if mode and mode not in _MODE_ORDER:
        raise HTTPException(422, f"min_permission_mode must be one of {_MODE_ORDER} or empty")
    denied = _validate_denied_tools(body.denied_tools)
    deny_destructive = _validate_denied_tools(body.deny_destructive_tools)
    rules = _validate_command_rules(body.command_rules)
    effort_levels = _validate_effort_levels(body.effort_levels)
    own_key = body.own_key_usage_reporting
    with db() as con:
        oid = _caller_org(con, admin)  # org_id in the request body is now ignored for scoping -- see _caller_org
        if not oid:
            raise HTTPException(404, "no organization found")
        if own_key is False and oid == _model_policy.FREE_ORG:
            raise HTTPException(409, "Usage of personal model keys is always recorded for the free plan (nobody administers it)")
        # Read-merge-write, not a blind jsonb_set of the whole 'kryex_code'
        # object -- same reasoning as set_user_policy just above: a wholesale
        # replace would silently drop any other kryex_code key this endpoint
        # doesn't know about. (jsonb_set's create_missing only creates the
        # LAST path element of a multi-level path, so a missing 'kryex_code'
        # parent otherwise no-ops a nested patch -- confirmed against the live
        # database the first time this bit min_permission_mode.)
        rows = con.run("select settings from kryex.orgs where id = cast(:o as uuid)", o=oid)
        settings = (rows[0][0] if rows and rows[0][0] else {}) or {}
        if isinstance(settings, str):
            import json as _json
            settings = _json.loads(settings)
        kc = dict((settings.get("kryex_code") or {}) if isinstance(settings, dict) else {})
        if mode:
            kc["min_permission_mode"] = mode
        else:
            kc.pop("min_permission_mode", None)
        if denied:
            kc["denied_tools"] = denied
        else:
            kc.pop("denied_tools", None)
        _apply_command_rules(kc, rules, deny_destructive)
        # The free-users org's levels are what Kryex's free models offer everyone (policy.free_model_effort_levels).
        # There "all levels" must be stored as the full list: saved as "no restriction" (the key removed), it looked
        # exactly like "never set", and the free models kept offering only Off/Low/Medium.
        if oid == _model_policy.FREE_ORG and effort_levels == []:
            effort_levels = list(_effort_caps.LEVELS)
        _apply_effort_levels(kc, effort_levels)
        if own_key is not None and oid != _model_policy.FREE_ORG:
            kc["own_key_usage_reporting"] = bool(own_key)
        if body.revoke_on_tamper is not None:
            kc["revoke_on_tamper"] = bool(body.revoke_on_tamper)
        if body.require_current_app is not None:
            kc["require_current_app"] = bool(body.require_current_app)

        con.run("""update kryex.orgs
                      set settings = jsonb_set(
                            coalesce(settings, '{}'::jsonb), '{kryex_code}',
                            cast(:kc as jsonb), true)
                    where id = cast(:o as uuid)""",
               o=oid, kc=__import__("json").dumps(kc))
        try:
            from . import policy as _policy
            _policy.audit_event(con, "admin", get_current_admin_email(admin), "code_policy.updated",
                                {"org_id": oid, "min_permission_mode": mode,
                                 "denied_tools": denied,
                                 "deny_destructive_tools": deny_destructive,
                                 **({"command_rules": rules} if rules is not None else {}),
                                 **({"effort_levels": effort_levels} if effort_levels is not None else {}),
                                 **({"own_key_usage_reporting": bool(own_key)} if own_key is not None else {}),
                                 **({"revoke_on_tamper": bool(body.revoke_on_tamper)} if body.revoke_on_tamper is not None else {}),
                                 **({"require_current_app": bool(body.require_current_app)} if body.require_current_app is not None else {})})
            # Every user's manifest must re-render, or an admin's change sits
            # invisible until each client's TTL happens to lapse.
            # (Profiles with no org belong to the default org: _ORG_SCOPE.)
            _policy.bump_manifests(con, [r[0] for r in con.run(
                f"select p.user_id::text from kryex.profiles p where {_ORG_SCOPE}", **_org_args(oid))])
        except Exception:
            pass
    return {"ok": True, "org_id": oid, "min_permission_mode": mode,
            "denied_tools": denied, "deny_destructive_tools": deny_destructive,
            **({"command_rules": rules} if rules is not None else {}),
            "effort_levels": _model_policy.valid_effort_levels(kc.get("effort_levels")),
            "own_key_usage_reporting": _own_key_reporting(oid, kc)}


class CommandTestBody(BaseModel):
    command: str
    command_rules: dict | None = None   # unsaved rules from the editor; None = the org's saved rules
    user_id: str = ""                   # also apply this person's own rules


@router.post("/code-policy/test")
def test_command(body: CommandTestBody, admin: dict = Depends(admin_auth)):
    """What the commands policy would do with one command: allow, ask or block,
    and which rule decided. The same matcher the desktop enforces with
    (app/command_rules.py is a copy of the desktop's)."""
    cmd = (body.command or "")[:2000]
    with db() as con:
        oid = _caller_org(con, admin)
        from . import policy as _policy
        if body.command_rules is not None:
            org_rules = _validate_command_rules(body.command_rules)
        else:
            org_rules = _policy._tier_command_rules(_policy.org_policy(con, oid) or {})
        rules = org_rules
        if body.user_id:
            _assert_user_in_org(con, body.user_id, oid)
            rules = _cmd_rules.merge(org_rules, _policy._tier_command_rules(_policy.user_code_policy(con, body.user_id) or {}))
    return _cmd_rules.decide(rules, cmd)


# ── Devices (per-device license revocation) ──────────────────────────────────
# Account suspension already takes effect on the next call (license_user
# re-checks profiles.status), but it is an all-or-nothing instrument. These
# endpoints answer the narrower, far more common need: "this one laptop was
# lost / that shared machine should not keep a live token", without disturbing
# the person's other devices.
class DeviceRevokeBody(BaseModel):
    user_id: str
    device_id: str
    revoked: bool = True


@router.get("/devices")
def list_devices(user_id: str = "", admin: dict = Depends(admin_auth)):
    """Devices holding issued licenses. Newest activity first.

    `device_id` is the client's own opaque identifier and is returned in full —
    it is not a secret, and an admin needs it to tell two of someone's machines
    apart when revoking one.
    """
    with db() as con:
        oid = _caller_org(con, admin)
        if user_id:
            rows = con.run(
                f"""select d.user_id, d.device_id, d.label, d.platform,
                          d.app_version, d.first_seen_at, d.last_seen_at,
                          d.last_ip, d.revoked_at, d.revoked_by, p.email
                     from kryex.devices d
                     join kryex.profiles p on p.user_id = d.user_id
                    where d.user_id = :uid and {_ORG_SCOPE}
                    order by d.last_seen_at desc""",
                uid=user_id, **_org_args(oid))
        else:
            rows = con.run(
                f"""select d.user_id, d.device_id, d.label, d.platform,
                          d.app_version, d.first_seen_at, d.last_seen_at,
                          d.last_ip, d.revoked_at, d.revoked_by, p.email
                     from kryex.devices d
                     join kryex.profiles p on p.user_id = d.user_id
                    where {_ORG_SCOPE}
                    order by d.last_seen_at desc limit 500""", **_org_args(oid))
    return {"devices": [
        {"user_id": str(r[0]), "device_id": r[1], "label": r[2],
         "platform": r[3], "app_version": r[4],
         "first_seen_at": r[5].isoformat() if r[5] else None,
         "last_seen_at": r[6].isoformat() if r[6] else None,
         "last_ip": r[7], "revoked_at": r[8].isoformat() if r[8] else None,
         "revoked_by": r[9], "email": r[10]}
        for r in rows]}


@router.post("/devices/revoke")
def revoke_device(body: DeviceRevokeBody, admin: dict = Depends(admin_auth)):
    """Revoke (or restore) one device.

    Takes effect on that device's NEXT gateway call — license_user checks
    revoked_at as part of the profile lookup it already performs. The token is
    not deleted anywhere; it simply stops being accepted, which is why this
    works without any client cooperation.
    """
    with db() as con:
        _assert_user_in_org(con, body.user_id, _caller_org(con, admin))
        if body.revoked:
            n = con.run(
                """update kryex.devices
                      set revoked_at = now(), revoked_by = 'admin'
                    where user_id = :u and device_id = :d
                returning id""", u=body.user_id, d=body.device_id)
        else:
            n = con.run(
                """update kryex.devices
                      set revoked_at = null, revoked_by = null
                    where user_id = :u and device_id = :d
                returning id""", u=body.user_id, d=body.device_id)
        if not n:
            raise HTTPException(404, "device not found")
        if body.revoked:
            try:
                lab = con.run("select label from kryex.devices where user_id = :u and device_id = :d", u=body.user_id, d=body.device_id)
                notify.device_revoked(notify.user_email(con, body.user_id), (lab[0][0] if lab else "") or "a device")
            except Exception:
                pass
        try:
            from . import policy as _policy
            _policy.audit_event(
                con, "admin", get_current_admin_email(admin),
                "device.revoked" if body.revoked else "device.restored",
                {"user_id": body.user_id, "device_id": body.device_id})
        except Exception:
            pass
    return {"ok": True, "revoked": body.revoked}


# ── Model catalog (tenant-scoped) ────────────────────────────────────────────
# Every model belongs to ONE org (gateway_models.org_id). An admin only sees and changes their
# own org's models; another org's model answers with the same 404 as a model that does not
# exist, so its existence is not disclosed. Models with no owner (org_id null) are the old shared
# ones: visible read-only to every admin, changeable by no tenant admin.
#
# Configuring a model does not expose it. A new model is created DISABLED; turning it on
# ("enabled") gives it to everyone in the org (open_to_all), or, if the admin restricts it, only
# to the users granted it on the access page. API keys are never returned and never logged.
def _mask(k: str) -> str:
    return ("•" * 8 + k[-4:]) if k and len(k) > 4 else "••••"


def _hint(k: str) -> str:
    return ("…" + k[-4:]) if k and len(k) >= 4 else ("…" if k else "")


_MODEL_SELECT = """m.key, m.display_name, m.provider, m.kind, m.base_url, m.upstream_model,
        m.api_key, m.api_version, m.extra_headers, m.inputs, m.enabled, m.open_to_all,
        m.context_window, m.max_output_tokens, m.created_at::text, m.org_id"""


def _dict_of(v) -> dict:
    if isinstance(v, dict):
        return v
    if isinstance(v, str):
        try:
            d = json.loads(v)
            return d if isinstance(d, dict) else {}
        except ValueError:
            return {}
    return {}


def _open_model(con, r):
    """A model row with its API key and header values decrypted (stored sealed,
    see crypto_vault.seal_value). A value that can't be opened reads as unset,
    so the page shows 'no key' and asks for it again rather than failing."""
    if r is None:
        return None
    org = str(r[15]) if r[15] else _vault.PLATFORM_ORG_ID
    r = list(r)
    try:
        r[6] = _vault.open_value(con, org, r[6] or "")
    except _vault.VaultError:
        r[6] = ""
    try:
        r[8] = _vault.open_headers(con, org, _dict_of(r[8]))
    except _vault.VaultError:
        r[8] = {}
    return tuple(r)


def _public_model(r, usage: dict, grants: dict) -> dict:
    (key, name, provider, kind, base, up, api_key, ver, hdrs, inputs, enabled, open_all,
     cw, mo, created, org_id) = r
    hdrs = _dict_of(hdrs)
    return {
        "key": key, "label": name, "display_name": name,
        "provider": provider or mc.infer_provider(kind, base),
        "kind": kind, "base_url": base, "model_id": up, "upstream_model": up,
        "api_key": mc.MASK if api_key else "", "api_key_hint": _hint(api_key),
        "api_key_masked": _mask(api_key),
        "api_version": ver, "extra_headers": {k: mc.MASK for k in hdrs},
        "inputs": inputs or "", "enabled": bool(enabled), "open_to_all": bool(open_all),
        "access": "org" if open_all else "selected",
        "context_window": cw, "max_output_tokens": mo, "created_at": created,
        "shared": org_id is None, "editable": org_id is not None,
        "usage": usage.get(key, {"tin": 0, "tout": 0, "users": 0}),
        "granted_users": grants.get(key, 0),
    }


def _list_models(con, oid: str) -> dict:
    rows = con.run(
        f"""select {_MODEL_SELECT} from kryex.gateway_models m
             where m.org_id = cast(:o as uuid) or m.org_id is null
             order by lower(m.display_name), m.key""", o=oid)
    keys = [r[0] for r in rows]
    usage, grants = {}, {}
    if keys:
        usage = {r[0]: {"tin": int(r[1] or 0), "tout": int(r[2] or 0), "users": int(r[3] or 0)}
                 for r in con.run(
            f"""select u.model, sum(u.tokens_in), sum(u.tokens_out), count(distinct u.user_id)
                  from kryex.gateway_usage u join kryex.profiles p on p.user_id = u.user_id
                 where u.model = any(:ks) and {_ORG_SCOPE} group by u.model""",
            ks=keys, **_org_args(oid))}
        grants = {r[0]: int(r[1]) for r in con.run(
            f"""select a.model_key, count(*) from kryex.user_model_access a
                  join kryex.profiles p on p.user_id = a.user_id
                 where a.model_key = any(:ks) and {_ORG_SCOPE} group by a.model_key""",
            ks=keys, **_org_args(oid))}
    models = [_public_model(_open_model(con, r), usage, grants) for r in rows]
    if keys:
        dfl = {r[0]: r for r in con.run(
            "select key, default_limit_tokens, default_reset_hours from kryex.gateway_models where key = any(:ks)",
            ks=keys)}
        for m in models:
            d = dfl.get(m["key"])
            m["default_limit_tokens"] = int(d[1]) if d and d[1] else None
            m["default_reset_hours"] = int(d[2]) if d and d[1] else None
    # Effort: the levels the model offers (effort_caps.py, from the row itself; OpenRouter
    # models use the gateway's cached catalogue), plus this model's own admin settings
    # (migration 052; read separately and defensively, see policy.model_effort_settings).
    #   levels           what the model supports, low -> high
    #   allowed          the per-model restriction, or None (every level)
    #   default          the per-model default level, or '' (automatic)
    #   provider_default what the provider does when nothing is sent
    # Org/person restrictions are not applied here: they are per person.
    per_model = _model_policy.model_effort_settings(con, keys)
    for m in models:
        m["effort"] = _model_effort_view(m, per_model.get(m["key"]))
    return {"models": models,
            "supported_providers": sorted(mc.PROVIDERS),
            "unsupported_providers": mc.NOT_SUPPORTED}


def _model_effort_spec(m: dict):
    """The effort spec effort_caps gives this model (None = no effort control). Never raises."""
    try:
        from . import gateway as _gw
        return _gw._effort_spec(m.get("kind"), m.get("provider"), m.get("base_url"),
                                m.get("upstream_model") or m.get("model_id"))
    except Exception:
        return None


def _model_effort_view(m: dict, saved) -> dict | None:
    spec = _model_effort_spec(m)
    levels = list((spec or {}).get("levels") or [])
    if not levels:
        return None
    saved = saved or {}
    allowed = [l for l in (saved.get("allowed") or []) if l in levels] or None
    default = saved.get("default") or ""
    if default not in (allowed or levels):
        default = ""
    return {"levels": levels, "allowed": allowed, "default": default,
            "provider_default": spec.get("default") or levels[0]}


@router.get("/models")
def models(admin: dict = Depends(admin_auth)):
    with db() as con:
        return _list_models(con, _caller_org(con, admin))


def _own_model(con, oid: str, key: str):
    """The row for one of THIS org's models. 404 for anything else that is not visible to the
    caller, 403 for a shared (ownerless) model that only Kryex can change."""
    rows = con.run(
        f"""select {_MODEL_SELECT} from kryex.gateway_models m
             where m.key = :k and (m.org_id = cast(:o as uuid) or m.org_id is null)""", k=key, o=oid)
    if not rows:
        raise HTTPException(404, "model not found")
    if rows[0][15] is None:
        raise HTTPException(403, "This is a shared Kryex model. Only Kryex can change it.")
    return _open_model(con, rows[0])


def _assert_model_visible(con, oid: str, key: str, message: str = "model not found") -> None:
    """The model exists AND belongs to the caller's org (or is shared). Used before granting
    access or setting a quota, so one tenant can never wire its users to another tenant's model."""
    if not con.run(
            """select 1 from kryex.gateway_models
                where key = :k and (org_id = cast(:o as uuid) or org_id is null)""", k=key, o=oid):
        raise HTTPException(404, message)


def _model_prefix(con, oid: str) -> str:
    row = con.run("select name, settings from kryex.orgs where id = cast(:o as uuid)", o=oid)
    if not row:
        return "org"
    return str(_dict_of(row[0][1]).get("model_prefix") or row[0][0] or "org")


class ModelBody(BaseModel):
    """None = "not sent": on an update the stored value is kept. An explicit empty string means
    "cleared" (for the endpoint that means the provider's default)."""
    key: str = ""                       # empty = create a new model
    label: str | None = None
    display_name: str | None = None     # the old console's name for label
    provider: str = ""
    kind: str = ""                      # old console only: used to infer a provider when none is given
    model_id: str | None = None
    upstream_model: str | None = None   # the old console's name for model_id
    api_key: str = ""                   # empty or masked on update = keep the stored key
    base_url: str | None = None
    api_version: str | None = None
    extra_headers: dict | None = None   # a masked value keeps that header's stored value
    inputs: str | None = None           # text | image | image+pdf ('' = unknown)
    enabled: bool | None = None
    open_to_all: bool | None = None
    clone_from: str = ""                # add another model that shares this model's saved key


def _merge_headers(sent: dict, stored: dict) -> tuple[dict, str]:
    out = {}
    for name, val in (sent or {}).items():
        if val == mc.MASK:
            if name not in stored:
                return {}, f"Re-enter the value for the '{name}' header."
            out[name] = stored[name]
        else:
            out[name] = val
    return out, ""


def _save_model(con, oid: str, body: ModelBody, admin: dict) -> dict:
    existing = _own_model(con, oid, body.key) if body.key else None
    source = _own_model(con, oid, body.clone_from) if body.clone_from else None
    base_row = existing or source

    def sent(*vals, kept=""):
        for v in vals:
            if v is not None:
                return str(v).strip()
        return kept
    label = sent(body.label, body.display_name, kept=existing[1] if existing else "")
    model_id = sent(body.model_id, body.upstream_model, kept=existing[5] if existing else "")
    base_in = sent(body.base_url, kept=existing[4] if existing else "")
    ver_in = sent(body.api_version, kept=existing[7] if existing else "")
    was_provider = ((existing[2] or mc.infer_provider(existing[3], existing[4])) if existing else "")
    provider = (body.provider or was_provider
                or (mc.infer_provider(body.kind, body.base_url or "") if body.kind else "")).strip()
    if existing and body.provider and body.provider != was_provider:
        raise HTTPException(422, "Provider is fixed after creation. Add a new model instead.")
    stored_key = base_row[6] if base_row else ""
    stored_hdrs = _dict_of(base_row[8]) if base_row else {}
    typed = "" if body.api_key in ("", mc.MASK) else body.api_key.strip()
    api_key = typed or stored_key
    sent_hdrs = body.extra_headers if body.extra_headers is not None else {k: mc.MASK for k in stored_hdrs}
    headers, herr = _merge_headers(sent_hdrs, stored_hdrs)
    if herr:
        raise HTTPException(422, herr)
    inputs = body.inputs if body.inputs is not None else (existing[9] if existing else "")
    cfg = {"label": label, "provider": provider, "model_id": model_id, "api_key": api_key,
           "base_url": base_in, "api_version": ver_in, "extra_headers": headers,
           "inputs": inputs}
    err = mc.validate(cfg)
    if err:
        raise HTTPException(422, err)
    kind = mc.provider_kind(provider)
    base_url = mc.effective_base_url(provider, base_in)
    version = ver_in or (mc.PROVIDERS[provider].get("api_version", "") if provider == "azure-openai" else "")
    # Stored encrypted: the key and every header value (crypto_vault.seal_value).
    hdr_json = json.dumps(_vault.seal_headers(con, oid, headers))
    api_key = _vault.seal_value(con, oid, api_key)
    if existing:
        con.run("""update kryex.gateway_models set
                      display_name=:d, kind=:kd, provider=:pv, base_url=:b, upstream_model=:um,
                      api_key=:ak, api_version=:av, extra_headers=cast(:h as jsonb), inputs=:inp,
                      enabled=coalesce(:en, enabled), open_to_all=coalesce(:oa, open_to_all)
                    where key=:k and org_id = cast(:o as uuid)""",
                d=label, kd=kind, pv=provider, b=base_url, um=model_id, ak=api_key, av=version,
                h=hdr_json, inp=inputs, en=body.enabled, oa=body.open_to_all, k=body.key, o=oid)
        key, created = body.key, False
    else:
        taken = {r[0] for r in con.run("select key from kryex.gateway_models")}
        key = mc.new_model_key(_model_prefix(con, oid), label or model_id, taken)
        con.run("""insert into kryex.gateway_models
                     (key, display_name, kind, provider, base_url, upstream_model, api_key,
                      api_version, extra_headers, inputs, enabled, open_to_all, org_id)
                   values (:k,:d,:kd,:pv,:b,:um,:ak,:av,cast(:h as jsonb),:inp,:en,:oa,cast(:o as uuid))""",
                k=key, d=label, kd=kind, pv=provider, b=base_url, um=model_id, ak=api_key, av=version,
                h=hdr_json, inp=inputs or "",
                en=bool(body.enabled) if body.enabled is not None else False,
                oa=bool(body.open_to_all) if body.open_to_all is not None else True, o=oid)
        created = True
    _model_policy.audit_event(
        con, "admin", get_current_admin_email(admin),
        "model.created" if created else "model.updated",
        {"key": key, "provider": provider, "model_id": model_id}, org_id=oid)
    return {"ok": True, "key": key, "created": created}


@router.post("/models")
def upsert_model(body: ModelBody, admin: dict = Depends(admin_auth)):
    with db() as con:
        return _save_model(con, _caller_org(con, admin), body, admin)


def _models_changed(con, oid: str) -> None:
    """Everyone in the model's org hears that their model list changed: open apps re-read it on the manifest push instead
    of keeping a model that is gone until their next refresh. Never raises."""
    try:
        _model_policy.bump_manifests(con, [r[0] for r in con.run(
            f"select p.user_id::text from kryex.profiles p where {_ORG_SCOPE}", **_org_args(oid))])
    except Exception as e:
        log.warning("model change not pushed to org %s: %s", oid, e)


class ToggleBody(BaseModel):
    key: str
    enabled: bool | None = None
    open_to_all: bool | None = None


@router.post("/models/toggle")
def toggle_model(body: ToggleBody, admin: dict = Depends(admin_auth)):
    """Enable / disable a model, and choose who gets it while enabled: everyone in the org
    (open_to_all) or only the users granted it."""
    with db() as con:
        oid = _caller_org(con, admin)
        _own_model(con, oid, body.key)
        if body.enabled is not None:
            con.run("update kryex.gateway_models set enabled=:v where key=:k and org_id = cast(:o as uuid)",
                    v=body.enabled, k=body.key, o=oid)
        if body.open_to_all is not None:
            con.run("update kryex.gateway_models set open_to_all=:v where key=:k and org_id = cast(:o as uuid)",
                    v=body.open_to_all, k=body.key, o=oid)
        row = con.run("select enabled, open_to_all from kryex.gateway_models where key=:k", k=body.key)
        _model_policy.audit_event(
            con, "admin", get_current_admin_email(admin), "model.access_changed",
            {"key": body.key, "enabled": row[0][0], "open_to_all": row[0][1]}, org_id=oid)
        _models_changed(con, oid)
    return {"ok": True, "enabled": row[0][0], "open_to_all": row[0][1],
            "access": "org" if row[0][1] else "selected"}


class KeyBody(BaseModel):
    key: str


@router.post("/models/delete")
def delete_model(body: KeyBody, admin: dict = Depends(admin_auth)):
    """Remove one of this org's models. Per-user grants, quota overrides and pending access
    requests for it go with it (foreign keys). Past usage rows are kept as history."""
    with db() as con:
        oid = _caller_org(con, admin)
        row = _own_model(con, oid, body.key)
        n = con.run("select count(*) from kryex.user_model_access where model_key=:k", k=body.key)[0][0]
        con.run("delete from kryex.gateway_models where key=:k and org_id = cast(:o as uuid)", k=body.key, o=oid)
        _model_policy.audit_event(
            con, "admin", get_current_admin_email(admin), "model.deleted",
            {"key": body.key, "provider": row[2], "model_id": row[5], "grants_removed": int(n)}, org_id=oid)
        _models_changed(con, oid)
    return {"ok": True, "grants_removed": int(n)}


class ModelLimitsBody(BaseModel):
    key: str
    context_window: int | None = None       # tokens; null = unknown (clients learn it)
    max_output_tokens: int | None = None    # tokens; null = unknown


@router.post("/models/limits")
def set_model_limits(body: ModelLimitsBody, admin: dict = Depends(admin_auth)):
    """Declare a model's real context window / max output when it is known for certain (an
    override: clients normally learn it). A separate endpoint so create/update stays simple."""
    if body.context_window is not None and not (1000 <= body.context_window <= 10_000_000):
        raise HTTPException(422, "context_window must be between 1,000 and 10,000,000 tokens")
    if body.max_output_tokens is not None and not (256 <= body.max_output_tokens <= 1_000_000):
        raise HTTPException(422, "max_output_tokens must be between 256 and 1,000,000 tokens")
    with db() as con:
        oid = _caller_org(con, admin)
        _own_model(con, oid, body.key)
        con.run("""update kryex.gateway_models
                      set context_window=:cw, max_output_tokens=:mo
                    where key=:k and org_id = cast(:o as uuid)""",
                cw=body.context_window, mo=body.max_output_tokens, k=body.key, o=oid)
    return {"ok": True, "key": body.key, "context_window": body.context_window,
            "max_output_tokens": body.max_output_tokens}


class ModelQuotaBody(BaseModel):
    key: str
    limit_tokens: int | None = None    # per user; null or 0 = no default limit for this model
    reset_hours: int | None = None


@router.post("/models/quota")
def set_model_quota(body: ModelQuotaBody, admin: dict = Depends(admin_auth)):
    """A default token limit for every user of the org on this model (each user counts separately).
    A model with one is governed by it instead of the overall pool; a per-user override still wins."""
    lim = body.limit_tokens or None
    hrs = body.reset_hours if lim else None
    if lim is not None and not (1 <= lim <= 10**12):
        raise HTTPException(422, "limit_tokens must be a positive number")
    if lim is not None:
        hrs = 24 if hrs is None else hrs
        if not (1 <= hrs <= 24 * 365):
            raise HTTPException(422, "reset_hours must be between 1 and 8760")
    with db() as con:
        oid = _caller_org(con, admin)
        _own_model(con, oid, body.key)
        con.run("""update kryex.gateway_models set default_limit_tokens=:l, default_reset_hours=:h
                    where key=:k and org_id = cast(:o as uuid)""", l=lim, h=hrs, k=body.key, o=oid)
        _model_policy.audit_event(con, "admin", get_current_admin_email(admin), "model.quota.set",
                                  {"key": body.key, "limit_tokens": lim, "reset_hours": hrs}, org_id=oid)
    return {"ok": True, "key": body.key, "default_limit_tokens": lim, "default_reset_hours": hrs}


class ModelEffortBody(BaseModel):
    key: str
    levels: list[str] | None = None     # levels members may use on this model; null (or []) = every level it offers
    default: str = ""                   # level for members who haven't picked one; '' = automatic


# Canonical levels a model setting may name: effort_caps.LEVELS plus "on" for models that
# can only switch thinking on or off.
_MODEL_EFFORT_LEVELS = tuple(_effort_caps.LEVELS) + ("on",)


@router.post("/models/effort")
def set_model_effort(body: ModelEffortBody, admin: dict = Depends(admin_auth)):
    """Per-model effort settings (migration 052): which levels members may use on this model,
    and the level they get when they haven't picked one. Same ownership as every other model
    edit (_own_model): an org's admins edit their org's models, and Kryex staff edit Kryex's
    own free models because they are admins of policy.FREE_ORG. Touches only the two effort
    columns. Org and per-person effort policy still narrows this per person."""
    levels = _validate_effort_levels(body.levels, "levels", _MODEL_EFFORT_LEVELS) or None
    default = (body.default or "").strip().lower()
    if default and default not in _MODEL_EFFORT_LEVELS:
        raise HTTPException(422, f"default must be one of {list(_MODEL_EFFORT_LEVELS)} or empty (automatic)")
    if default and levels and default not in levels:
        raise HTTPException(422, "The default level must be one of the levels you allow.")
    with db() as con:
        oid = _caller_org(con, admin)
        row = _own_model(con, oid, body.key)
        spec = _model_effort_spec({"kind": row[3], "provider": row[2] or mc.infer_provider(row[3], row[4]),
                                   "base_url": row[4], "upstream_model": row[5]})
        offered = list((spec or {}).get("levels") or [])
        # Only checked when we know what the model offers (an OpenRouter model whose catalogue
        # isn't loaded yet has no spec): the gateway narrows to what it supports anyway.
        if offered:
            extra = [l for l in (levels or []) + ([default] if default else []) if l not in offered]
            if extra:
                raise HTTPException(422, f"This model doesn't offer {sorted(set(extra))}. It offers {offered}.")
        if not _model_policy.has_model_effort_columns(con):
            raise HTTPException(503, "Per-model effort settings need database migration 052 "
                                     "(migrations/052_model_effort.sql). Nothing was changed.")
        con.run("""update kryex.gateway_models
                      set effort_levels = cast(:lv as text[]), effort_default = :d
                    where key = :k and org_id = cast(:o as uuid)""",
                lv=levels, d=default, k=body.key, o=oid)
        _model_policy.audit_event(con, "admin", get_current_admin_email(admin), "model.effort.set",
                                  {"key": body.key, "levels": levels, "default": default}, org_id=oid)
        # Everyone in the model's org gets the change now (the app re-syncs its model list on
        # the manifest push), not when some timer next runs.
        try:
            _model_policy.bump_manifests(con, [r[0] for r in con.run(
                "select user_id::text from kryex.profiles where org_id = cast(:o as uuid)", o=oid)])
        except Exception:
            pass
    return {"ok": True, "key": body.key, "levels": levels, "default": default}


def _resolve_cfg(con, oid: str, key: str, m: dict) -> dict:
    """The config to test or search with: what is typed on the page, with anything left blank
    or masked filled in from the saved model (so 'Test' works on a model whose key you never
    re-typed). The secret itself never leaves the server."""
    m = m or {}
    base = _own_model(con, oid, key) if key else None
    stored_hdrs = _dict_of(base[8]) if base else {}
    cfg = {"provider": (base[2] or mc.infer_provider(base[3], base[4])) if base else "",
           "model_id": base[5] if base else "", "api_key": base[6] if base else "",
           "base_url": base[4] if base else "", "api_version": base[7] if base else "",
           "extra_headers": dict(stored_hdrs), "inputs": base[9] if base else ""}
    for k in ("provider", "model_id", "base_url", "api_version"):
        if str(m.get(k) or "").strip():
            cfg[k] = str(m[k]).strip()
    if not cfg["model_id"] and str(m.get("upstream_model") or "").strip():
        cfg["model_id"] = str(m["upstream_model"]).strip()
    if m.get("api_key") not in (None, "", mc.MASK):
        cfg["api_key"] = str(m["api_key"]).strip()
    if isinstance(m.get("extra_headers"), dict):
        merged, herr = _merge_headers(m["extra_headers"], stored_hdrs)
        if herr:
            raise HTTPException(422, herr)
        cfg["extra_headers"] = merged
    return cfg


class ModelTestBody(BaseModel):
    key: str = ""                # a saved model to fill blanks and masked values from
    model: dict = {}


@router.post("/models/test")
def test_model(body: ModelTestBody, admin: dict = Depends(admin_auth)):
    """Send a tiny 'Hi' to the provider exactly as the gateway would. Runs from the server
    (never the browser), and only to public endpoints."""
    with db() as con:
        cfg = _resolve_cfg(con, _caller_org(con, admin), body.key or str((body.model or {}).get("key") or ""), body.model)
    return mc.test_connection(cfg)      # the network call happens after the database is released


class ModelDiscoverBody(BaseModel):
    key: str = ""
    provider: str = ""
    api_key: str = ""
    base_url: str = ""
    extra_headers: dict | None = None


@router.post("/models/discover")
def discover_models(body: ModelDiscoverBody, admin: dict = Depends(admin_auth)):
    """'Search models': ask the provider for its own list (no chat call, no tokens spent)."""
    with db() as con:
        cfg = _resolve_cfg(con, _caller_org(con, admin), body.key,
                           {"provider": body.provider, "api_key": body.api_key, "base_url": body.base_url,
                            **({"extra_headers": body.extra_headers} if body.extra_headers is not None else {})})
    return mc.discover_models(cfg)


# ── Per-model usage (the LLM config page's usage view) ──────────────────────────────────────
# One model's usage for the CALLER'S org, over a date range, optionally for one user. Only this org's
# users are ever counted (the same profile scope every other admin query uses), a user id from another
# org is a 404, and a model of another org is a 404. Days are UTC. A single day is shown by the hour.
def _parse_day(v: str, name: str) -> date:
    try:
        return date.fromisoformat(v)
    except Exception:
        raise HTTPException(422, f"{name} must be a date like 2026-09-25")


def _usage_payload(con, oid: str, key: str, d_start: date, d_end: date, bucket: str, user) -> dict:
    args = dict(m=key, s=d_start.isoformat(), e=(d_end + timedelta(days=1)).isoformat(), **_org_args(oid))
    who = ""
    if user:
        who = " and u.user_id = cast(:usr as uuid)"
        args["usr"] = user["user_id"]
    frm = f"""from kryex.gateway_usage u join kryex.profiles p on p.user_id = u.user_id
               where u.model = :m and u.ts >= cast(:s as timestamp) at time zone 'utc'
                 and u.ts < cast(:e as timestamp) at time zone 'utc' and {_ORG_SCOPE}{who}"""
    fmt = "%Y-%m-%dT%H" if bucket == "hour" else "%Y-%m-%d"
    got = {r[0].strftime(fmt): (int(r[1] or 0), int(r[2] or 0), int(r[3] or 0)) for r in con.run(
        f"""select date_trunc('{bucket}', u.ts at time zone 'utc'), sum(u.tokens_in), sum(u.tokens_out), count(*)
             {frm} group by 1 order by 1""", **args)}
    series, t_in, t_out, t_req = [], 0, 0, 0
    if bucket == "hour":
        slots = [datetime(d_start.year, d_start.month, d_start.day, h) for h in range(24)]
    else:
        slots = [datetime(d_start.year, d_start.month, d_start.day) + timedelta(days=i)
                 for i in range((d_end - d_start).days + 1)]
    for t in slots:
        i, o, n = got.get(t.strftime(fmt), (0, 0, 0))
        series.append({"t": t.strftime(fmt), "input": i, "output": o, "requests": n})
        t_in += i; t_out += o; t_req += n
    meta = con.run(f"""select max(u.ts), count(*) filter (where u.status <> 'ok') {frm}""", **args)[0]
    everyone = con.run(
        f"""select u.user_id, p.email, sum(u.tokens_in + u.tokens_out), count(*)
              from kryex.gateway_usage u join kryex.profiles p on p.user_id = u.user_id
             where u.model = :m and u.ts >= cast(:s as timestamp) at time zone 'utc'
               and u.ts < cast(:e as timestamp) at time zone 'utc' and {_ORG_SCOPE}
             group by 1, 2 order by 3 desc limit 200""",
        **{k: v for k, v in args.items() if k != "usr"})
    # What prompts to this model were made of: averages over the measured calls in the window only. Separate
    # and defensive, like the gateway's own write: a database without migration 019 has nothing to show.
    overhead = None
    try:
        o = con.run(f"""select count(*), avg(u.sys_tools_tokens), avg(u.sys_prompt_tokens), avg(u.mcp_tools_tokens), avg(u.tokens_in)
                          {frm} and u.status = 'ok' and u.sys_prompt_tokens is not null""", **args)[0]
        if o[0]:
            overhead = {"measured": int(o[0]), "system_tools": round(float(o[1] or 0)), "system_prompt": round(float(o[2] or 0)),
                        "mcp_tools": round(float(o[3] or 0)), "avg_input": round(float(o[4] or 0))}
    except Exception:
        overhead = None
    allt = con.run(f"""select sum(u.tokens_in), sum(u.tokens_out), count(*)
                         from kryex.gateway_usage u join kryex.profiles p on p.user_id = u.user_id
                        where u.model = :m and {_ORG_SCOPE}{who}""",
                   **{k: v for k, v in args.items() if k not in ("s", "e")})[0]
    return {
        "model": key, "start": d_start.isoformat(), "end": d_end.isoformat(), "bucket": bucket, "tz": "UTC", "user": user,
        "users": [{"user_id": str(r[0]), "email": r[1], "tokens": int(r[2] or 0), "requests": int(r[3])} for r in everyone],
        "totals": {"input": t_in, "output": t_out, "tokens": t_in + t_out, "requests": t_req, "errors": int(meta[1] or 0),
                   "last_used": meta[0].isoformat() if meta[0] else None},
        "series": series, "overhead": overhead,
        "all_time": {"input": int(allt[0] or 0), "output": int(allt[1] or 0), "tokens": int((allt[0] or 0) + (allt[1] or 0)),
                     "requests": int(allt[2] or 0)},
    }


@router.get("/models/usage")
def model_usage(key: str, start: str = "", end: str = "", user_id: str = "", admin: dict = Depends(admin_auth)):
    today = datetime.utcnow().date()
    d_end = _parse_day(end, "end") if end else today
    d_start = _parse_day(start, "start") if start else d_end - timedelta(days=13)
    if d_end > today:
        d_end = today
    if d_start > d_end:
        raise HTTPException(422, "start must be on or before end")
    if (d_end - d_start).days > 365:
        raise HTTPException(422, "Pick a range of at most 366 days")
    with db() as con:
        oid = _caller_org(con, admin)
        _assert_model_visible(con, oid, key)
        user = None
        if user_id:
            _assert_user_in_org(con, user_id, oid)
            row = con.run("select email from kryex.profiles where user_id = cast(:u as uuid)", u=user_id)
            user = {"user_id": user_id, "email": row[0][0]}
        return _usage_payload(con, oid, key, d_start, d_end, "hour" if d_start == d_end else "day", user)


# ── Per-user access grants ───────────────────────────────────────────────────
class GrantBody(BaseModel):
    user_id: str
    model_key: str


def _auto_resolve_requests(con, user_id: str, model_key: str, detail: str = "You now have access to it.",
                           kind: str = "access", mode: str = "access", amount=None, admin: dict | None = None):
    """Granting access, or raising a limit, for (user, model) implicitly answers the pending request
    it is the answer to -- the admin shouldn't have to separately dismiss it too. Only the matching
    KIND (migration 054): granting access answers an access request, never a request for more usage
    (the person already had access and their limit would not move -- the bug this replaced). The
    user is told by email, but only if there really was a request waiting (a plain grant sends
    nothing), and their Kryex Code learns at once (manifest push)."""
    if quota_mod.has_more_usage_schema(con):
        answered = con.run("""update kryex.access_requests set status='granted', resolved_at=now(),
                     resolved_by='admin', decided_mode=:md, decided_amount=:a
                   where user_id=:u and model_key=:m and status='pending' and kind=:k returning id""",
                u=user_id, m=model_key, k=kind, md=mode, a=amount)
    else:
        answered = con.run("""update kryex.access_requests set status='granted', resolved_at=now(),
                     resolved_by='admin'
                   where user_id=:u and model_key=:m and status='pending' returning id""",
                u=user_id, m=model_key)
    for r in answered or []:
        notify.request_answered(con, user_id, model_key, r[0], True, detail, kind=kind)
        _model_policy.audit_event(con, "admin", get_current_admin_email(admin), f"model_request.{mode}",
                                  {"request_id": r[0], "user_id": user_id, "model_key": model_key, "kind": kind,
                                   "amount": amount})
    if answered:
        _tell_desktop(con, user_id, [r[0] for r in answered], "granted")
    return len(answered or [])


def _tell_desktop(con, user_id: str, request_ids, status: str):
    """The person's Kryex Code learns about a decision at once: the manifest push makes it re-check
    their requests (and re-sync model limits); the typed event says which request."""
    try:
        _model_policy.bump_manifest(con, user_id)
    except Exception:
        pass
    for rid in request_ids or []:
        try:
            _model_policy.notify_user_event(user_id, {"type": "model_request", "id": rid, "status": status})
        except Exception:
            pass


@router.post("/access/grant")
def grant(body: GrantBody, admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        _assert_user_in_org(con, body.user_id, oid)
        _assert_model_visible(con, oid, body.model_key)
        added = con.run("""insert into kryex.user_model_access(user_id, model_key)
                   values (:u,:m) on conflict do nothing returning user_id""",
                u=body.user_id, m=body.model_key)
        answered = _auto_resolve_requests(con, body.user_id, body.model_key, admin=admin)
        # A model added on the admin's own initiative: tell the user (a grant that answered a request already did).
        if added and not answered:
            notify.model_access(con, body.user_id, body.model_key)
    return {"ok": True}


@router.post("/access/revoke")
def revoke(body: GrantBody, admin: dict = Depends(admin_auth)):
    with db() as con:
        _assert_user_in_org(con, body.user_id, _caller_org(con, admin))
        con.run("delete from kryex.user_model_access where user_id=:u and model_key=:m",
                u=body.user_id, m=body.model_key)
    return {"ok": True}


# ── Usage & coupons overview ─────────────────────────────────────────────────
@router.get("/usage/summary")
def usage_summary(days: int = 14, partner: str = "", client: str = "", surface: str = "",
                  admin: dict = Depends(admin_auth)):
    since = date.today() - timedelta(days=max(1, min(days, 90)))
    from . import client_filter as _cf
    client = _cf.norm_client(client)
    surface = _cf.norm_surface(surface, client)
    with db() as con:
        oid = _caller_org(con, admin)
        # partner: only that design-partner group's accounts (app/partner_groups.py); an unknown group matches no one.
        pscope, pargs = "", {}
        if partner:
            from . import partner_groups as _pg
            pscope = " and g.user_id = any(cast(:pids as uuid[]))"
            pargs = {"pids": _pg.member_ids(con, partner) or ["00000000-0000-0000-0000-000000000000"]}
        # client: the desktop app or Kryex on the web (app/client_filter.py); surface: Chat or Code, web only.
        have = _cf.has_column(con, "gateway_usage", "client")
        cscope, cargs = _cf.usage_scope(client, surface) if have else ("", {})
        split_where = f"{_ORG_SCOPE}{pscope}{_cf.usage_scope(client)[0] if have else ''}"   # the split ignores Chat/Code
        pscope, pargs = pscope + cscope, {**pargs, **cargs}
        # Both halves join through profiles purely to scope by org --
        # gateway_usage itself carries no org_id, the user who generated
        # each row is what places it in a tenant.
        daily = con.run(f"""select g.ts::date::text, g.model,
                                  sum(g.tokens_in+g.tokens_out), count(*)
                             from kryex.gateway_usage g
                             join kryex.profiles p on p.user_id = g.user_id
                            where g.ts >= :s and {_ORG_SCOPE}{pscope}
                            group by 1,2 order by 1,2""", s=since, **_org_args(oid), **pargs)
        recent = con.run(f"""select g.ts::text, p.email, g.model, g.tokens_in,
                                   g.tokens_out, g.duration_ms, g.status
                              from kryex.gateway_usage g
                              join kryex.profiles p on p.user_id = g.user_id
                             where {_ORG_SCOPE}{pscope}
                             order by g.ts desc limit 50""", **_org_args(oid), **pargs)
        cinfo = _client_view(con, client, surface, since, split_where, {**_org_args(oid), **pargs})
    return {"daily": [{"day": r[0], "model": r[1], "tokens": r[2], "requests": r[3]}
                      for r in daily],
            "recent": [{"ts": r[0], "email": r[1], "model": r[2], "tokens_in": r[3],
                        "tokens_out": r[4], "duration_ms": r[5], "status": r[6]}
                       for r in recent],
            "client": cinfo}


@router.get("/clients/people")
def client_people(admin: dict = Depends(admin_auth)):
    """Desktop | Web in the console (app/client_filter.py): which app each of this org's people uses, and how many Chat
    and Code sessions their web machine lists. Read-only; this org's people only."""
    from . import client_filter as _cf
    with db() as con:
        oid = _caller_org(con, admin)
        return {"people": _cf.people(con, oid), **_cf.info(con)}


def _client_view(con, client: str, surface: str, since, where: str, args: dict) -> dict:
    """What a Desktop|Web usage view says next to its numbers (app/client_filter.py): the app and mode shown, when
    calls started recording their app (older rows are estimated from the person's devices), and, in Web mode, how
    the calls split into Chat / Code / not said."""
    from . import client_filter as _cf
    out = {"client": client, "surface": surface, **_cf.info(con)}
    if client == "web" and _cf.has_column(con, "gateway_usage", "surface"):
        split = {"chat": 0, "code": 0, "unknown": 0}
        for sf, n in con.run(f"""select coalesce(g.surface, 'unknown'), count(*)
                                   from kryex.gateway_usage g
                                   join kryex.profiles p on p.user_id = g.user_id
                                  where g.ts >= :cv_s and {where}
                                  group by 1""", cv_s=since, **args):
            split[sf if sf in split else "unknown"] += int(n)
        out["surfaces"] = split
    return out


# ── Tier / entitlements ──────────────────────────────────────────────────────
class EntitlementBody(BaseModel):
    user_id: str
    tier: str                  # free | pro | enterprise
    days: int | None = None    # None = no expiry


@router.post("/entitlements/set")
def set_entitlement(body: EntitlementBody, admin: dict = Depends(admin_auth)):
    if body.tier not in QUOTA_CLASSES:
        raise HTTPException(422, f"tier must be one of {list(QUOTA_CLASSES)}")
    if body.days is not None and body.days < 1:
        raise HTTPException(422, "days must be >= 1")
    with db() as con:
        _assert_user_in_org(con, body.user_id, _caller_org(con, admin))
        if body.days:
            con.run("""insert into kryex.entitlements(user_id, tier, source, ends_at)
                       values (:u, :t, 'manual', now() + make_interval(days => :d))""",
                    u=body.user_id, t=body.tier, d=body.days)
        else:
            con.run("""insert into kryex.entitlements(user_id, tier, source, ends_at)
                       values (:u, :t, 'manual', null)""",
                    u=body.user_id, t=body.tier)
        tier = current_tier(con, body.user_id)
        try:
            from datetime import timezone as _tz
            until = (datetime.now(_tz.utc) + timedelta(days=body.days)).strftime("%Y-%m-%d") if body.days else ""
            notify.plan_changed(notify.user_email(con, body.user_id), tier, until, "admin")
        except Exception:
            pass
    return {"ok": True, "tier": tier}


# ── Per-user daily quota (tier-based, global) ────────────────────────────────
class UserIdBody(BaseModel):
    user_id: str


@router.post("/quota/reset-today")
def reset_today(body: UserIdBody, admin: dict = Depends(admin_auth)):
    """Zero out today's global tier-quota counter and the overall pool's window -- an immediate
    one-time unblock, independent of any per-model limit below."""
    with db() as con:
        _assert_user_in_org(con, body.user_id, _caller_org(con, admin))
        con.run("delete from kryex.user_pool_usage where user_id=:u", u=body.user_id)
        con.run("""insert into kryex.quota_counters(user_id, day, tokens_used)
                   values (:u, current_date, 0)
                   on conflict (user_id, day) do update set tokens_used = 0""",
                u=body.user_id)
    return {"ok": True}


# ── Per-user, per-model quota overrides ──────────────────────────────────────
@router.get("/users/{user_id}/quota")
def user_quota(user_id: str, admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        _assert_user_in_org(con, user_id, oid)
        tier = current_tier(con, user_id)
        global_used = con.run(
            "select coalesce(tokens_used,0) from kryex.quota_counters "
            "where user_id=:u and day=current_date", u=user_id)
        overrides = con.run(
            """select model_key, limit_tokens, reset_hours, window_start::text,
                      tokens_used, updated_at::text, updated_by
                 from kryex.user_model_quota where user_id=:u order by model_key""",
            u=user_id)
        pool = quota_mod.pool_state(con, user_id)
        keys = [r[0] for r in con.run(
            "select key from kryex.gateway_models where org_id = cast(:o as uuid) or org_id is null", o=oid)]
        eff = quota_mod.states(con, user_id, keys)
        # Top-ups ("2 of 5 used today") and the design-partner plan that governs this person, when there is one.
        topups, plan = {}, None
        try:
            from . import auto_usage as _auto_usage, partner_groups as _pg
            porg = con.run("select coalesce(org_id, cast(:d as uuid))::text from kryex.profiles where user_id = cast(:u as uuid)",
                           u=user_id, d=_model_policy.DEFAULT_ORG)
            topups = _auto_usage.topup_statuses(con, user_id, porg[0][0] if porg else oid,
                                                {k: v for k, v in eff.items() if v["scope"] != "pool"})
            plan = _pg.member_plan(con, user_id)
        except Exception:
            pass
        person = _person_models(con, user_id, oid)
    return {
        **person,
        "tier": tier,
        "tier_quota": pool["limit"],
        "tokens_today": global_used[0][0] if global_used else 0,
        "pool": {"limit": pool["limit"], "used": pool["used"], "mode": pool["mode"],
                 "hours": pool["hours"], "source": pool["source"], "reset_at": pool["reset_at"].isoformat()},
        "effective": {k: {"scope": v["scope"], "limit": v["limit"], "used": v["used"], "hours": v["hours"],
                          "reset_at": v["reset_at"].isoformat(), "base_limit": v.get("base_limit", v["limit"]),
                          "bonus": int(v.get("bonus") or 0)} for k, v in eff.items()},
        "overrides": [{"model_key": r[0], "limit_tokens": r[1], "reset_hours": r[2],
                       "window_start": r[3], "tokens_used": r[4], "updated_at": r[5], "updated_by": r[6]}
                      for r in overrides],
        "topups": topups,
        "plan": ({"slug": plan["slug"], "name": plan["name"], "models": plan["models"],
                  "free_plan_exempt": plan["free_plan_exempt"]} if plan else None),
    }


def _person_models(con, user_id: str, oid: str) -> dict:
    """For the person panel: the models this person can really use now (enabled, and open to their org or granted to
    them), the enabled ones staff could still grant, their free usage in dollars (app/free_credit.py), and their own
    keys with what they spend on them. Never raises: a missing piece is left out."""
    out = {"usable": [], "grantable": [], "model_names": {}, "credit": None, "own": {"keys": [], "by_model": [], "spend": {}}}
    try:
        from . import gateway as _gw
        for r in _gw._allowed_models(con, user_id):
            out["usable"].append(r[0]); out["model_names"][r[0]] = r[1] or r[0]
        for k, name in con.run(
                """select key, display_name from kryex.gateway_models
                    where enabled and not open_to_all and (org_id = cast(:o as uuid) or org_id is null) order by key""", o=oid):
            if k not in out["usable"]:
                out["grantable"].append(k); out["model_names"][k] = name or k
    except Exception:
        pass
    try:
        from . import free_credit as _fc
        c = _fc.snapshot(con, user_id)
        if c and any(k in c["models"] for k in out["usable"]):
            out["credit"] = c
    except Exception:
        pass
    try:
        for prov, label, hint, models, last_used, via, kind in con.run(
                """select provider, label, hint, models, last_used_at, via, kind from kryex.user_api_keys
                    where user_id = cast(:u as uuid) order by created_at""", u=user_id):
            ms = models if isinstance(models, list) else (json.loads(models) if isinstance(models, str) and models.strip()[:1] == "[" else [])
            out["own"]["keys"].append({"provider": prov or "", "label": label or "", "hint": hint or "", "via": via or "", "kind": kind or "",
                                       "models": [str((m.get("id") or m.get("model") or "") if isinstance(m, dict) else m) for m in ms][:60],
                                       "last_used_at": last_used.isoformat() if hasattr(last_used, "isoformat") else last_used})
    except Exception:
        pass
    try:
        for model, prov, n, usd, last in con.run(
                """select model, provider, count(*), coalesce(sum(coalesce(cost_usd, calc_cost_usd, 0)), 0), max(ts)
                     from kryex.own_key_usage where user_id = cast(:u as uuid) and ts > now() - interval '30 days'
                    group by 1, 2 order by 4 desc, 3 desc limit 50""", u=user_id):
            out["own"]["by_model"].append({"model": model or "", "provider": prov or "", "calls": int(n), "usd": round(float(usd or 0), 6),
                                           "last": last.isoformat() if hasattr(last, "isoformat") else last})
        r = con.run("""select coalesce(sum(case when ts > now() - interval '1 day' then coalesce(cost_usd, calc_cost_usd, 0) end), 0),
                              coalesce(sum(case when ts > now() - interval '7 days' then coalesce(cost_usd, calc_cost_usd, 0) end), 0),
                              coalesce(sum(coalesce(cost_usd, calc_cost_usd, 0)), 0)
                         from kryex.own_key_usage where user_id = cast(:u as uuid) and ts > now() - interval '30 days'""", u=user_id)
        out["own"]["spend"] = {"day": round(float(r[0][0]), 6), "week": round(float(r[0][1]), 6), "month": round(float(r[0][2]), 6)}
    except Exception:
        pass
    return out


class PersonFreeCreditBody(BaseModel):
    action: str                        # "extra": add `usd` to the running window | "daily": own amount (usd None = everyone's) | "reset"
    usd: float | None = None


@router.post("/users/{user_id}/free-credit")
def user_free_credit(user_id: str, body: PersonFreeCreditBody, admin: dict = Depends(admin_auth)):
    """One person's free usage (Kryex's own organizations only): give more for today, set their own daily amount, or
    start them over. Audited; their next request sees it."""
    from . import free_credit as _fc
    with db() as con:
        oid = _caller_org(con, admin)
        _assert_user_in_org(con, user_id, oid)
        if oid not in (_model_policy.FREE_ORG, _model_policy.DEFAULT_ORG):
            raise HTTPException(403, "Free usage belongs to Kryex's own organizations.")
        rule = _fc.settings(con)
        actor = (admin or {}).get("email", "") or (admin or {}).get("sub", "")
        try:
            if body.action == "extra":
                _fc.add_extra(con, user_id, body.usd, rule)
            elif body.action == "daily":
                _fc.set_daily(con, user_id, body.usd, actor)
            elif body.action == "reset":
                _fc.reset(con, user_id)
            else:
                raise HTTPException(422, "action must be extra, daily or reset")
        except ValueError as e:
            raise HTTPException(422, f"Amount must be {e}.")
        _model_policy.audit_event(con, "admin", actor, "free_credit.person_updated",
                                  {"user_id": user_id, "action": body.action, "usd": body.usd}, org_id=oid)
        return {"ok": True, "credit": _fc.snapshot(con, user_id)}


class QuotaOverrideBody(BaseModel):
    user_id: str
    model_key: str
    limit_tokens: int          # 0 = unlimited
    reset_hours: int = 24


@router.post("/quota/override")
def set_quota_override(body: QuotaOverrideBody, admin: dict = Depends(admin_auth)):
    if body.limit_tokens < 0:
        raise HTTPException(422, "limit_tokens must be >= 0")
    if body.reset_hours < 1:
        raise HTTPException(422, "reset_hours must be >= 1")
    with db() as con:
        oid = _caller_org(con, admin)
        _assert_user_in_org(con, body.user_id, oid)
        _assert_model_visible(con, oid, body.model_key, f"Unknown model '{body.model_key}'")
        # What the limit was before, to tell "raised" (worth an email) from "lowered" (not).
        try:
            prev = quota_mod.states(con, body.user_id, [body.model_key])[body.model_key]["limit"]
        except Exception:
            prev = None
        # Setting/extending a limit is meant to unblock the user right away —
        # start a fresh window rather than carrying over old usage.
        con.run("""insert into kryex.user_model_quota
                     (user_id, model_key, limit_tokens, reset_hours, window_start,
                      tokens_used, updated_by)
                   values (:u,:m,:lt,:rh,now(),0,'admin')
                   on conflict (user_id, model_key) do update set
                     limit_tokens=:lt, reset_hours=:rh, window_start=now(),
                     tokens_used=0, updated_at=now(), updated_by='admin'""",
                u=body.user_id, m=body.model_key, lt=body.limit_tokens, rh=body.reset_hours)
        quota_mod.end_bonuses(con, body.user_id, body.model_key)   # fresh window: extra given for the old one ends
        raised = prev is not None and prev != 0 and (body.limit_tokens == 0 or body.limit_tokens > prev)
        answered = 0
        if raised or not quota_mod.has_more_usage_schema(con):
            answered = _auto_resolve_requests(con, body.user_id, body.model_key, _raise_detail(body.limit_tokens),
                                              kind="more_usage", mode="raise", amount=body.limit_tokens, admin=admin)
        if raised and not answered:
            notify.limit_raised(con, body.user_id, body.model_key)
            try:
                _model_policy.bump_manifest(con, body.user_id)
            except Exception:
                pass
    return {"ok": True}


class QuotaModelBody(BaseModel):
    user_id: str
    model_key: str


@router.post("/quota/override/clear")
def clear_quota_override(body: QuotaModelBody, admin: dict = Depends(admin_auth)):
    """Remove the override entirely — the user reverts to the tier-based
    global daily quota for this model, same as before it was ever set."""
    with db() as con:
        _assert_user_in_org(con, body.user_id, _caller_org(con, admin))
        con.run("delete from kryex.user_model_quota where user_id=:u and model_key=:m",
                u=body.user_id, m=body.model_key)
    return {"ok": True}


@router.post("/quota/override/reset")
def reset_quota_override(body: QuotaModelBody, admin: dict = Depends(admin_auth)):
    """Reset the usage window now without changing the configured limit/interval."""
    with db() as con:
        _assert_user_in_org(con, body.user_id, _caller_org(con, admin))
        n = con.run("""update kryex.user_model_quota
                          set tokens_used=0, window_start=now(), updated_at=now()
                        where user_id=:u and model_key=:m returning user_id""",
                    u=body.user_id, m=body.model_key)
    if not n:
        raise HTTPException(404, "No override exists for this user/model")
    return {"ok": True}


@router.post("/quota/reset")
def reset_model_usage(body: QuotaModelBody, admin: dict = Depends(admin_auth)):
    """Restart this person's usage window on one model now, whatever governs it: their own limit, the model's default,
    or (for a model without either) their overall shared limit -- which restarts it for every model it covers. The
    limits themselves don't change. Extra given for the old window ends with it."""
    with db() as con:
        oid = _caller_org(con, admin)
        _assert_user_in_org(con, body.user_id, oid)
        _assert_model_visible(con, oid, body.model_key, f"Unknown model '{body.model_key}'")
        scope = quota_mod.states(con, body.user_id, [body.model_key])[body.model_key]["scope"]
        if scope == "override":
            con.run("""update kryex.user_model_quota set tokens_used = 0, window_start = now(), updated_at = now()
                        where user_id = :u and model_key = :m""", u=body.user_id, m=body.model_key)
            quota_mod.end_bonuses(con, body.user_id, body.model_key)
        elif scope == "model":
            con.run("delete from kryex.user_model_window where user_id = :u and model_key = :m",
                    u=body.user_id, m=body.model_key)
            quota_mod.end_bonuses(con, body.user_id, body.model_key)
        else:
            con.run("delete from kryex.user_pool_usage where user_id = :u", u=body.user_id)
        _model_policy.audit_event(con, "admin", admin.get("email") or "admin", "quota.usage_reset",
                                  {"user_id": body.user_id, "model_key": body.model_key, "scope": scope}, org_id=oid)
        try:
            _model_policy.bump_manifest(con, body.user_id)
        except Exception:
            pass
    return {"ok": True, "scope": scope}


# ── Overall pool: per-user override and the org's defaults ───────────────────
def _check_window(limit_tokens, reset_mode, reset_hours):
    if not (0 <= limit_tokens <= 10**12):
        raise HTTPException(422, "limit_tokens must be 0 (unlimited) or a positive number")
    if reset_mode not in quota_mod.MODES:
        raise HTTPException(422, "reset_mode must be 'daily' or 'rolling'")
    if not (1 <= reset_hours <= 24 * 365):
        raise HTTPException(422, "reset_hours must be between 1 and 8760")


class PoolBody(BaseModel):
    user_id: str
    limit_tokens: int              # 0 = unlimited
    reset_mode: str = "daily"      # daily = UTC midnight, rolling = N hours from first use
    reset_hours: int = 24


@router.post("/quota/pool")
def set_user_pool(body: PoolBody, admin: dict = Depends(admin_auth)):
    """This user's overall limit (covers every model with no limit of its own)."""
    _check_window(body.limit_tokens, body.reset_mode, body.reset_hours)
    with db() as con:
        oid = _caller_org(con, admin)
        _assert_user_in_org(con, body.user_id, oid)
        con.run("""insert into kryex.user_pool_quota (user_id, limit_tokens, reset_mode, reset_hours)
                   values (:u,:l,:m,:h)
                   on conflict (user_id) do update set limit_tokens=:l, reset_mode=:m, reset_hours=:h,
                                                       updated_at=now()""",
                u=body.user_id, l=body.limit_tokens, m=body.reset_mode, h=body.reset_hours)
        # raising a limit is meant to unblock the user now: start a fresh window
        con.run("delete from kryex.user_pool_usage where user_id=:u", u=body.user_id)
        _model_policy.audit_event(con, "admin", get_current_admin_email(admin), "quota.pool.set",
                                  {"user_id": body.user_id, "limit_tokens": body.limit_tokens,
                                   "reset_mode": body.reset_mode, "reset_hours": body.reset_hours}, org_id=oid)
    return {"ok": True}


class PoolClearBody(BaseModel):
    user_id: str


@router.post("/quota/pool/clear")
def clear_user_pool(body: PoolClearBody, admin: dict = Depends(admin_auth)):
    """Back to the org's default for this user's tier."""
    with db() as con:
        oid = _caller_org(con, admin)
        _assert_user_in_org(con, body.user_id, oid)
        con.run("delete from kryex.user_pool_quota where user_id=:u", u=body.user_id)
        _model_policy.audit_event(con, "admin", get_current_admin_email(admin), "quota.pool.cleared",
                                  {"user_id": body.user_id}, org_id=oid)
    return {"ok": True}


_TIERS = ("free", "pro", "enterprise")


@router.get("/quota/defaults")
def quota_defaults(admin: dict = Depends(admin_auth)):
    """The org's overall limit per tier. A tier with no row uses the built-in default
    (1,000,000 tokens per day; enterprise unlimited)."""
    with db() as con:
        oid = _caller_org(con, admin)
        rows = {r[0]: r for r in con.run(
            "select tier, limit_tokens, reset_mode, reset_hours from kryex.org_pool_default where org_id = cast(:o as uuid)",
            o=oid)}
    out = {}
    for t in _TIERS:
        r = rows.get(t)
        base = 0 if t == "enterprise" else quota_mod.BASELINE_POOL
        out[t] = ({"limit_tokens": int(r[1]), "reset_mode": r[2], "reset_hours": int(r[3]), "custom": True}
                  if r else {"limit_tokens": base, "reset_mode": "daily", "reset_hours": 24, "custom": False})
    return {"baseline": quota_mod.BASELINE_POOL, "tiers": out}


class DefaultBody(BaseModel):
    tier: str
    limit_tokens: int | None = None    # null = back to the built-in default
    reset_mode: str = "daily"
    reset_hours: int = 24


@router.post("/quota/defaults")
def set_quota_default(body: DefaultBody, admin: dict = Depends(admin_auth)):
    if body.tier not in _TIERS:
        raise HTTPException(422, f"tier must be one of {list(_TIERS)}")
    with db() as con:
        oid = _caller_org(con, admin)
        if body.limit_tokens is None:
            con.run("delete from kryex.org_pool_default where org_id = cast(:o as uuid) and tier=:t", o=oid, t=body.tier)
        else:
            _check_window(body.limit_tokens, body.reset_mode, body.reset_hours)
            con.run("""insert into kryex.org_pool_default (org_id, tier, limit_tokens, reset_mode, reset_hours)
                       values (cast(:o as uuid),:t,:l,:m,:h)
                       on conflict (org_id, tier) do update set limit_tokens=:l, reset_mode=:m, reset_hours=:h,
                                                                updated_at=now()""",
                    o=oid, t=body.tier, l=body.limit_tokens, m=body.reset_mode, h=body.reset_hours)
        _model_policy.audit_event(con, "admin", get_current_admin_email(admin), "quota.default.set",
                                  {"tier": body.tier, "limit_tokens": body.limit_tokens,
                                   "reset_mode": body.reset_mode, "reset_hours": body.reset_hours}, org_id=oid)
    return {"ok": True}


# ── Requests from people: access to a model, or more usage of one ────────────
_FMT = quota_mod.fmt_tokens


def _when(d) -> str:
    return d.strftime("%Y-%m-%d %H:%M UTC") if hasattr(d, "strftime") else str(d or "")


def _raise_detail(limit_tokens: int) -> str:
    return ("This model no longer has a limit for you." if not limit_tokens
            else f"Your limit on this model is now {_FMT(limit_tokens)} tokens.")


def usage_view(st: dict) -> dict:
    """Where a person stands on one model, for the admin deciding a request for more (JSON-safe)."""
    return {"used": st["used"], "limit": st["limit"], "base_limit": st.get("base_limit", st["limit"]),
            "bonus": st.get("bonus", 0),
            "bonus_until": st["bonus_until"].isoformat() if st.get("bonus_until") else None,
            "scope": st["scope"], "scope_label": quota_mod.SCOPE_LABELS.get(st["scope"], st["scope"]),
            "pool_source": st.get("source") if st["scope"] == "pool" else None,
            "hours": st["hours"], "mode": st["mode"], "reset_at": st["reset_at"].isoformat()}


def _request_rows(con, oid: str, where: str, **args):
    """Requests in the caller's org, with the fields the console shows. Works with or without
    migration 054 (kind reads 'access' without it)."""
    extra = ("r.kind, r.note, r.decided_mode, r.decided_amount, r.decided_until, r.decline_reason"
             if quota_mod.has_more_usage_schema(con)
             else "'access', '', null, null, null::timestamptz, null")
    return con.run(
        f"""select r.id, r.user_id::text, p.email, r.model_key, coalesce(m.display_name, r.model_key),
                  r.status, r.created_at::text, r.resolved_at::text, {extra}
             from kryex.access_requests r
             join kryex.profiles p on p.user_id = r.user_id
             left join kryex.gateway_models m on m.key = r.model_key
            where {where} and {_ORG_SCOPE}
            order by r.created_at desc""", **args, **_org_args(oid))


def request_json(r, usage=None) -> dict:
    out = {"id": r[0], "user_id": r[1], "email": r[2], "model_key": r[3], "model_display_name": r[4],
           "status": r[5], "created_at": r[6], "resolved_at": r[7], "kind": r[8] or "access", "note": r[9] or "",
           "decision": ({"mode": r[10], "amount": r[11],
                         "until": r[12].isoformat() if hasattr(r[12], "isoformat") else r[12],
                         "reason": r[13] or ""} if r[10] else None)}
    if usage is not None:
        out["usage"] = usage
    return out


def usage_for_requests(con, rows) -> dict:
    """{request id: usage_view} for the pending more-usage requests among `rows`, batched per person."""
    by_user = {}
    for r in rows:
        if r[5] == "pending" and (r[8] or "access") == "more_usage":
            by_user.setdefault(r[1], []).append(r)
    out = {}
    for uid, rs in by_user.items():
        sts = quota_mod.states(con, uid, sorted({r[3] for r in rs}))
        for r in rs:
            if r[3] in sts:
                out[r[0]] = usage_view(sts[r[3]])
    return out


@router.get("/access-requests")
def access_requests(status: str = "pending", admin: dict = Depends(admin_auth)):
    """Requests in the caller's org with this status. Each says what it is for (kind: 'access' or
    'more_usage'), the person's note, the decision once made, and -- for a pending request for more
    usage -- where they stand now (used / limit / which limit governs / reset)."""
    with db() as con:
        oid = _caller_org(con, admin)
        rows = _request_rows(con, oid, "r.status = :s", s=status)
        usage = usage_for_requests(con, rows)
    return {"requests": [request_json(r, usage.get(r[0])) for r in rows]}


class RequestIdBody(BaseModel):
    id: int
    reason: str = ""


def _pending_request(con, oid: str, rid: int):
    """The pending request `rid` in the caller's org -- 404 for anything else (another org's id reads
    exactly like a missing one)."""
    rows = _request_rows(con, oid, "r.id = :i and r.status = 'pending'", i=rid)
    if not rows:
        raise HTTPException(404, "No pending request with that id")
    return rows[0]


def _decline(con, oid: str, admin: dict, rid: int, reason: str) -> dict:
    reason = (reason or "").strip()[:500]
    new_schema = quota_mod.has_more_usage_schema(con)
    sets = ", decided_mode='decline', decline_reason=:why" if new_schema else ""
    n = con.run(
        f"""update kryex.access_requests set status='dismissed', resolved_at=now(),
             resolved_by='admin'{sets}
           where id=:i and status='pending'
             and exists (select 1 from kryex.profiles p
                          where p.user_id = kryex.access_requests.user_id
                            and {_ORG_SCOPE})
           returning id, user_id::text, model_key{", kind" if new_schema else ""}""",
        i=rid, **({"why": reason} if new_schema else {}), **_org_args(oid))
    if not n:
        raise HTTPException(404, "No pending request with that id")
    kind = n[0][3] if new_schema else "access"
    notify.request_answered(con, n[0][1], n[0][2], n[0][0], False, reason=reason, kind=kind)
    _model_policy.audit_event(con, "admin", get_current_admin_email(admin), "model_request.declined",
                              {"request_id": rid, "user_id": n[0][1], "model_key": n[0][2], "kind": kind,
                               "reason": reason}, org_id=oid)
    _tell_desktop(con, n[0][1], [rid], "dismissed")
    return {"ok": True, "status": "dismissed", "decision": {"mode": "decline", "reason": reason}}


@router.post("/access-requests/dismiss")
def dismiss_access_request(body: RequestIdBody, admin: dict = Depends(admin_auth)):
    """Decline a request (optionally with a reason the person sees). Scoped via the requesting
    user's own org -- access_requests has no org_id column of its own, so the subquery is what keeps
    an admin from dismissing another tenant's pending request by id."""
    with db() as con:
        oid = _caller_org(con, admin)
        return _decline(con, oid, admin, body.id, body.reason)


class DecideBody(BaseModel):
    id: int
    decision: str                     # 'extra' | 'raise' | 'decline'
    amount: int | None = None         # extra: tokens to add for this period
    limit_tokens: int | None = None   # raise: the new per-person limit on this model (0 = no limit)
    reset_hours: int | None = None    # raise: its window; default = the window that governs today
    reason: str = ""                  # decline: shown to the person


@router.post("/access-requests/decide")
def decide_access_request(body: DecideBody, admin: dict = Depends(admin_auth)):
    """Answer a request for more usage:
        extra    give `amount` tokens on top of their current limit until it next resets
        raise    set their own limit on this model to `limit_tokens` (the per-user override; a
                 fresh window starts now, exactly like Access & quotas' "Set limit")
        decline  with a `reason` they see (any request)
    Each one resolves the request, writes an audit event, emails the person what was decided and
    pushes it to their Kryex Code at once."""
    if body.decision not in ("extra", "raise", "decline"):
        raise HTTPException(422, "decision must be 'extra', 'raise' or 'decline'")
    with db() as con:
        oid = _caller_org(con, admin)
        if body.decision == "decline":
            return _decline(con, oid, admin, body.id, body.reason)
        if not quota_mod.has_more_usage_schema(con):
            raise HTTPException(409, "This needs database migration 054 (more-usage requests). Until it is applied, "
                                     "raise the limit in Access & quotas.")
        r = _pending_request(con, oid, body.id)
        rid, uid, mkey, kind = r[0], r[1], r[3], r[8]
        if kind != "more_usage":
            raise HTTPException(422, "This is a request for access to the model. Grant access instead.")
        _assert_model_visible(con, oid, mkey, f"Unknown model '{mkey}'")
        st = quota_mod.states(con, uid, [mkey])[mkey]
        who = get_current_admin_email(admin)
        if body.decision == "extra":
            amount = int(body.amount or 0)
            if not (0 < amount <= 10**12):
                raise HTTPException(422, "amount must be a positive number of tokens")
            if not st["limit"]:
                raise HTTPException(409, "They have no limit on this model right now, so there is nothing to add to.")
            until = quota_mod.add_bonus(con, uid, mkey, st, amount, request_id=rid, granted_by=who)
            mode, value = "extra", amount
            detail = (f"You have {_FMT(amount)} more tokens on {r[4]} until your limit resets "
                      f"({_when(until)}).")
            event = {"amount": amount, "until": until.isoformat(), "scope": st["scope"],
                     "limit_before": st["limit"], "used": st["used"]}
        else:
            lt = body.limit_tokens
            if lt is None or not (0 <= lt <= 10**12):
                raise HTTPException(422, "limit_tokens must be 0 (no limit) or a positive number of tokens")
            base = st.get("base_limit", st["limit"])
            if not base:
                raise HTTPException(409, "They have no limit on this model right now.")
            if lt != 0 and lt <= base:
                raise HTTPException(422, f"That isn't higher than their current limit ({_FMT(base)} tokens).")
            hrs = int(body.reset_hours or (st["hours"] if st["scope"] in ("override", "model") else 24))
            if not (1 <= hrs <= 24 * 365):
                raise HTTPException(422, "reset_hours must be between 1 and 8760")
            con.run("""insert into kryex.user_model_quota
                         (user_id, model_key, limit_tokens, reset_hours, window_start, tokens_used, updated_by)
                       values (:u,:m,:lt,:rh,now(),0,'admin')
                       on conflict (user_id, model_key) do update set
                         limit_tokens=:lt, reset_hours=:rh, window_start=now(),
                         tokens_used=0, updated_at=now(), updated_by='admin'""",
                    u=uid, m=mkey, lt=lt, rh=hrs)
            quota_mod.end_bonuses(con, uid, mkey)      # a fresh window starts; extra given for the old one ends
            until, mode, value = None, "raise", lt
            detail = _raise_detail(lt)
            event = {"limit_tokens": lt, "reset_hours": hrs, "scope_before": st["scope"],
                     "limit_before": base, "used": st["used"]}
        n = con.run("""update kryex.access_requests
                          set status='granted', resolved_at=now(), resolved_by='admin',
                              decided_mode=:md, decided_amount=:a, decided_until=:t
                        where id=:i and status='pending' returning id""",
                    md=mode, a=value, t=until, i=rid)
        if not n:
            raise HTTPException(404, "No pending request with that id")
        notify.request_answered(con, uid, mkey, rid, True, detail, kind="more_usage")
        _model_policy.audit_event(con, "admin", who, f"model_request.{mode}",
                                  {"request_id": rid, "user_id": uid, "model_key": mkey, **event}, org_id=oid)
        _tell_desktop(con, uid, [rid], "granted")
        new_st = quota_mod.states(con, uid, [mkey])[mkey]
    return {"ok": True, "status": "granted",
            "decision": {"mode": mode, "amount": value, "until": until.isoformat() if until else None},
            "usage": usage_view(new_st)}


# ── Automatic extra usage (app/auto_usage.py) ──
# The org's rules for answering "I need more" on the spot. Shown with what was given automatically in the last 24 hours.

@router.get("/auto-more-usage")
def get_auto_more_usage(admin: dict = Depends(admin_auth)):
    from . import auto_usage as _auto_usage
    with db() as con:
        oid = _caller_org(con, admin)
        rules = _auto_usage.org_settings(con, oid)
        r = con.run("""select count(*), coalesce(sum(r.decided_amount), 0) from kryex.access_requests r
                         join kryex.profiles p on p.user_id = r.user_id
                        where coalesce(p.org_id, cast(:d as uuid)) = cast(:o as uuid)
                          and r.resolved_by = 'auto' and r.resolved_at > now() - interval '24 hours'""",
                    o=oid, d=_model_policy.DEFAULT_ORG)
        spent = _auto_usage.spent_today_usd(con, oid)
    return {"settings": rules, "last_24h": {"grants": int(r[0][0]), "tokens": int(r[0][1] or 0)},
            "spent_today_usd": round(spent, 2), "limits": _auto_usage.LIMITS, "model_limits": _auto_usage.MODEL_LIMITS}


_TOPUP_DECIDED = ("auto", "admin", "pending", "declined", "withdrawn")


@router.get("/topups")
def topup_activity(decided: str = "", model: str = "", q: str = "", days: int = 7, limit: int = 200,
                   client: str = "", admin: dict = Depends(admin_auth)):
    """Every ask for more usage in the caller's org, newest first, with filters: decided (auto / admin / pending /
    declined / withdrawn), model key, person (email contains q), last N days. Plus today's picture: top-ups granted
    automatically per model, tokens given, and what the org has cost today against its daily budget."""
    from . import auto_usage as _auto_usage
    days = max(1, min(int(days or 7), 90))
    limit = max(1, min(int(limit or 200), 1000))
    where = [_ORG_SCOPE, "r.kind = 'more_usage'", "r.created_at > now() - make_interval(days => :d)"]
    args = {**{"d": days}}
    if decided == "auto":
        where.append("r.resolved_by = 'auto'")
    elif decided == "admin":
        where.append("r.status = 'granted' and coalesce(r.resolved_by, '') <> 'auto'")
    elif decided == "pending":
        where.append("r.status = 'pending'")
    elif decided == "declined":
        where.append("r.status = 'dismissed' and coalesce(r.decided_mode, '') = 'decline'")
    elif decided == "withdrawn":
        where.append("r.status = 'withdrawn'")
    elif decided:
        raise HTTPException(422, f"decided must be one of {', '.join(_TOPUP_DECIDED)}")
    if model:
        where.append("r.model_key = :m"); args["m"] = str(model)[:200]
    if q:
        where.append("p.email ilike :q"); args["q"] = f"%{str(q).strip()[:120]}%"
    # client: people who use the desktop app or the web (app/client_filter.py) -- asks don't record their app.
    from . import client_filter as _cf
    client = _cf.norm_client(client)
    with db() as con:
        cscope, _ = _cf.person_scope(client, "p.user_id", con)
        if cscope:
            where.append(cscope[len(" and "):])
        oid = _caller_org(con, admin)
        oargs = _org_args(oid)
        rows = con.run(
            f"""select r.id, r.created_at, p.email, r.model_key, coalesce(m.display_name, r.model_key), r.status,
                       coalesce(r.resolved_by, ''), r.decided_mode, r.decided_amount, r.decided_until, r.resolved_at,
                       coalesce(r.note, ''), coalesce(r.decline_reason, '')
                  from kryex.access_requests r
                  join kryex.profiles p on p.user_id = r.user_id
                  left join kryex.gateway_models m on m.key = r.model_key
                 where {' and '.join(where)}
                 order by r.created_at desc limit {limit}""", **args, **oargs)
        today = con.run(
            f"""select r.model_key, coalesce(m.display_name, r.model_key), count(*), coalesce(sum(r.decided_amount), 0)
                  from kryex.access_requests r
                  join kryex.profiles p on p.user_id = r.user_id
                  left join kryex.gateway_models m on m.key = r.model_key
                 where {_ORG_SCOPE} and r.resolved_by = 'auto'
                   and r.resolved_at >= date_trunc('day', now() at time zone 'utc') at time zone 'utc'{cscope}
                 group by 1, 2 order by 3 desc""", **oargs)
        rules = _auto_usage.org_settings(con, oid)
        spent = _auto_usage.spent_today_usd(con, oid)

    def iso(v):
        return v.isoformat() if hasattr(v, "isoformat") else (str(v) if v else None)

    def how(r):
        if r[5] == "pending":
            return "pending"
        if r[6] == "auto":
            return "auto"
        if r[5] == "granted":
            return "admin"
        if r[5] == "withdrawn":
            return "withdrawn"
        return "declined"
    return {
        "items": [{"id": r[0], "created_at": iso(r[1]), "email": r[2], "model": r[3], "model_name": r[4],
                   "decided": how(r), "mode": r[7], "amount": int(r[8]) if r[8] is not None else None,
                   "until": iso(r[9]), "resolved_at": iso(r[10]), "note": r[11], "reason": r[12]} for r in rows],
        "today": {"by_model": [{"model": t[0], "model_name": t[1], "topups": int(t[2]), "tokens": int(t[3] or 0)} for t in today],
                  "topups": sum(int(t[2]) for t in today), "tokens": sum(int(t[3] or 0) for t in today),
                  "spent_usd": round(spent, 2), "budget_usd": rules.get("daily_usd") or 0},
        "rules": rules,
        "client": {"client": client, "by": "person", "spend_split": False},
    }


@router.put("/auto-more-usage")
def put_auto_more_usage(body: dict, admin: dict = Depends(admin_auth)):
    from . import auto_usage as _auto_usage
    for k, (lo, hi) in _auto_usage.LIMITS.items():
        if k in body:
            try:
                v = int(body[k])
            except (TypeError, ValueError):
                raise HTTPException(422, f"{k} must be a number")
            if not (lo <= v <= hi):
                raise HTTPException(422, f"{k} must be between {lo} and {hi}")
    if "enabled" in body and not isinstance(body["enabled"], bool):
        raise HTTPException(422, "enabled must be true or false")
    if "models" in body:
        # Per-model top-ups: {model key: {amount, per_day}}. Every entry must be valid (nothing silently dropped).
        if not isinstance(body["models"], dict):
            raise HTTPException(422, "models must be an object of {model key: {amount, per_day}}")
        for mk, rule in body["models"].items():
            for k, (lo, hi) in _auto_usage.MODEL_LIMITS.items():
                try:
                    v = int((rule or {}).get(k))
                except (TypeError, ValueError, AttributeError):
                    raise HTTPException(422, f"models.{mk}.{k} must be a number")
                if not (lo <= v <= hi):
                    raise HTTPException(422, f"models.{mk}.{k} must be between {lo} and {hi}")
    with db() as con:
        oid = _caller_org(con, admin)
        rules = _auto_usage.clean_settings({**_auto_usage.org_settings(con, oid), **body}, oid)
        n = con.run("""update kryex.orgs set settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{auto_more_usage}',
                                                             cast(:s as jsonb), true)
                        where id = cast(:o as uuid) returning id""", s=json.dumps(rules), o=oid)
        if not n:
            raise HTTPException(404, "Organization not found")
        _model_policy.audit_event(con, "admin", get_current_admin_email(admin), "auto_more_usage.updated", rules, org_id=oid)
    return {"ok": True, "settings": rules}


@router.get("/coupons")
def coupons(admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        # Coupons are Kryex Labs' own vouchers (minted by staff with
        # scripts/mint_coupons.py), not any org's. An UNREDEEMED code is a
        # usable entitlement, so only Kryex staff (platform admins, or the
        # break-glass token) may see it; an org admin sees only the codes their
        # own people redeemed. A redeemed code carries that person's email,
        # which never crosses a tenant boundary -- hence the org-scoped join.
        uid = (admin or {}).get("user_id")
        staff = (not uid and (admin or {}).get("source") == "token") or bool(uid and con.run(
            """select 1 from kryex.platform_admins
                where user_id = cast(:u as uuid) and status <> 'revoked'""", u=uid))
        unredeemed = "c.redeemed_by is null or " if staff else ""
        rows = con.run(f"""select c.code, c.entitlement_template, c.minted_at::text,
                                 p.email, c.redeemed_at::text
                            from kryex.coupons c
                            left join kryex.profiles p on p.user_id = c.redeemed_by
                           where {unredeemed}(c.redeemed_by is not null and {_ORG_SCOPE})
                           order by c.minted_at desc""", **_org_args(oid))
    return {"coupons": [{"code": r[0], "template": r[1], "minted_at": r[2],
                         "redeemed_by": r[3], "redeemed_at": r[4]} for r in rows]}
