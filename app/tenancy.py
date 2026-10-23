"""Org-per-signup — the atomic operations that decide which org a brand-new
Supabase account lands in.

Split out of app/main.py and app/org_api.py on purpose: this is a distinct
concern from grant resolution (org_api.py) and from token verification
(main.py) — it's the one place that creates a NEW org, not just reads or
mutates within one that already exists.

Both functions here are explicitly transactional. Confirmed directly against
this codebase's own db() (app/main.py): a pg8000.native connection here is
NOT implicitly transactional across multiple .run() calls in one `with db()
as con:` block — no BEGIN is ever issued for you. Every statement commits on
its own unless wrapped in an explicit begin/commit, so "all or nothing" here
has to be written out, not assumed.
"""
from __future__ import annotations

from . import dbtx
from . import policy


def create_org_and_admin(con, user_id: str, email: str, org_name: str) -> str:
    """Self-serve org-per-signup: give a first-ever signup, with no pending
    invite of any kind, their own org and make them its admin #0.

    NOT currently called by verify_supabase_user — an uninvited signup is
    denied by default now (see migration 013 and pending_invite below), so
    every org today is created either by a platform admin (create_org, no
    self-signup involved) or seeded once via migration. Kept here, tested,
    and correct (atomicity verified live) for when self-serve is
    deliberately turned back on as its own product decision, rather than
    being the silent default for anyone who shows up.

    Returns the new org_id. Raises and rolls back completely on any failure
    — a caller must never observe a partially-created org (an org row with
    no root scope, or an org with no admin).
    """
    _tx = dbtx.begin(con)
    try:
        org_row = con.run(
            """insert into kryex.orgs (name) values (:name) returning id""",
            name=org_name)
        org_id = str(org_row[0][0])

        # Every org needs its own root scope -- org_api.py's grant/scope
        # endpoints attach to a scope, and ROOT_SCOPE there is only valid
        # for the original seeded org. A new org with no root scope of its
        # own would make create_grant/create_scope silently write against
        # a scope that belongs to someone else's org, or fail outright.
        con.run(
            """insert into kryex.scopes (org_id, parent_id, kind, name)
               values (cast(:org as uuid), null, 'org', 'root')""",
            org=org_id)

        con.run(
            """insert into kryex.profiles (user_id, email, org_id)
               values (cast(:uid as uuid), :email, cast(:org as uuid))
               on conflict (user_id) do update
                   set email = excluded.email, org_id = excluded.org_id""",
            uid=user_id, email=email, org=org_id)

        # added_by=NULL matches migration 010's own convention for the
        # bootstrap admin of an org (there, added via the legacy token;
        # here, added by signing up first).
        con.run(
            """insert into kryex.admins (user_id, org_id, email, added_by, status)
               values (cast(:uid as uuid), cast(:org as uuid), :email, null, 'active')""",
            uid=user_id, email=email, org=org_id)

        dbtx.commit(con, _tx)
    except Exception:
        dbtx.rollback(con, _tx)
        raise
    return org_id


def create_org(con, org_name: str) -> str:
    """Just the org + its root scope, no admin -- used by the
    platform-admin tenant-onboarding flow, where the invited admin hasn't
    signed up yet and so has no user_id to attach kryex.admins to. The
    admin row is added later, at signup time, by join_org_as_admin below.
    Still atomic: an org with no root scope is exactly the kind of
    half-created state create_org_and_admin's own transaction exists to
    prevent, so this gets the same treatment even though it's simpler."""
    _tx = dbtx.begin(con)
    try:
        org_row = con.run(
            """insert into kryex.orgs (name) values (:name) returning id""",
            name=org_name)
        org_id = str(org_row[0][0])
        con.run(
            """insert into kryex.scopes (org_id, parent_id, kind, name)
               values (cast(:org as uuid), null, 'org', 'root')""",
            org=org_id)
        dbtx.commit(con, _tx)
    except Exception:
        dbtx.rollback(con, _tx)
        raise
    return org_id


def join_org(con, user_id: str, email: str, org_id: str) -> None:
    """A signup that matches a pending team invite (role='member'): join
    the inviting org as an ordinary engineer, not a console admin --
    kryex.profiles and kryex.admins stay separate concerns, same as
    everywhere else this session's work has kept them separate."""
    _tx = dbtx.begin(con)
    try:
        con.run(
            """insert into kryex.profiles (user_id, email, org_id)
               values (cast(:uid as uuid), :email, cast(:org as uuid))
               on conflict (user_id) do update
                   set email = excluded.email, org_id = excluded.org_id""",
            uid=user_id, email=email, org=org_id)
        con.run(
            """delete from kryex.pending_org_invites where email = :email""",
            email=email)
        dbtx.commit(con, _tx)
    except Exception:
        dbtx.rollback(con, _tx)
        raise


def join_org_as_admin(con, user_id: str, email: str, org_id: str, added_by: str) -> None:
    """A signup that matches a pending TENANT invite (role='admin', issued
    by a platform admin via create_org above): becomes admin #0 of an
    already-existing org that had nobody in it yet. `added_by` is the
    platform admin's own user_id, carried through from the invite row so
    kryex.admins keeps a real attribution instead of NULL (NULL there is
    reserved, by migration 010's own convention, for the very first admin
    of the very first org -- this is a real person inviting a real
    person, not a bootstrap).

    Multi-org admins, real not hypothetical (see admin_api.py's
    _verify_admin_bearer docstring): this account may ALREADY have a
    kryex.profiles row -- their own engineer/license identity, scoped to
    whatever org they signed up under first -- and now they're being made
    admin of a SECOND, separate org. The profiles upsert below used to
    unconditionally overwrite org_id on conflict, which would have
    silently moved their engineer license to the new org as a side effect
    of an admin invite that has nothing to do with it. It now only sets
    org_id on a genuinely NEW profile row; an existing one keeps its own
    org_id untouched -- only kryex.admins gains the new org membership."""
    _tx = dbtx.begin(con)
    try:
        # When the invite was actually SENT -- not now, which is when it was
        # accepted. kryex.admins.invite_sent_at is expected non-null for
        # every row (migration 011 backfilled it and the admin console reads
        # it to show "link sent N days ago"); leaving it null here produced
        # exactly one such row live and tripped that invariant's own test.
        sent_at = con.run(
            """select created_at from kryex.pending_org_invites where email = :email""",
            email=email)
        con.run(
            """insert into kryex.profiles (user_id, email, org_id)
               values (cast(:uid as uuid), :email, cast(:org as uuid))
               on conflict (user_id) do update
                   set email = excluded.email""",
            uid=user_id, email=email, org=org_id)
        con.run(
            """insert into kryex.admins (user_id, org_id, email, added_by, status,
                                         invite_sent_at)
               values (cast(:uid as uuid), cast(:org as uuid), :email,
                       cast(:by as uuid), 'active', coalesce(:sent, now()))
               on conflict (user_id, org_id) where status <> 'revoked'
               do update set status = 'active'""",
            uid=user_id, email=email, org=org_id, by=added_by,
            sent=sent_at[0][0] if sent_at else None)
        con.run(
            """delete from kryex.pending_org_invites where email = :email""",
            email=email)
        dbtx.commit(con, _tx)
    except Exception:
        dbtx.rollback(con, _tx)
        raise


def pending_invite(con, email: str) -> dict | None:
    """The pending invite for this email, if any -- {org_id, role,
    invited_by} -- checked by verify_supabase_user for EVERY genuinely
    first-ever signup. No invite means no access: signup with no invite of
    any kind is rejected, not given a free org of its own (see
    migration 013's docstring for why this changed from the org-per-signup
    default migration 012 shipped)."""
    row = con.run(
        """select org_id, role, invited_by from kryex.pending_org_invites
            where email = :email""", email=email)
    if not row:
        return None
    return {"org_id": str(row[0][0]), "role": row[0][1],
            "invited_by": str(row[0][2])}
