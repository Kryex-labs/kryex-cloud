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

from . import policy


def create_org_and_admin(con, user_id: str, email: str, org_name: str) -> str:
    """A genuinely first-ever signup, with no pending team invite waiting for
    them (see join_org below for that path): give them their own org and
    make them its admin #0 — self-created, no separate accept-invite step,
    since completing Supabase signup already proved their identity.

    Returns the new org_id. Raises and rolls back completely on any failure
    — a caller must never observe a partially-created org (an org row with
    no root scope, or an org with no admin).
    """
    con.run("begin")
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

        con.run("commit")
    except Exception:
        con.run("rollback")
        raise
    return org_id


def join_org(con, user_id: str, email: str, org_id: str) -> None:
    """A signup that matches a pending team invite: join the inviting org as
    an ordinary engineer, not a console admin -- kryex.profiles and
    kryex.admins stay separate concerns, same as everywhere else this
    session's work has kept them separate."""
    con.run("begin")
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
        con.run("commit")
    except Exception:
        con.run("rollback")
        raise


def pending_invite_org(con, email: str) -> str | None:
    """org_id of a pending team invite for this email, if any -- checked by
    verify_supabase_user BEFORE deciding to spin up a brand-new org, so a
    genuinely invited engineer joins their team instead of becoming an
    admin of a new org of one."""
    row = con.run(
        """select org_id from kryex.pending_org_invites where email = :email""",
        email=email)
    return str(row[0][0]) if row else None
