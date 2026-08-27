"""One-time bootstrap for the very first platform admin (Kryex Labs staff).

Every platform admin after this one is added the normal way -- an existing
platform admin's session inserting another via the API, once that endpoint
exists. This script exists only to solve the bootstrap problem: the very
first platform admin has, by definition, nobody who could invite them.
Mirrors how kryex.admins' admin #0 is seeded (via the legacy ADMIN_TOKEN,
manually, once).

The account must already exist in Supabase Auth (sign up normally first,
via kryex-admin's login page or any existing signup flow) -- this only
grants platform-admin status to an EXISTING auth.users row, it does not
create one.

Usage:
    python scripts/bootstrap_platform_admin.py you@kryexlabs.com
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app.main import db  # noqa: E402


def main():
    if len(sys.argv) != 2:
        print("usage: python scripts/bootstrap_platform_admin.py <email>")
        sys.exit(1)
    email = sys.argv[1].strip().lower()

    with db() as con:
        row = con.run("select id from auth.users where lower(email) = :e", e=email)
        if not row:
            print(f"No Supabase account exists for {email} yet -- sign up first, "
                  "then re-run this script.")
            sys.exit(1)
        user_id = str(row[0][0])

        existing = con.run(
            """select status from kryex.platform_admins
                where user_id = cast(:u as uuid) and status <> 'revoked'""",
            u=user_id)
        if existing:
            print(f"{email} is already a platform admin (status={existing[0][0]}).")
            sys.exit(0)

        con.run(
            """insert into kryex.platform_admins (user_id, email, added_by, status)
               values (cast(:u as uuid), :e, null, 'active')""",
            u=user_id, e=email)
    print(f"{email} is now a platform admin.")


if __name__ == "__main__":
    main()
