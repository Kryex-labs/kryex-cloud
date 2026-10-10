# -*- coding: utf-8 -*-
"""One-time backfill: move every existing connections.credentials (plaintext
jsonb) row into the new encrypted kryex.connection_credentials vault
(migration 025), tier='read' — DB connections have only ever had one
credential tier, so this is a 1:1 migration, never 1:N.

Safety invariants (read before running against a real database):
  * Connections that already have a 'read' vault row are skipped (re-runnable).
  * A connection with NO org_id is skipped and reported, not guessed at —
    migration 006 made org_id nullable-in-practice-only via a backfill to
    DEFAULT_ORG; if any row still lacks one this script refuses to encrypt
    under an unknown org rather than picking one for it.
  * The encrypt + null-out-plaintext happens in ONE transaction PER
    CONNECTION (not one giant transaction for the whole table) — a crash
    partway through leaves already-migrated rows migrated and the rest
    still on the working plaintext path (resolve_creds' dual-read fallback
    means an unmigrated connection keeps working exactly as today).
  * Nulling connections.credentials only happens after the
    connection_credentials insert in the SAME transaction has committed —
    never delete-then-encrypt.
  * --dry-run (default) only PRINTS what would happen; nothing is written.
    Pass --apply to actually migrate.

Usage:
    python scripts/migrate_plaintext_credentials.py            # dry run
    python scripts/migrate_plaintext_credentials.py --apply     # really do it
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

import pg8000.native

from app import crypto_vault

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def env_db_url():
    with open(os.path.join(ROOT, ".env"), encoding="utf-8") as f:
        for line in f:
            if line.strip().startswith("DATABASE_URL="):
                return line.strip().split("=", 1)[1]
    raise SystemExit("DATABASE_URL not found in .env")


def parse(url):
    rest = url.split("://", 1)[1]
    creds, hostpart = rest.rsplit("@", 1)
    user, password = creds.split(":", 1)
    hostport, db = hostpart.split("/", 1)
    host, port = hostport.split(":", 1)
    return dict(user=user, password=password, host=host, port=int(port), database=db)


def connect():
    cfg = parse(env_db_url())
    return pg8000.native.Connection(
        cfg["user"], host=cfg["host"], port=cfg["port"],
        database=cfg["database"], password=cfg["password"],
        timeout=30, ssl_context=True)


def main():
    apply = "--apply" in sys.argv
    con = connect()
    try:
        rows = con.run(
            """select c.id, c.org_id, c.credentials, c.name
               from kryex.connections c
               where c.credentials is not null and c.credentials::text <> '{}'
               order by c.created_at"""
        )
        print(f"{len(rows)} connection(s) with non-empty plaintext credentials found.")

        migrated, skipped_already, skipped_no_org, failed = 0, 0, 0, 0
        for conn_id, org_id, creds, name in rows:
            existing = con.run(
                """select 1 from kryex.connection_credentials
                   where connection_id = :c and tier = 'read'""",
                c=conn_id,
            )
            if existing:
                skipped_already += 1
                continue
            if not org_id:
                print(f"  SKIP (no org_id): {name} ({conn_id})")
                skipped_no_org += 1
                continue

            if not apply:
                print(f"  [dry-run] would migrate: {name} ({conn_id}) org={org_id}")
                migrated += 1
                continue

            try:
                con.run("begin")
                con.run("set local lock_timeout = '3s'")
                enc_blob, wrap_key_id = crypto_vault.encrypt_secret(con, org_id, creds)
                con.run(
                    """insert into kryex.connection_credentials
                           (connection_id, tier, enc_blob, wrap_key_id, created_by)
                       values (:c, 'read', :b, :w, 'migration-025-backfill')""",
                    c=conn_id, b=enc_blob, w=wrap_key_id,
                )
                con.run(
                    "update kryex.connections set credentials = '{}'::jsonb where id = :c",
                    c=conn_id,
                )
                con.run("commit")
                print(f"  migrated: {name} ({conn_id})")
                migrated += 1
            except Exception as e:
                con.run("rollback")
                print(f"  FAILED: {name} ({conn_id}): {e}")
                failed += 1

        print(
            f"\nDONE. migrated={migrated} already_done={skipped_already} "
            f"no_org={skipped_no_org} failed={failed} "
            f"({'APPLIED' if apply else 'DRY RUN — pass --apply to write'})"
        )
        if failed:
            sys.exit(1)
    finally:
        con.close()


if __name__ == "__main__":
    main()
