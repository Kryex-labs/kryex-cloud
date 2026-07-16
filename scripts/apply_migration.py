# -*- coding: utf-8 -*-
"""Apply a migration file to the DATABASE_URL in .env.

Usage:  python scripts/apply_migration.py migrations/006_org_rbac_registry.sql

Statement splitting is naive (strip `--` comments, split on `;`), which is
fine for this repo's migrations: plain DDL/DML, no function bodies, no
semicolons or `--` inside string literals. Migrations are written idempotent
(if not exists / guarded seeds), so a partial failure is safely re-runnable.
"""
import os, re, sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pg8000.native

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

def statements(sql_text):
    no_comments = re.sub(r"--[^\n]*", "", sql_text)
    return [s.strip() for s in no_comments.split(";") if s.strip()]

def main():
    path = sys.argv[1]
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        stmts = statements(f.read())
    cfg = parse(env_db_url())
    con = pg8000.native.Connection(
        cfg["user"], host=cfg["host"], port=cfg["port"],
        database=cfg["database"], password=cfg["password"],
        timeout=30, ssl_context=True)
    try:
        for i, s in enumerate(stmts, 1):
            con.run(s)
            print(f"[{i}/{len(stmts)}] ok: {s.splitlines()[0][:72]}")
    finally:
        con.close()
    print("DONE:", path)

if __name__ == "__main__":
    main()
