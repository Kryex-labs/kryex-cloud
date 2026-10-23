"""Transactions that nest safely.

A function that needs several statements to land together used to run BEGIN ... COMMIT itself. On a
connection that is already inside a transaction -- a caller's unit of work, or a test that runs
everything inside one transaction and rolls it back -- that COMMIT commits the CALLER's transaction
too. That is how test fixtures once became permanent rows in production (2026-10-19: a replaced
platform encryption key, a fake connector, a stray platform admin).

begin() opens a transaction, or a SAVEPOINT when one is already open; commit()/rollback() close
whichever it opened. Callers keep their try/except shape:

    tx = dbtx.begin(con)
    try:
        ...
        dbtx.commit(con, tx)
    except Exception:
        dbtx.rollback(con, tx)
        raise
"""
from __future__ import annotations

import uuid


def in_transaction(con) -> bool:
    """True when the server says this connection is inside a transaction (pg8000 tracks it)."""
    try:
        import pg8000.core as _pgc
        return getattr(con, "_transaction_status", None) in (_pgc.IN_TRANSACTION, _pgc.IN_FAILED_TRANSACTION)
    except Exception:
        return False


def begin(con) -> str | None:
    """Start a unit of work; returns the savepoint name when nested, else None."""
    if in_transaction(con):
        name = "kx_" + uuid.uuid4().hex[:12]
        con.run(f"savepoint {name}")
        return name
    con.run("begin")
    return None


def commit(con, tx: str | None) -> None:
    if tx:
        con.run(f"release savepoint {tx}")
    else:
        con.run("commit")


def rollback(con, tx: str | None) -> None:
    try:
        if tx:
            con.run(f"rollback to savepoint {tx}")
        else:
            con.run("rollback")
    except Exception:
        pass
