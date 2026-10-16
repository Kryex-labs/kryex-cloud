"""Where this server is running -- one place, so moving hosts can't silently
switch features off.

Background jobs (connector / model health checks, sign-up notifications, the
startup secret-sealing job) run only on the real server, never on a local run
or a test. They used to detect "the real server" by Railway's own environment
variables, so on any other host they quietly stopped. Recognised hosts:
  * Railway       -- RAILWAY_ENVIRONMENT / RAILWAY_PROJECT_ID
  * Google Cloud Run -- K_SERVICE (set by Cloud Run on every instance)
  * anywhere else -- KRYEX_ON_SERVER=1
Each job's own KRYEX_* switch still overrides this (e.g. turned off on the
new host while the old one is still running against the same database).
"""
import os


def on_server() -> bool:
    if os.environ.get("KRYEX_ON_SERVER") == "1":
        return True
    return bool(os.environ.get("RAILWAY_ENVIRONMENT") or os.environ.get("RAILWAY_PROJECT_ID")
                or os.environ.get("K_SERVICE"))


def instance_name() -> str:
    """Which deployment is speaking, for incident details."""
    rw = " / ".join(p for p in (os.environ.get("RAILWAY_PROJECT_NAME", ""),
                                 os.environ.get("RAILWAY_SERVICE_NAME", "")) if p)
    if rw:
        return rw
    if os.environ.get("K_SERVICE"):
        return f"Cloud Run {os.environ['K_SERVICE']} ({os.environ.get('K_REVISION', '')})".strip()
    return os.environ.get("RAILWAY_PUBLIC_DOMAIN", "") or "this server"
