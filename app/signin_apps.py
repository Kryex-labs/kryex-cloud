"""Which Kryex app a person signs in from (migration 087): web (app.kryexlabs.com), desktop (the Kryex Code app) or
site (the www site's own sign-in, e.g. the shared-artifact viewer).

  label(client, origin)  when a sign-in STARTS (/auth/session/init, /auth/oauth/init): what to put on the pending row
  note(app, token)       when it COMPLETES (auth_pages._store_completed_session): in the background, the token is
                         verified with Supabase Auth and only then is the person's row in kryex.signin_apps written

Staff views only (the Sign-ups page, the new sign-up email, the console's Desktop | Web switch): nothing is ever
allowed or refused because of it, so a forged Origin header could at most mislabel the forger's own account. A sign-in
never waits for, or fails because of, anything here.

Env: KRYEX_WEB_APP_ORIGINS  comma-separated origins of Kryex on the web (default https://app.kryexlabs.com)
"""
from __future__ import annotations

import logging
import os
import threading

log = logging.getLogger("kryex.signin_apps")
APPS = ("web", "desktop", "site")


def _web_origins() -> set:
    raw = os.environ.get("KRYEX_WEB_APP_ORIGINS") or "https://app.kryexlabs.com"
    return {o.strip().rstrip("/").lower() for o in raw.split(",") if o.strip()}


def label(client: str, origin: str | None) -> str:
    """'web' for a browser sign-in started on app.kryexlabs.com, 'site' for any other browser sign-in (client=web from
    another origin), 'desktop' for the Kryex Code app (it starts sign-ins without client=web)."""
    if (client or "") == "web":
        return "web" if (origin or "").strip().rstrip("/").lower() in _web_origins() else "site"
    return "desktop"


def record(con, user_id: str, app: str) -> None:
    if app not in APPS or not user_id:
        return
    con.run("""insert into kryex.signin_apps (user_id, app) select u.id, :a from auth.users u where u.id = cast(:u as uuid)
               on conflict (user_id, app) do update set last_at = now(), signins = kryex.signin_apps.signins + 1""",
            u=user_id, a=app)


def _note(app: str, access_token: str) -> None:
    try:
        from .main import db, verify_supabase_bearer
        ident = verify_supabase_bearer(access_token)          # a token Supabase Auth itself vouches for
        with db() as con:
            record(con, str(ident.get("user_id") or ""), app)
    except Exception as e:
        log.info("sign-in app not recorded (%s): %s", app, e.__class__.__name__)


def note(app: str | None, access_token: str) -> None:
    """Never raises, never blocks the sign-in."""
    if app not in APPS or not access_token:
        return
    try:
        threading.Thread(target=_note, args=(app, access_token), daemon=True, name="kryex-signin-app").start()
    except Exception:
        pass


def apps_of(con, user_id: str) -> dict:
    """{app: {"first_at", "last_at", "signins"}} for one person (empty before migration 087)."""
    try:
        rows = con.run("""select app, first_at, last_at, signins from kryex.signin_apps
                           where user_id = cast(:u as uuid)""", u=user_id)
    except Exception:
        return {}
    return {r[0]: {"first_at": r[1].isoformat() if r[1] else None, "last_at": r[2].isoformat() if r[2] else None,
                   "signins": int(r[3] or 0)} for r in rows}
