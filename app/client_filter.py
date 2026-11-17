"""Desktop | Web in the Kryex Admin console: which Kryex app a person or a record belongs to.

Two apps reach Kryex Server with the same backend:
  desktop  the Kryex Code desktop app (kryex.devices.app_version "desktop-<version>", or older shapes)
  web      Kryex on the web, app.kryexlabs.com: each person's cloud machine (app_version "web",
           licence claim client="web", app/web_client.py)
A person can use both.

How a record is placed (read-only; nothing here changes what anyone can do):
  * per call (gateway_usage, own_key_usage), feedback, artifact shares: the `client` column (migration 086),
    written from the licence the request came with. Rows from before it have NULL and are placed by the person's
    devices: a person with only web machines = web, everyone else = desktop. The console marks those numbers
    "estimated before <recorded_since>".
  * Chat vs Code: gateway_usage.surface, only when the app says which mode a call came from (NULL otherwise, shown
    as "not split yet"). For people, the web machine's own session list (web_session_summaries, migration 083) says
    how many Chat and Code sessions they have.
  * people: by their devices (and web_presence: a browser seen before the machine's first sign-in).

Every filter value is normalised here, and only fixed SQL text is ever built: the chosen value goes in as a bind
parameter. Callers keep their own staff/admin auth; this module never widens what a caller can see.
"""
from __future__ import annotations

import json
import logging
import threading

log = logging.getLogger("kryex.client_filter")

CLIENTS = ("desktop", "web")
SURFACES = ("chat", "code")


def norm_client(v) -> str:
    """'desktop' | 'web' | '' (everything)."""
    v = str(v or "").strip().lower()
    return v if v in CLIENTS else ""


def norm_surface(v, client: str = "web") -> str:
    """'chat' | 'code' | '' (both). Only meaningful in Web mode (the desktop app's mode isn't recorded per call)."""
    v = str(v or "").strip().lower()
    return v if (v in SURFACES and client == "web") else ""


def client_of_claims(claims: dict) -> str:
    """The app a licence belongs to: a web machine's licence carries client="web"; anything else is the desktop app."""
    return "web" if (claims or {}).get("client") == "web" else "desktop"


def surface_of_body(body) -> str | None:
    """What a model call says about its mode ("kryex_surface": "chat" | "code"), None when it says nothing. Only the
    two words are ever stored; the field never reaches the provider (gateway._strip_effort drops kryex_* keys)."""
    try:
        v = str((body or {}).get("kryex_surface") or "").strip().lower()
    except Exception:
        return None
    return v if v in SURFACES else None


# ── SQL ──────────────────────────────────────────────────────────────────────
def _has_web(uid_sql: str) -> str:
    return f"exists (select 1 from kryex.devices cfw where cfw.user_id = {uid_sql} and cfw.app_version = 'web')"


def _has_desktop(uid_sql: str) -> str:
    return (f"exists (select 1 from kryex.devices cfd where cfd.user_id = {uid_sql} "
            f"and coalesce(cfd.app_version, '') <> 'web')")


def estimated_client_sql(uid_sql: str) -> str:
    """For a row recorded before migration 086: 'web' when the person only ever used web machines, else 'desktop'."""
    return f"(case when {_has_web(uid_sql)} and not {_has_desktop(uid_sql)} then 'web' else 'desktop' end)"


def row_client_sql(alias: str = "g", uid_col: str = "user_id") -> str:
    """The app a usage-like row belongs to: its recorded client, else the estimate from the person's devices."""
    return f"coalesce({alias}.client, {estimated_client_sql(f'{alias}.{uid_col}')})"


def usage_scope(client: str, surface: str = "", alias: str = "g", uid_col: str = "user_id") -> tuple[str, dict]:
    """(' and ...', binds) narrowing gateway_usage / own_key_usage rows `alias` to one app (and, for web, one mode).
    ('', {}) for everything. A surface is matched only on rows that recorded one."""
    client = norm_client(client)
    if not client:
        return "", {}
    sql = f" and {row_client_sql(alias, uid_col)} = :cf_client"
    args = {"cf_client": client}
    surface = norm_surface(surface, client)
    if surface:
        sql += f" and {alias}.surface = :cf_surface"
        args["cf_surface"] = surface
    return sql, args


def record_client_sql(con, table: str, alias: str, uid_col: str = "user_id") -> str:
    """The app a feedback report / artifact share / usage row belongs to: its recorded client (migration 086), else
    the person's devices. Before the migration: the person's devices only."""
    if has_column(con, table, "client"):
        return row_client_sql(alias, uid_col)
    return estimated_client_sql(f"{alias}.{uid_col}")


def record_scope(con, client: str, table: str, alias: str, uid_col: str = "user_id") -> tuple[str, dict]:
    """(' and ...', binds) narrowing rows of `table` (with a `client` column from migration 086) to one app."""
    client = norm_client(client)
    if not client:
        return "", {}
    return f" and {record_client_sql(con, table, alias, uid_col)} = :cf_client", {"cf_client": client}


def device_client_sql(alias: str, uid_col: str = "user_id", dev_col: str = "device_id") -> str:
    """For rows that name the device they came from (session ratings, audit events): that device's app, exactly;
    rows without a known device are placed by the person's devices."""
    return (f"coalesce((select case when cfx.app_version = 'web' then 'web' else 'desktop' end from kryex.devices cfx "
            f"where cfx.user_id = {alias}.{uid_col} and cfx.device_id = {alias}.{dev_col} limit 1), "
            f"{estimated_client_sql(f'{alias}.{uid_col}')})")


def audit_scope(client: str, alias: str = "e") -> str:
    """SQL (no binds) for audit events one app produced: events naming a device (payload device_id) belong to that
    device's app; web.* events come from web machines. Events naming neither (console and staff actions, most
    server-side events) are in neither view -- the console says so."""
    client = norm_client(client)
    dev = f"{alias}.payload->>'device_id'"
    if client == "web":
        return (f"({alias}.kind like 'web.%' or {dev} in "
                f"(select cfa.device_id from kryex.devices cfa where cfa.app_version = 'web'))")
    if client == "desktop":
        return (f"({alias}.kind not like 'web.%' and {dev} in "
                f"(select cfa.device_id from kryex.devices cfa where coalesce(cfa.app_version, '') <> 'web'))")
    return ""


def _signed_in(app: str, uid_sql: str) -> str:
    return f"exists (select 1 from kryex.signin_apps cfs where cfs.user_id = {uid_sql} and cfs.app = '{app}')"


def signin_apps_ready(con) -> bool:
    """migration 087 applied (which app a person signs in from)."""
    return con is not None and has_column(con, "signin_apps", "app")


def person_scope(client: str, uid_sql: str, con=None) -> tuple[str, dict]:
    """(' and ...', binds) for people: web = has a web machine, a browser seen on app.kryexlabs.com, or signed in there
    (migration 087: counts someone whose machine never started); desktop = has the desktop app or signed in from it.
    A person with both is in both. `con` lets the sign-in record count (left out before migration 087)."""
    client = norm_client(client)
    sa = signin_apps_ready(con)
    if client == "web":
        return (f" and ({_has_web(uid_sql)} or exists (select 1 from kryex.web_presence cfp "
                f"where cfp.user_id = {uid_sql}){(' or ' + _signed_in('web', uid_sql)) if sa else ''})"), {}
    if client == "desktop":
        return f" and ({_has_desktop(uid_sql)}{(' or ' + _signed_in('desktop', uid_sql)) if sa else ''})", {}
    return "", {}


# ── What the console needs once per page ─────────────────────────────────────
_SINCE = {"v": None, "known": False}
_SINCE_LOCK = threading.Lock()


def recorded_since(con) -> str | None:
    """The first day a call carried its app (ISO date), None while none has. Cached once known (it never moves)."""
    if _SINCE["known"]:
        return _SINCE["v"]
    try:
        r = con.run("select min(ts) from kryex.gateway_usage where client is not null")
    except Exception:
        return None                      # migration 086 not applied: nothing recorded yet
    v = r[0][0] if r else None
    if v is None:
        return None
    with _SINCE_LOCK:
        _SINCE.update(v=v.date().isoformat() if hasattr(v, "date") else str(v)[:10], known=True)
    return _SINCE["v"]


def surface_recorded(con) -> bool:
    """Any call has said Chat or Code (the Chat/Code split of usage exists at all)."""
    try:
        return bool(con.run("select 1 from kryex.gateway_usage where surface is not null limit 1"))
    except Exception:
        return False


def info(con) -> dict:
    """The facts every Desktop|Web view shows next to its numbers."""
    return {"recorded_since": recorded_since(con), "surface_recorded": surface_recorded(con)}


_COLS: dict = {}


def has_column(con, table: str, column: str) -> bool:
    """migration 086 applied? Cached once True (a column never disappears under a running server)."""
    key = (table, column)
    if _COLS.get(key):
        return True
    try:
        ok = bool(con.run("""select 1 from information_schema.columns
                              where table_schema = 'kryex' and table_name = :t and column_name = :c""",
                          t=table, c=column))
    except Exception:
        ok = False
    if ok:
        _COLS[key] = True
    return ok


def people(con, org_id: str | None = None, limit: int = 20000) -> dict:
    """{user_id: {"desktop": bool, "web": bool, "web_machine": bool, "chat": n, "code": n, "web_seen_at": iso|None}} for
    every person with a device, a web browser seen, or a recorded sign-in (migration 087) -- one org's people (org_id),
    or everyone (None: Kryex Labs staff only). web_machine: their cloud machine has started at least once (False for
    someone who signed in on the web whose machine never came up). People who never opened either app are left out
    (the console shows them under "All" only)."""
    sa = signin_apps_ready(con)
    scope, args = "", {"lim": limit}
    if org_id:
        # A profile without an org belongs to the default org (the same read-time rule as admin_api._ORG_SCOPE).
        from . import policy as _policy
        scope = (" and (pr.org_id = cast(:o as uuid) or (pr.org_id is null "
                 "and cast(:o as uuid) = cast(:dorg as uuid)))")
        args.update(o=org_id, dorg=_policy.DEFAULT_ORG)
    sql = f"""
        with ids as (
            select user_id from kryex.devices
            union select user_id from kryex.web_presence
            {"union select user_id from kryex.signin_apps" if sa else ""}
        )
        select i.user_id::text,
               exists (select 1 from kryex.devices d where d.user_id = i.user_id and coalesce(d.app_version, '') <> 'web')
                 {("or " + _signed_in('desktop', 'i.user_id')) if sa else ""},
               exists (select 1 from kryex.devices d where d.user_id = i.user_id and d.app_version = 'web')
                 or exists (select 1 from kryex.web_presence w where w.user_id = i.user_id)
                 {("or " + _signed_in('web', 'i.user_id')) if sa else ""},
               (select max(w.seen_at) from kryex.web_presence w where w.user_id = i.user_id),
               exists (select 1 from kryex.devices d where d.user_id = i.user_id and d.app_version = 'web'),
               {{sessions}}
          from ids i
          {"join kryex.profiles pr on pr.user_id = i.user_id" if org_id else ""}
         where true{scope}
         limit :lim"""
    try:
        rows = con.run(sql.replace("{sessions}", "(select s.sessions from kryex.web_session_summaries s "
                                                 "where s.user_id = i.user_id)"), **args)
    except Exception:
        # Migration 083 (the web machines' session lists) not applied: everything else still answers.
        rows = con.run(sql.replace("{sessions}", "null::jsonb"), **args)
    out = {}
    for uid, desk, web, seen, machine, sessions in rows:
        chat = code = 0
        try:
            items = sessions if isinstance(sessions, list) else json.loads(sessions or "[]")
            for s in items or []:
                if isinstance(s, dict):
                    if s.get("kind") == "code":
                        code += 1
                    else:
                        chat += 1
        except Exception:
            pass
        out[uid] = {"desktop": bool(desk), "web": bool(web), "web_machine": bool(machine), "chat": chat, "code": code,
                    "web_seen_at": seen.isoformat() if hasattr(seen, "isoformat") else None}
    return out
