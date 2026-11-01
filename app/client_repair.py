"""Remote repair of what Kryex Code has LEARNED on a person's computer.

Kryex Code notes things it observes about models -- "this model can't read images", "this model refused a prompt this
big" -- and acts on those notes from then on. A note learned during a bug that has since been fixed keeps the app
broken for that person until someone deletes a file by hand (2026-11-01, KX-677: Claude Haiku silently lost every
image for weeks). This lets Kryex Labs staff clear those notes remotely, for one person or for everyone, without the
person doing anything.

How: a reset stamp (an ISO time) rides in the person's manifest as `client_reset` -- the newer of their own stamp
(profiles.settings.client_reset) and the global one (the default org's settings.client_reset_all). Kryex Code clears
its learned notes when it sees a stamp newer than the last one it applied. Only learned notes are cleared: never keys,
sessions, settings, rules or skills. Setting a stamp bumps the manifest, so a running app hears about it within
seconds (the manifest stream).
"""
import json
from datetime import datetime, timezone

DEFAULT_ORG = "00000000-0000-0000-0000-000000000001"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def stamp(con, user_id: str) -> str:
    """The reset stamp for this person's manifest: the newer of theirs and the global one ("" = none)."""
    try:
        r = con.run("""select coalesce((select settings->>'client_reset' from kryex.profiles where user_id = cast(:u as uuid)), ''),
                              coalesce((select settings->>'client_reset_all' from kryex.orgs where id = cast(:o as uuid)), '')""",
                    u=user_id, o=DEFAULT_ORG)
        mine, everyone = (r[0][0] or "", r[0][1] or "") if r else ("", "")
        return max(mine, everyone)          # ISO-8601 UTC strings compare in time order
    except Exception:
        return ""


def reset_user(con, user_id: str, actor: str, reason: str = "") -> str:
    """Clear one person's learned notes the next time their app syncs. Returns the stamp."""
    from . import policy as _policy
    st = _now()
    r = con.run("""update kryex.profiles
                      set settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{client_reset}', to_jsonb(cast(:s as text)), true)
                    where user_id = cast(:u as uuid) returning coalesce(email, ''), coalesce(org_id::text, '')""", s=st, u=user_id)
    if not r:
        raise ValueError("no such account")
    email, org = r[0]
    _policy.audit_event(con, "admin", actor, "platform.client_reset",
                        {"user_id": user_id, "email": email, "reason": (reason or "")[:300], "stamp": st},
                        org_id=org or DEFAULT_ORG)
    _policy.bump_manifest(con, user_id)
    return st


def reset_all(con, actor: str, reason: str = "") -> dict:
    """Clear everyone's learned notes on their next sync (after fixing a bug that taught apps something wrong)."""
    from . import policy as _policy
    st = _now()
    con.run("""update kryex.orgs set settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{client_reset_all}', to_jsonb(cast(:s as text)), true)
                where id = cast(:o as uuid)""", s=st, o=DEFAULT_ORG)
    _policy.audit_event(con, "admin", actor, "platform.client_reset_all", {"reason": (reason or "")[:300], "stamp": st},
                        org_id=DEFAULT_ORG)
    ids = [r[0] for r in con.run("select user_id::text from kryex.profiles where status = 'active'")]
    n = _policy.bump_manifests(con, ids)
    return {"stamp": st, "notified": n}
