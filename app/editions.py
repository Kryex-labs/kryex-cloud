"""Kryex editions: which one a person is in, and what that edition allows (docs/EDITIONS.md).

  individual  self-serve: the person connects their own MCP servers, connectors and plugins; no admin of their own,
              so no access requests. Kryex's platform safety (free-model rules, rate limits, blocks) still applies.
  enterprise  governed: the organization's admins decide (grants, approvals, admin-registered connections).

Chosen PER ORGANIZATION, here and nowhere else:
  orgs.settings.edition  "individual" | "enterprise"
  not set                "individual" for the free-users org (policy.FREE_ORG), "enterprise" for every other org,
                         so every existing company org stays governed without a data change.
  KRYEX_EDITION=enterprise  (a self-hosted build) -> "enterprise" for every org, whatever the settings say.

Fail-safe: anything unreadable answers "enterprise" (governed), never "individual" -- an error must not hand out
self-serve powers inside a company org. The one exception is the free-users org's DEFAULT, which needs no row.
"""
import logging
import os
import uuid as _uuidlib

log = logging.getLogger("kryex.editions")

INDIVIDUAL, ENTERPRISE = "individual", "enterprise"
EDITIONS = (INDIVIDUAL, ENTERPRISE)

# What each edition lets a person do for themselves. The clients read these from the manifest (`edition.features`);
# the server enforces each one where the action happens -- the list is a description, not the lock.
FEATURES = {
    INDIVIDUAL: {"personal_mcp_servers": True, "local_mcp_servers": True, "personal_plugins": True,
                 "access_requests": False},
    ENTERPRISE: {"personal_mcp_servers": False, "local_mcp_servers": False, "personal_plugins": False,
                 "access_requests": True},
}


def build_edition() -> str:
    """The edition this server was built/deployed as: "enterprise" for a self-hosted install, else "" (cloud)."""
    v = os.environ.get("KRYEX_EDITION", "").strip().lower()
    return ENTERPRISE if v == ENTERPRISE else ""


def _uuid(v) -> str:
    """The id as a canonical uuid string, or "" -- checked HERE so a bad id never reaches SQL (a failed statement
    would abort the caller's transaction)."""
    try:
        return str(_uuidlib.UUID(str(v)))
    except (ValueError, TypeError, AttributeError):
        return ""


def _default_for(org_id: str) -> str:
    from . import policy as _policy
    return INDIVIDUAL if str(org_id or "") == _policy.FREE_ORG else ENTERPRISE


def for_org(con, org_id: str) -> str:
    """The edition of one organization. Never raises."""
    if build_edition() == ENTERPRISE:
        return ENTERPRISE
    from . import policy as _policy
    oid = _uuid(org_id or _policy.DEFAULT_ORG)
    if not oid:
        return ENTERPRISE
    try:
        r = con.run("select settings->>'edition' from kryex.orgs where id = cast(:o as uuid)", o=oid)
    except Exception as e:
        log.warning("edition of org %s not read (%s): governed", oid, e)
        return ENTERPRISE if oid != _policy.FREE_ORG else INDIVIDUAL
    v = str(r[0][0] or "").strip().lower() if r and r[0] else ""
    return v if v in EDITIONS else _default_for(oid)


def for_user(con, user_id: str) -> str:
    """The edition of the organization this person belongs to (no profile -> the default org's)."""
    from . import policy as _policy
    uid = _uuid(user_id)
    if not uid:
        return ENTERPRISE
    try:
        r = con.run("select coalesce(org_id::text, '') from kryex.profiles where user_id = cast(:u as uuid)", u=uid)
        org_id = r[0][0] if r and r[0][0] else _policy.DEFAULT_ORG
    except Exception as e:
        log.warning("edition of user %s not read (%s): governed", user_id, e)
        return ENTERPRISE
    return for_org(con, org_id)


def self_serve(con, org_id: str) -> bool:
    return for_org(con, org_id) == INDIVIDUAL


def allows(con, org_id: str, feature: str) -> bool:
    """Whether people in this org may do `feature` for themselves (a key of FEATURES)."""
    return bool(FEATURES[for_org(con, org_id)].get(feature))


def manifest_block(con, org_id: str) -> dict:
    """What the desktop and the web version receive (manifest `edition`)."""
    name = for_org(con, org_id)
    return {"name": name, "self_serve": name == INDIVIDUAL, "features": dict(FEATURES[name])}
