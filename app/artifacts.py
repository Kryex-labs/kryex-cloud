"""Kryex Artifacts — sharing (migrations 062, 065).

A Kryex Code artifact (a live HTML report or dashboard the agent built) lives on the person's machine. Sharing
uploads a snapshot of one version; the link (https://www.kryexlabs.com/artifact/<token>, the older /a/<token> keeps
working) shows that snapshot until the owner updates, resets or stops it, or the link expires.

Who can see a share is the owner's choice, inside the organization's sharing policy:

    private  only the owner           people  invited emails, signed in with that email
    org      anyone in the owner's organization: their Kryex account is in it, their email domain is one the
             organization proved it owns (DNS), or the organization has invited them (viewer_orgs). Never in the
             free-users org, whose members are strangers
    public   anyone with the link (view only)

Every share inherits, and is re-checked against on EVERY view (so a change takes effect on links that already exist):
    • the organization's policy (orgs.settings.artifacts): sharing on/off, public links, outside emails, the longest a
      link may live (max_link_days), whether viewers may download a copy (allow_viewer_export)
    • the owner's account: a suspended, blocked or deleted owner's links stop opening
    • the viewer's account (restricted shares): a suspended or blocked account is refused
    • the link's own expiry (expires_at) and revocation
    • the network guard (main.py): refused answers here (401/403/404) count toward the automatic network block, so
      guessing tokens (144 random bits) from one network ends in a block long before it could ever succeed

The HTML is stored and returned as data. It is only ever rendered by the viewer page inside a sandboxed iframe with no
network access (kryex_labs components/ArtifactViewer.tsx); nothing here serves it as a page.

Routers:
    member_router  /v1/artifacts/...     Kryex Code (licence auth)
    public_router  /v1/shared/{token}    the viewer page (no auth, or a Supabase bearer for people/org shares)
                   /v1/artifacts/listed  the Artifacts list on kryexlabs.com/artifacts (Supabase bearer)
    router         /admin/artifacts/...  Kryex Admin (admin auth)
"""
import datetime as _dt
import json
import os
import re
import secrets

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel

from .admin_api import _caller_org, admin_auth, get_current_admin_email
from .gateway import license_user
from .main import db, verify_supabase_bearer
from . import policy as _policy

router = APIRouter(prefix="/admin")
member_router = APIRouter()
public_router = APIRouter()

SHARE_BASE_URL = os.environ.get("KRYEX_ARTIFACT_SHARE_URL", "https://www.kryexlabs.com/artifact/").rstrip("/") + "/"
MAX_HTML_CHARS = 400_000          # same limit the desktop stores (artifacts_store.MAX_ARTIFACT_CHARS)
MAX_TITLE_CHARS = 120
MAX_EMAILS = 50
LEVELS = ("private", "people", "org", "public")
EXPIRY_CHOICES = (1, 7, 30, 90)   # days; 0 = never
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_ART_ID_RE = re.compile(r"^art_[0-9a-f]{8}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
_DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")

DEFAULT_POLICY = {"sharing_enabled": True, "allow_public": True, "allow_external_emails": True, "allowed_domains": [],
                  "max_link_days": 0, "allow_viewer_export": True}


def _now():
    return _dt.datetime.now(_dt.timezone.utc)


# ── policy ───────────────────────────────────────────────────────────────────
def _settings(con, oid: str) -> dict:
    rows = con.run("select settings from kryex.orgs where id = cast(:o as uuid)", o=oid)
    s = (rows[0][0] if rows and rows[0][0] else {}) or {}
    if isinstance(s, str):
        s = json.loads(s)
    return s if isinstance(s, dict) else {}


def org_policy(con, oid: str) -> dict:
    raw = _settings(con, oid).get("artifacts") or {}
    p = dict(DEFAULT_POLICY)
    for k in ("sharing_enabled", "allow_public", "allow_external_emails", "allow_viewer_export"):
        if isinstance(raw.get(k), bool):
            p[k] = raw[k]
    p["allowed_domains"] = [d for d in (raw.get("allowed_domains") or []) if isinstance(d, str)]
    mx = raw.get("max_link_days")
    p["max_link_days"] = mx if isinstance(mx, int) and not isinstance(mx, bool) and 0 <= mx <= 3650 else 0
    return p


def allowed_levels(oid: str, pol: dict) -> list:
    if not pol["sharing_enabled"]:
        return ["private"]
    lv = ["private", "people"]
    if oid != _policy.FREE_ORG:
        lv.append("org")
    if pol["allow_public"]:
        lv.append("public")
    return lv


def allowed_expiry(pol: dict) -> list:
    """The expiry choices (days, 0 = never) the share dialog may offer under this policy."""
    mx = pol.get("max_link_days") or 0
    if not mx:
        return [0, *EXPIRY_CHOICES]
    days = [d for d in EXPIRY_CHOICES if d <= mx]
    return days if mx in days else [*days, mx]


def effective_expiry(expires_at, updated_at, pol: dict):
    """When a link stops opening: its own expiry, or the organization's cap counted from the last update, whichever
    comes first (None = never)."""
    out = expires_at
    mx = pol.get("max_link_days") or 0
    if mx and updated_at is not None:
        cap = updated_at + _dt.timedelta(days=mx)
        out = cap if out is None or cap < out else out
    return out


def _domain(email: str) -> str:
    return email.rsplit("@", 1)[-1].lower() if "@" in email else ""


def _check_emails(emails: list, owner_email: str, pol: dict) -> list:
    out = []
    for e in emails or []:
        e = str(e or "").strip().lower()
        if not e:
            continue
        if not _EMAIL_RE.match(e) or len(e) > 254:
            raise HTTPException(422, f"'{e}' isn't an email address.")
        if e not in out:
            out.append(e)
    if len(out) > MAX_EMAILS:
        raise HTTPException(422, f"Share with at most {MAX_EMAILS} people at once.")
    if not pol["allow_external_emails"]:
        ok = {_domain(owner_email)} | {d.lower() for d in pol["allowed_domains"]}
        outside = [e for e in out if _domain(e) not in ok]
        if outside:
            raise HTTPException(403, "Your organization only allows sharing with "
                                     + ", ".join(sorted("@" + d for d in ok if d)) + f" addresses — not {outside[0]}.")
    return out


def _account_ok(con, user_id: str | None, email: str, need_profile: bool = True) -> bool:
    """An active Kryex account that isn't on the block list. Owners always need an active Kryex profile; a viewer
    (need_profile=False) may be someone signed in who hasn't used Kryex Code yet -- refused only if blocked or
    suspended."""
    from . import user_admin as _ua
    try:
        if email and _ua.is_blocked(db, email):
            return False
    except Exception:
        pass
    if not user_id:
        return True
    rows = con.run("select coalesce(status, 'active') from kryex.profiles where user_id = cast(:u as uuid)", u=user_id)
    if not rows:
        return not need_profile
    return rows[0][0] == "active"


# ── helpers ──────────────────────────────────────────────────────────────────
def _ts(v):
    try:
        return v.isoformat()
    except Exception:
        return v


_SHARE_COLS = ("id, token, access, emails, title, version, views, created_at, updated_at, revoked_at, local_artifact_id, "
               "expires_at, listed")


def _share_row(r, pol: dict | None = None) -> dict:
    (sid, token, access, emails, title, version, views, created, updated, revoked, local_id, expires, listed) = r[:13]
    eff = effective_expiry(expires, updated, pol) if pol else expires
    return {"id": str(sid), "token": token, "url": SHARE_BASE_URL + token, "access": access,
            "emails": list(emails or []), "title": title, "version": version, "views": views,
            "created_at": _ts(created), "updated_at": _ts(updated), "revoked": bool(revoked),
            "artifact_id": local_id, "expires_at": _ts(eff), "expired": bool(eff and eff <= _now()),
            "listed": bool(listed)}


def _live_share(con, owner_id: str, artifact_id: str):
    rows = con.run(f"select {_SHARE_COLS} from kryex.artifact_shares where owner_id = cast(:u as uuid) "
                   "and local_artifact_id = :a and revoked_at is null", u=owner_id, a=artifact_id)
    return rows[0] if rows else None


def _art_id(v: str) -> str:
    v = str(v or "").strip()
    if not _ART_ID_RE.match(v):
        raise HTTPException(422, "Not an artifact id.")
    return v


def _member_ctx(con, user: dict):
    from .gateway import _user_org
    uid = user["sub"]
    oid = _user_org(con, uid)
    owner_email = (con.run("select email from kryex.profiles where user_id = cast(:u as uuid)", u=uid) or [[""]])[0][0] \
        or user.get("email") or ""
    return uid, oid, owner_email, org_policy(con, oid)


# ── Kryex Code (member) ──────────────────────────────────────────────────────
@member_router.get("/v1/artifacts/policy")
def member_policy(user: dict = Depends(license_user)):
    """What the share dialog may offer this person."""
    with db() as con:
        _uid, oid, owner_email, pol = _member_ctx(con, user)
        org_name = ""
        if oid != _policy.FREE_ORG:
            r = con.run("select name from kryex.orgs where id = cast(:o as uuid)", o=oid)
            org_name = (r[0][0] if r else "") or ""
    return {"levels": allowed_levels(oid, pol), "allow_external_emails": pol["allow_external_emails"],
            "allowed_domains": pol["allowed_domains"], "free_plan": oid == _policy.FREE_ORG,
            "expiry_days": allowed_expiry(pol), "max_link_days": pol["max_link_days"], "org_name": org_name,
            "allow_viewer_export": pol["allow_viewer_export"], "share_base_url": SHARE_BASE_URL, "email": owner_email}


@member_router.get("/v1/artifacts/share/{artifact_id}")
def member_get_share(artifact_id: str, user: dict = Depends(license_user)):
    aid = _art_id(artifact_id)
    with db() as con:
        r = _live_share(con, user["sub"], aid)
        pol = org_policy(con, _member_ctx(con, user)[1]) if r else None
    return {"share": _share_row(r, pol) if r else None}


class ShareBody(BaseModel):
    artifact_id: str
    title: str = ""
    html: str
    version: int = 1
    access: str = "private"
    emails: list[str] = []
    expires_days: int | None = None   # None: keep the current expiry (never for a new link); 0: never
    listed: bool | None = None        # None: keep (off for a new link)


@member_router.put("/v1/artifacts/share")
def member_share(body: ShareBody, user: dict = Depends(license_user)):
    """Create or update this artifact's share (one live share per artifact). The HTML is the version to show."""
    aid = _art_id(body.artifact_id)
    access = (body.access or "private").strip().lower()
    if access not in LEVELS:
        raise HTTPException(422, "Unknown access level.")
    html = (body.html or "").replace("\x00", "")
    if not html.strip():
        raise HTTPException(422, "The artifact is empty.")
    if len(html) > MAX_HTML_CHARS:
        raise HTTPException(413, f"The artifact is {len(html):,} characters — sharing allows {MAX_HTML_CHARS:,}.")
    title = (body.title or "").strip()[:MAX_TITLE_CHARS] or "Untitled artifact"
    with db() as con:
        uid, oid, owner_email, pol = _member_ctx(con, user)
        if not _account_ok(con, uid, owner_email):
            raise HTTPException(403, "Your account can't share artifacts right now.")
        if access not in allowed_levels(oid, pol):
            raise HTTPException(403, {"private": "Sharing is off.", "org": "Organization sharing isn't available here.",
                                      "public": "Your organization doesn't allow public links."}.get(access, "Not allowed."))
        emails = _check_emails(body.emails, owner_email, pol) if access == "people" else []
        if access == "people" and not emails:
            access = "private"            # "Only people invited" with nobody invited yet = only the owner
        prev = _live_share(con, uid, aid)

        if body.expires_days is None:
            expires = prev[11] if prev else None
            if expires is None and pol["max_link_days"]:
                expires = _now() + _dt.timedelta(days=pol["max_link_days"])
        else:
            d = int(body.expires_days)
            if d not in allowed_expiry(pol):
                raise HTTPException(403, f"Your organization's links expire within {pol['max_link_days']} days."
                                    if pol["max_link_days"] else "Pick 1, 7, 30 or 90 days, or never.")
            expires = None if d == 0 else _now() + _dt.timedelta(days=d)
        listed = bool(prev[12]) if (body.listed is None and prev) else bool(body.listed)

        # Per-account limits on invite emails and stored bytes (app/free_guard.py): before anything is saved.
        from . import free_guard as _fg
        _fg.share_storage(con, uid, len(html), except_artifact=aid)
        _fg.share_emails(con, uid, len([e for e in emails if e not in set((prev[3] or []) if prev else [])
                                        and e != (owner_email or "").lower()]))

        if prev:
            old_emails = set(prev[3] or [])
            con.run("""update kryex.artifact_shares set title = :t, html = :h, html_chars = :n, version = :v, access = :a,
                           emails = cast(:e as text[]), expires_at = :x, listed = :l, updated_at = now()
                       where id = cast(:i as uuid)""",
                    t=title, h=html, n=len(html), v=int(body.version or 1), a=access, e=emails, x=expires, l=listed,
                    i=str(prev[0]))
            sid = str(prev[0])
            kind = "artifact.share_updated"
        else:
            old_emails = set()
            token = secrets.token_urlsafe(18)
            rows = con.run("""insert into kryex.artifact_shares (token, org_id, owner_id, owner_email, local_artifact_id, title,
                                  access, emails, html, html_chars, version, expires_at, listed)
                              values (:k, cast(:o as uuid), cast(:u as uuid), :oe, :aid, :t, :a, cast(:e as text[]), :h, :n,
                                      :v, :x, :l)
                              returning id""",
                           k=token, o=oid, u=uid, oe=owner_email, aid=aid, t=title, a=access, e=emails, h=html,
                           n=len(html), v=int(body.version or 1), x=expires, l=listed)
            sid = str(rows[0][0])
            kind = "artifact.shared"
            # Which app shared it (desktop app or web machine, from the licence): migration 086, app/client_filter.py.
            from . import client_filter as _cf
            if _cf.has_column(con, "artifact_shares", "client"):
                con.run("update kryex.artifact_shares set client = :c where id = cast(:i as uuid)",
                        c=_cf.client_of_claims(user), i=sid)
        r = con.run(f"select {_SHARE_COLS} from kryex.artifact_shares where id = cast(:i as uuid)", i=sid)[0]
        share = _share_row(r, pol)
        _policy.audit_event(con, "user", owner_email or uid, kind,
                            {"share_id": sid, "artifact_id": aid, "title": title, "access": access,
                             "emails": emails, "version": int(body.version or 1), "chars": len(html),
                             "expires_at": share["expires_at"], "listed": listed}, org_id=oid)
    new_people = [e for e in emails if e not in old_emails and e != (owner_email or "").lower()]
    if new_people:
        from . import notify
        for e in new_people:
            notify.send_async("artifact_shared", e, {"title": title, "owner": owner_email, "url": share["url"]},
                              ref=f"artifact:{sid}:{e}")
    return {"share": share}


@member_router.post("/v1/artifacts/share/{artifact_id}/reset")
def member_reset_link(artifact_id: str, user: dict = Depends(license_user)):
    """A new link for the same share; the old one stops working at once. Access, people and expiry stay."""
    aid = _art_id(artifact_id)
    with db() as con:
        uid, oid, owner_email, pol = _member_ctx(con, user)
        r = _live_share(con, uid, aid)
        if not r:
            raise HTTPException(404, "This artifact isn't shared.")
        token = secrets.token_urlsafe(18)
        con.run("update kryex.artifact_shares set token = :k, token_reset_at = now() where id = cast(:i as uuid)",
                k=token, i=str(r[0]))
        r = con.run(f"select {_SHARE_COLS} from kryex.artifact_shares where id = cast(:i as uuid)", i=str(r[0]))[0]
        _policy.audit_event(con, "user", owner_email or uid, "artifact.link_reset",
                            {"share_id": str(r[0]), "artifact_id": aid, "title": r[4]}, org_id=oid)
    return {"share": _share_row(r, pol)}


@member_router.delete("/v1/artifacts/share/{artifact_id}")
def member_unshare(artifact_id: str, user: dict = Depends(license_user)):
    aid = _art_id(artifact_id)
    from .gateway import _user_org
    with db() as con:
        r = _live_share(con, user["sub"], aid)
        if not r:
            return {"ok": True, "revoked": False}
        oid = _user_org(con, user["sub"])
        # The page itself is deleted at once (a revoked link never opens again; sharing again uploads it afresh).
        con.run("""update kryex.artifact_shares set revoked_at = now(), revoked_by = :b, html = '', html_chars = 0
                   where id = cast(:i as uuid)""", b=user.get("email") or user["sub"], i=str(r[0]))
        _policy.audit_event(con, "user", user.get("email") or user["sub"], "artifact.unshared",
                            {"share_id": str(r[0]), "artifact_id": aid, "title": r[4]}, org_id=oid)
    return {"ok": True, "revoked": True}


# ── Viewer (public) ──────────────────────────────────────────────────────────
def viewer_orgs(con, viewer: dict) -> set:
    """Every organization this signed-in person belongs to for "Anyone at <organization>" links:
        • the organization their Kryex account is in
        • an organization that has PROVEN it owns their email domain (DNS-verified, kryex.sso_domains) -- so
          everyone with a company address can open company links, even before they first use Kryex Code
        • an organization that has invited their email and is waiting for them (kryex.pending_org_invites)
    The free-users organization never counts: its members are strangers to each other."""
    out = set()
    email = (viewer.get("email") or "").strip().lower()
    try:
        r = con.run("select org_id::text from kryex.profiles where user_id = cast(:u as uuid)", u=viewer.get("user_id"))
        if r and r[0][0]:
            out.add(r[0][0])
    except Exception:
        pass
    if "@" in email:
        dom = email.rsplit("@", 1)[1]
        try:
            for (o,) in con.run("select org_id::text from kryex.sso_domains where domain = :d and verified_at is not null",
                                d=dom):
                out.add(o)
        except Exception:
            pass
        try:
            for (o,) in con.run("select org_id::text from kryex.pending_org_invites where lower(email) = :e", e=email):
                out.add(o)
        except Exception:
            pass
    out.discard(_policy.FREE_ORG)
    return out


def _viewer(con, authorization: str, access: str):
    """The signed-in viewer for a restricted share, or 401 asking them to sign in. Never reveals the title."""
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, {"sign_in": True, "access": access})
    try:
        viewer = verify_supabase_bearer(authorization[7:])
    except HTTPException:
        raise HTTPException(401, {"sign_in": True, "access": access, "expired": True})
    if not _account_ok(con, viewer.get("user_id"), (viewer.get("email") or "").lower(), need_profile=False):
        raise HTTPException(403, "This Kryex account can't open shared artifacts.")
    return viewer


@public_router.get("/v1/shared/{token}")
def view_shared(token: str, authorization: str = Header(default="")):
    """The shared artifact, if this viewer may see it.
    401 {sign_in: true} restricted share, not signed in · 403 no access · 404 off or unknown · 410 expired."""
    if not _TOKEN_RE.match(token or ""):
        raise HTTPException(404, "This link doesn't exist.")
    with db() as con:
        rows = con.run("""select s.id, s.org_id::text, s.owner_email, s.title, s.access, s.emails, s.html, s.version,
                                 s.updated_at, s.revoked_at, s.expires_at, s.owner_id::text
                          from kryex.artifact_shares s where s.token = :k""", k=token)
        if not rows or rows[0][9] is not None:
            raise HTTPException(404, "This link was turned off or doesn't exist.")
        sid, oid, owner_email, title, access, emails, html, version, updated, _, expires, owner_id = rows[0]
        if not _account_ok(con, owner_id, (owner_email or "").lower()):
            raise HTTPException(404, "This link was turned off or doesn't exist.")
        pol = org_policy(con, oid)
        if access not in allowed_levels(oid, pol) or access == "private":
            raise HTTPException(403, "This artifact isn't shared right now.")
        eff = effective_expiry(expires, updated, pol)
        if eff is not None and eff <= _now():
            raise HTTPException(410, "This link expired. Ask the person who shared it for a new one.")
        viewer = None
        if access != "public":
            viewer = _viewer(con, authorization, access)
            vemail = (viewer.get("email") or "").lower()
            allowed = vemail == (owner_email or "").lower()
            if not allowed and access == "people":
                allowed = vemail in [e.lower() for e in (emails or [])]
            if not allowed and access == "org":
                allowed = oid in viewer_orgs(con, viewer)
            if not allowed:
                raise HTTPException(403, f"You're signed in as {vemail}, which doesn't have access to this artifact.")
        con.run("update kryex.artifact_shares set views = views + 1, last_viewed_at = now() where id = cast(:i as uuid)",
                i=str(sid))
        if viewer:
            _policy.audit_event(con, "user", viewer.get("email") or viewer["user_id"], "artifact.viewed",
                                {"share_id": str(sid), "title": title, "access": access}, org_id=oid)
    return {"title": title, "html": html, "version": version, "updated_at": _ts(updated), "access": access,
            "owner": owner_email if access != "public" else "", "expires_at": _ts(eff),
            "export": bool(pol["allow_viewer_export"])}


@public_router.get("/v1/artifacts/listed")
def listed_for_viewer(authorization: str = Header(default="")):
    """kryexlabs.com/artifacts: what this signed-in person may open — shared with them by email, listed shares in their
    organization, and their own live links. Titles and links only (never the HTML); everything the viewer check
    refuses (policy, expiry, a suspended owner) is left out."""
    with db() as con:
        viewer = _viewer(con, authorization, "people")
        vemail = (viewer.get("email") or "").lower()
        orgs = sorted(viewer_orgs(con, viewer)) or [_policy.FREE_ORG]
        rows = con.run("""select s.token, s.title, s.access, s.owner_email, s.updated_at, s.expires_at, s.org_id::text,
                                 s.owner_id::text, s.listed, s.emails, coalesce(p.status, 'deleted')
                          from kryex.artifact_shares s left join kryex.profiles p on p.user_id = s.owner_id
                          where s.revoked_at is null and s.access <> 'private' and (
                                lower(s.owner_email) = :e
                             or (s.access = 'people' and :e = any(s.emails))
                             or (s.listed and s.access in ('org', 'public') and s.org_id::text = any(:os)
                                 and s.org_id <> cast(:free as uuid)))
                          order by s.updated_at desc limit 300""",
                       e=vemail, os=orgs, free=_policy.FREE_ORG)
        pols: dict = {}
        out = {"mine": [], "shared_with_me": [], "organization": []}
        now = _now()
        for (tok, title, access, oemail, updated, expires, oid, owner_id, listed, emails, status) in rows:
            if oid not in pols:
                pols[oid] = org_policy(con, oid)
            pol = pols[oid]
            if access not in allowed_levels(oid, pol) or status != "active":
                continue
            eff = effective_expiry(expires, updated, pol)
            if eff is not None and eff <= now:
                continue
            item = {"title": title, "url": SHARE_BASE_URL + tok, "access": access, "owner": oemail,
                    "updated_at": _ts(updated), "expires_at": _ts(eff)}
            if (oemail or "").lower() == vemail:
                out["mine"].append(item)
            elif access == "people":
                out["shared_with_me"].append(item)
            else:
                out["organization"].append(item)
    return {"email": vemail, **out}


# ── Kryex Admin ──────────────────────────────────────────────────────────────
@router.get("/artifacts")
def admin_list(status: str = "live", q: str = "", client: str = "", admin: dict = Depends(admin_auth)):
    from . import client_filter as _cf
    client = _cf.norm_client(client)
    with db() as con:
        oid = _caller_org(con, admin)
        where = ["org_id = cast(:o as uuid)"]
        args = {"o": oid}
        # client: the app that shared it (app/client_filter.py); shares from before migration 086 by the person.
        s_alias = "artifact_shares"
        csql = _cf.record_client_sql(con, "artifact_shares", s_alias, "owner_id")
        if client:
            where.append(f"{csql} = :cf_client"); args["cf_client"] = client
        if status == "live":
            where.append("revoked_at is null")
        elif status == "revoked":
            where.append("revoked_at is not null")
        if q.strip():
            where.append("(title ilike :q or owner_email ilike :q)")
            args["q"] = f"%{q.strip()}%"
        rows = con.run(f"""select {_SHARE_COLS}, owner_email, html_chars, last_viewed_at, revoked_by, {csql}
                           from kryex.artifact_shares where {' and '.join(where)}
                           order by updated_at desc limit 500""", **args)
        pol = org_policy(con, oid)
    out = []
    for r in rows:
        d = _share_row(r[:13], pol)
        d.update(owner=r[13], chars=r[14], last_viewed_at=_ts(r[15]), revoked_by=r[16] or "", client=r[17],
                 blocked_by_policy=(not r[9]) and r[2] not in allowed_levels(oid, pol))
        out.append(d)
    return {"shares": out, "policy": pol, "levels": allowed_levels(oid, pol), "free_org": oid == _policy.FREE_ORG,
            "client": {"client": client}}


@router.post("/artifacts/{share_id}/revoke")
def admin_revoke(share_id: str, admin: dict = Depends(admin_auth)):
    if not re.match(r"^[0-9a-f-]{36}$", share_id or ""):
        raise HTTPException(404, "Not found")
    with db() as con:
        oid = _caller_org(con, admin)
        who = get_current_admin_email(admin)
        rows = con.run("""update kryex.artifact_shares set revoked_at = now(), revoked_by = :b, html = '', html_chars = 0
                          where id = cast(:i as uuid) and org_id = cast(:o as uuid) and revoked_at is null
                          returning title, owner_email""", b=who, i=share_id, o=oid)
        if not rows:
            raise HTTPException(404, "That share isn't live in your organization.")
        _policy.audit_event(con, "admin", who, "artifact.revoked",
                            {"share_id": share_id, "title": rows[0][0], "owner": rows[0][1]}, org_id=oid)
    return {"ok": True}


@router.get("/artifacts/policy")
def admin_get_policy(admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        pol = org_policy(con, oid)
    return {"policy": pol, "levels": allowed_levels(oid, pol), "free_org": oid == _policy.FREE_ORG}


class PolicyBody(BaseModel):
    sharing_enabled: bool | None = None
    allow_public: bool | None = None
    allow_external_emails: bool | None = None
    allowed_domains: list[str] | None = None
    max_link_days: int | None = None
    allow_viewer_export: bool | None = None


@router.put("/artifacts/policy")
def admin_put_policy(body: PolicyBody, admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        pol = org_policy(con, oid)
        for k in ("sharing_enabled", "allow_public", "allow_external_emails", "allow_viewer_export"):
            v = getattr(body, k)
            if v is not None:
                pol[k] = bool(v)
        if body.max_link_days is not None:
            if not 0 <= int(body.max_link_days) <= 3650:
                raise HTTPException(422, "Links can be capped at 1 to 3650 days, or 0 for no cap.")
            pol["max_link_days"] = int(body.max_link_days)
        if body.allowed_domains is not None:
            doms = []
            for d in body.allowed_domains:
                d = str(d or "").strip().lower().lstrip("@")
                if not d:
                    continue
                if not _DOMAIN_RE.match(d) or len(d) > 253:
                    raise HTTPException(422, f"'{d}' isn't a domain like example.com.")
                if d not in doms:
                    doms.append(d)
            if len(doms) > 50:
                raise HTTPException(422, "At most 50 domains.")
            pol["allowed_domains"] = doms
        n = con.run("""update kryex.orgs set settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{artifacts}',
                                                             cast(:s as jsonb), true)
                       where id = cast(:o as uuid) returning id""", s=json.dumps(pol), o=oid)
        if not n:
            raise HTTPException(404, "Organization not found")
        _policy.audit_event(con, "admin", get_current_admin_email(admin), "artifact_policy.updated", pol, org_id=oid)
    return {"ok": True, "policy": pol, "levels": allowed_levels(oid, pol)}


def purge_content(con) -> int:
    """Delete the page of every artifact link that can never open again: revoked, or past its own expiry date. Sharing
    the artifact again uploads it afresh, so nothing is lost. A link that only an organization's cap has expired is kept
    (a looser cap could open it again). Run by the sign-up job (app/signups.py tick). Returns how many were emptied."""
    rows = con.run("""update kryex.artifact_shares set html = '', html_chars = 0
                       where (revoked_at is not null or (expires_at is not null and expires_at <= now())) and length(html) > 0
                   returning id""")
    return len(rows)
