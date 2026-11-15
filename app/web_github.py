"""GitHub for Kryex web cloud machines (kryex-web, app.kryexlabs.com): list the person's repos and proxy git, so a
machine can clone / pull / push the repos the person granted the Kryex GitHub App -- without the GitHub token ever
reaching the machine.

Machine auth ("web machine auth"): HTTP Basic, username = user id, password = "<device id>.<web credential>" (the
machine's KRYEX_APP_VERSION, HMAC(KRYEX_WEB_CLIENT_KEY, "<user>:<device>"), app/web_client.py). Accepted only when
ALL hold: the web feature is on; the request comes from the web machines' NAT; the credential verifies for that user
and device; the account is active and not blocked; the device isn't revoked or signed out; the person's browser
network (web_presence) isn't fully blocked. Copied off the machine the credential is useless (NAT only), and it is
bound to one user and one device.

  GET  /web/github/repos                                       the repos the person's GitHub App authorization sees
  GET  /web/git/github/{owner}/{repo}.git/info/refs?service=   git smart HTTP, proxied to github.com only
  POST /web/git/github/{owner}/{repo}.git/git-upload-pack      (clone / fetch)
  POST /web/git/github/{owner}/{repo}.git/git-receive-pack     (push)

Inside the machine, sandboxd points git at these routes (url.<base>.insteadOf https://github.com/) with a credential
helper that answers only for this host: `git clone https://github.com/o/r` just works, from the repo picker or from
the agent mid-session.
"""
from __future__ import annotations

import base64
import logging
import re
import threading
import time

import requests
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

log = logging.getLogger("kryex.web_github")
router = APIRouter()

GITHUB = "https://github.com"
GITHUB_API = "https://api.github.com"
_NAME = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
MAX_PUSH_BYTES = 30 * 1024 * 1024          # Cloud Run's HTTP/1 request limit is 32 MiB anyway
UPSTREAM_TIMEOUT = (10, 600)               # connect, read
MAX_REPOS = 500
PER_MINUTE = 120                           # git + listing requests per person per minute (a clone is a handful)
_AUTH_REQUIRED = {"WWW-Authenticate": 'Basic realm="Kryex"'}

_rate: dict = {}
_rate_lock = threading.Lock()


def _paced(uid: str) -> bool:
    minute = int(time.time()) // 60
    with _rate_lock:
        row = _rate.get(uid)
        if not row or row[0] != minute:
            if len(_rate) > 50000:
                _rate.clear()
            row = _rate[uid] = [minute, 0]
        row[1] += 1
        return row[1] <= PER_MINUTE


def _deny(status: int, msg: str):
    raise HTTPException(status, msg, headers=_AUTH_REQUIRED if status == 401 else None)


def machine_user(request: Request) -> dict:
    """The person a web machine acts for, or 401/403/404 (see the module docstring)."""
    from . import web_client as _wc, free_access as _fa, user_admin as _ua
    from .client_ip import client_ip
    from .main import db
    if not _wc.enabled():
        raise HTTPException(404, "Not Found")
    ip = client_ip(request)
    if not _wc.is_egress(ip):
        raise HTTPException(403, "Only Kryex web cloud machines can use this.")
    hdr = request.headers.get("authorization") or ""
    if not hdr.lower().startswith("basic "):
        _deny(401, "Sign-in required")
    try:
        uid, _, password = base64.b64decode(hdr[6:].strip()).decode("utf-8").partition(":")
        device, _, cred = password.partition(".")
    except Exception:
        _deny(401, "Sign-in required")
    uid, device, cred = uid.strip()[:64], device.strip()[:64], cred.strip()[:120]
    if not uid or not device or not cred or not _fa.is_kryex_web({"user_id": uid}, device, cred):
        _deny(401, "Sign-in required")
    with db() as con:
        rows = con.run("""select p.status, p.email, d.revoked_at, d.signed_out_at, w.ip
                            from kryex.profiles p
                            left join kryex.devices d on d.user_id = p.user_id and d.device_id = :d
                            left join kryex.web_presence w on w.user_id = p.user_id and w.device_id = :d
                           where p.user_id = cast(:u as uuid)""", u=uid, d=device)
    if not rows or rows[0][0] != "active":
        raise HTTPException(403, "This account is not active.")
    status, email, revoked, signed_out, web_ip = rows[0]
    if revoked is not None or signed_out is not None:
        raise HTTPException(403, "This cloud machine was signed out. Open app.kryexlabs.com and sign in again.")
    if _ua.is_blocked(db, email):
        raise HTTPException(403, "This account has been blocked.")
    if web_ip and _ua.network_blocked(db, web_ip):
        raise HTTPException(403, "Access from this network has been blocked by Kryex Labs.")
    if not _paced(uid):
        raise HTTPException(429, "Too many GitHub requests from this cloud machine. Wait a minute.", headers={"Retry-After": "60"})
    return {"user_id": uid, "email": email or "", "device_id": device}


def github_token(uid: str) -> str:
    """The person's own GitHub authorization (the Kryex GitHub App, Settings > Connectors), server-side only.
    403 with what to do when it's missing, off, or needs reconnecting."""
    from . import connectors as _c
    from .main import db
    with db() as con:
        try:
            cat = _c._published(con, "github")
        except HTTPException:
            raise HTTPException(403, "GitHub isn't available on Kryex right now.")
        org = _c._user_org(con, uid)
        cat = _c._effective(cat, _c._org_app(con, org, cat["id"]))
        acc = _c._access(con, org, uid, cat["id"])
        if not acc["enabled"]:
            raise HTTPException(403, "GitHub is turned off for this account.")
        tok = _c._token_row(con, uid, cat["id"])
        if not tok:
            raise HTTPException(403, "Connect GitHub first (Code tab, or Settings > Connectors).")
        fresh = _c._fresh_access_token(con, cat, tok)
    if not fresh.get("ok"):
        raise HTTPException(403, "Your GitHub connection needs to be reconnected (Settings > Connectors).")
    return fresh["access_token"]


def _gh_api(token: str, path: str, params: dict | None = None) -> requests.Response:
    return requests.get(f"{GITHUB_API}{path}", params=params, timeout=(5, 20), allow_redirects=False,
                        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                                 "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "kryex-cloud"})


@router.get("/web/github/repos")
def web_github_repos(request: Request):
    who = machine_user(request)
    token = github_token(who["user_id"])
    out, seen = [], set()
    r = _gh_api(token, "/user/installations", {"per_page": 100})
    if r.status_code == 401:
        raise HTTPException(403, "Your GitHub connection needs to be reconnected (Settings > Connectors).")
    if r.status_code != 200:
        raise HTTPException(502, "GitHub didn't answer. Try again in a moment.")
    installs = (r.json() or {}).get("installations") or []
    for inst in installs:
        page = 1
        while len(out) < MAX_REPOS:
            rr = _gh_api(token, f"/user/installations/{int(inst['id'])}/repositories", {"per_page": 100, "page": page})
            if rr.status_code != 200:
                break
            batch = (rr.json() or {}).get("repositories") or []
            for x in batch:
                fn = str(x.get("full_name") or "")
                if fn and fn not in seen:
                    seen.add(fn)
                    out.append({"full_name": fn, "name": x.get("name") or "", "owner": (x.get("owner") or {}).get("login") or "",
                                "private": bool(x.get("private")), "default_branch": x.get("default_branch") or "main",
                                "pushed_at": x.get("pushed_at") or "", "description": (x.get("description") or "")[:200]})
            if len(batch) < 100:
                break
            page += 1
    out.sort(key=lambda x: x["pushed_at"], reverse=True)
    return {"repos": out[:MAX_REPOS], "installations": len(installs),
            "manage_url": "https://github.com/apps/kryex-code/installations/new"}


def _check_repo(owner: str, repo: str) -> tuple[str, str]:
    repo = repo[:-4] if repo.endswith(".git") else repo
    if not _NAME.match(owner or "") or not _NAME.match(repo or "") or owner.startswith(".") or repo.startswith("."):
        raise HTTPException(404, "Not Found")
    return owner, repo


def _audit(who: dict, owner: str, repo: str, service: str) -> None:
    try:
        from . import policy as _policy
        from .main import db
        with db() as con:
            _policy.audit_event(con, "user", who["email"] or who["user_id"], "web.git",
                                {"repo": f"{owner}/{repo}", "service": service, "device_id": who["device_id"][:64]},
                                org_id=_policy.DEFAULT_ORG)
    except Exception as e:
        log.info("git audit skipped: %s", e)


def _upstream(method: str, url: str, token: str, request: Request, body: bytes | None = None) -> requests.Response:
    headers = {"Authorization": "Basic " + base64.b64encode(f"x-access-token:{token}".encode()).decode(),
               "User-Agent": "git/kryex-web-proxy"}
    for h in ("Content-Type", "Accept", "Git-Protocol", "Content-Encoding", "Accept-Encoding"):
        v = request.headers.get(h)
        if v:
            headers[h] = v
    return requests.request(method, url, headers=headers, data=body, stream=True, timeout=UPSTREAM_TIMEOUT,
                            allow_redirects=False)


def _relay(r: requests.Response) -> Response:
    if r.status_code in (401, 403, 404):
        r.close()
        # GitHub says "not found" for repos the App can't see: say what to do.
        return JSONResponse(status_code=404, content={"detail": "That repo isn't available to Kryex. Install the Kryex "
                            "GitHub App on it (github.com/apps/kryex-code) or check the name."})
    keep = {k: v for k, v in r.headers.items()
            if k.lower() in ("content-type", "cache-control", "content-encoding", "expires", "pragma")}

    def chunks():
        try:
            for c in r.iter_content(65536):
                if c:
                    yield c
        finally:
            r.close()
    return StreamingResponse(chunks(), status_code=r.status_code, headers=keep)


@router.get("/web/git/github/{owner}/{repo}/info/refs")
def web_git_refs(owner: str, repo: str, request: Request, service: str = ""):
    if service not in ("git-upload-pack", "git-receive-pack"):
        raise HTTPException(403, "Only git smart HTTP is supported.")
    owner, repo = _check_repo(owner, repo)
    who = machine_user(request)
    token = github_token(who["user_id"])
    _audit(who, owner, repo, "push" if service == "git-receive-pack" else "fetch")
    return _relay(_upstream("GET", f"{GITHUB}/{owner}/{repo}.git/info/refs?service={service}", token, request))


async def _body(request: Request) -> bytes:
    n, parts = 0, []
    async for c in request.stream():
        n += len(c)
        if n > MAX_PUSH_BYTES:
            raise HTTPException(413, "That push is too large for Kryex web (30 MB). Push smaller commits.")
        parts.append(c)
    return b"".join(parts)


@router.post("/web/git/github/{owner}/{repo}/{service}")
async def web_git_pack(owner: str, repo: str, service: str, request: Request):
    if service not in ("git-upload-pack", "git-receive-pack"):
        raise HTTPException(404, "Not Found")
    owner, repo = _check_repo(owner, repo)
    from starlette.concurrency import run_in_threadpool
    who = await run_in_threadpool(machine_user, request)
    token = await run_in_threadpool(github_token, who["user_id"])
    body = await _body(request)
    r = await run_in_threadpool(_upstream, "POST", f"{GITHUB}/{owner}/{repo}.git/{service}", token, request, body)
    return _relay(r)
