"""GitHub for Kryex web cloud machines (kryex-web, app.kryexlabs.com), without the GitHub token ever reaching a machine.

A machine runs untrusted code (the agent under prompt injection, install scripts of whatever it clones). So:
  * the person's GitHub token stays here; machines reach GitHub only through this git proxy (github.com only);
  * a machine may use ONLY the repos the person allowed for THAT machine, from their browser (web_repo_grants,
    migration 081); read-only unless they ticked "can push"; branch/tag deletion refused unless allowed;
  * repo listing and allow-list changes come from the person's BROWSER, via the kryex-web broker (signed with
    KRYEX_WEB_CLIENT_KEY, which no machine holds) -- never with a machine's credential.

Routes
  Browser (broker-signed: header X-Kryex-Broker, see broker_user):
    GET  /web/github/b/repos                    the person's repos (their GitHub App authorization) + this machine's grants
    GET  /web/github/b/grants                   this machine's grants, including repos it asked for ('requested') and
                                                pushes it asked for (push_requested: "Allow with pushing")
    POST /web/github/b/grants                   {repo, allowed, can_push, allow_delete}: allow / change / remove (answers
                                                any ask for that repo)
  Machine (web machine auth, see machine_user):
    GET  /web/git/github/{owner}/{repo}.git/info/refs?service=git-upload-pack|git-receive-pack
    POST /web/git/github/{owner}/{repo}.git/git-upload-pack | git-receive-pack

Asking the person (2026-12-01): a git operation the machine may not do yet -- a repo it can't use, or a push to one it
may only read -- is recorded for the person's browser / Kryex app ("Your cloud machine is asking to push to owner/repo":
Allow with pushing / Allow read-only / Not now) and then WAITS up to HOLD_S for their answer before git sees a refusal.
So `git push` from the agent just works once they click, instead of the agent reporting that it can't push. The decision
is still only ever the person's, from their browser or app; the machine can ask, never allow.

Machine auth: HTTP Basic, username = user id, password = "<device id>.<web credential>" (the machine's
KRYEX_APP_VERSION = "web." + HMAC(KRYEX_WEB_CLIENT_KEY, "<user>:<device>")). Accepted only when ALL hold: the web
feature is on; the request comes from the web machines' NAT; the credential verifies (constant time) for that user and
device; the account is active and not blocked; the device isn't revoked or signed out; the person's browser was seen
within 24 h; their browser network isn't fully blocked. Rotating KRYEX_WEB_CLIENT_KEY invalidates every credential at
once; revoking or signing out one device invalidates that device's.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import threading
import time

import anyio
import requests
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel

log = logging.getLogger("kryex.web_github")
router = APIRouter()

GITHUB = "https://github.com"
GITHUB_API = "https://api.github.com"
_NAME = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
UPSTREAM_TIMEOUT = (10, 600)               # connect, read (a 10-minute git operation at most)
MAX_REPOS = 500
MAX_CONCURRENT = 3                         # git operations per person at once (per server instance)
# The daily cap counts bytes as they flow, across the person's concurrent operations, failures included
# (per server instance; several instances can each run up to MAX_CONCURRENT).
DAILY_BYTES = int(os.environ.get("KRYEX_WEB_GIT_DAILY_BYTES", str(5 * 1024 ** 3)))   # both ways, per person per day
PRESENCE_WINDOW_S = 24 * 3600              # the person's browser seen today
BROKER_SKEW_S = 120
HEAD_MAX = 1024 * 1024                     # receive-pack ref commands we read before the pack starts
_FORWARD = ("Content-Type", "Content-Encoding", "Accept", "Git-Protocol")
_AUTH_REQUIRED = {"WWW-Authenticate": 'Basic realm="Kryex"'}
INSTALL_URL = "https://github.com/apps/kryex-code/installations/new"
# A refused git operation waits this long for the person's answer (their page asks every few seconds while Kryex works).
# Under the agent's 60 s soft limit for a command (code_agent _CMD_SOFT_BACKGROUND_S), so `git push` stays in the
# foreground and simply finishes after "Allow with pushing".
HOLD_S = float(os.environ.get("KRYEX_WEB_GIT_HOLD_S", "50"))
HOLD_POLL_S = 2.0
MAX_HOLDS = 2                              # operations waiting for the person at once, per person (per server instance)
_holding: dict = {}

_busy: dict = {}
_lock = threading.Lock()
_fails: dict = {}


def _canon(full: str) -> str | None:
    owner, _, name = str(full or "").strip().partition("/")
    if name.endswith(".git"):
        name = name[:-4]
    for part in (owner, name):
        if not _NAME.match(part) or part in (".", "..") or part.startswith("."):
            return None
    return f"{owner}/{name}".lower()


# ── auth: the machine ────────────────────────────────────────────────────────
def _unauthorized(msg: str = "Kryex web cloud machine sign-in required"):
    raise HTTPException(401, msg, headers=_AUTH_REQUIRED)


def _note_fail(uid: str) -> None:
    minute = int(time.time()) // 60
    with _lock:
        row = _fails.get(uid)
        if not row or row[0] != minute:
            if len(_fails) > 50000:
                _fails.clear()
            row = _fails[uid] = [minute, 0]
        row[1] += 1
        if row[1] > 30:
            raise HTTPException(429, "Too many failed sign-ins from this cloud machine. Wait a minute.", headers={"Retry-After": "60"})


def machine_user(request: Request) -> dict:
    """The person + device a web machine acts for; 401 for anything that isn't a verified web machine."""
    from . import web_client as _wc, free_access as _fa, user_admin as _ua
    from .client_ip import client_ip
    from .main import db
    if not _wc.enabled():
        raise HTTPException(404, "Not Found")
    if not _wc.is_egress(client_ip(request)):
        _unauthorized("Only Kryex web cloud machines can use this.")
    hdr = request.headers.get("authorization") or ""
    if not hdr.lower().startswith("basic "):
        _unauthorized()
    try:
        uid, _, password = base64.b64decode(hdr[6:].strip(), validate=True).decode("utf-8").partition(":")
    except Exception:
        _unauthorized()
    device, _, cred = password.partition(".")
    uid, device, cred = uid.strip()[:64], device.strip()[:64], cred.strip()[:120]
    if not uid or not device or not cred or not _fa.is_kryex_web({"user_id": uid}, device, cred):
        if uid:
            _note_fail(uid)
        _unauthorized()
    with db() as con:
        rows = con.run("""select p.status, p.email, d.revoked_at, d.signed_out_at, w.ip,
                                 extract(epoch from now() - w.seen_at)
                            from kryex.profiles p
                            left join kryex.devices d on d.user_id = p.user_id and d.device_id = :d
                            left join kryex.web_presence w on w.user_id = p.user_id and w.device_id = :d
                           where p.user_id = cast(:u as uuid)""", u=uid, d=device)
    if not rows or rows[0][0] != "active":
        _unauthorized("This Kryex account is not active.")
    _, email, revoked, signed_out, web_ip, seen_s = rows[0]
    if revoked is not None or signed_out is not None:
        _unauthorized("This cloud machine was signed out. Open app.kryexlabs.com and sign in again.")
    if not web_ip or seen_s is None or float(seen_s) > PRESENCE_WINDOW_S:
        _unauthorized("Open app.kryexlabs.com in your browser to use GitHub from your cloud machine.")
    if _ua.is_blocked(db, email):
        raise HTTPException(403, "This account has been blocked.")
    if _ua.network_blocked(db, web_ip):
        raise HTTPException(403, "Access from this network has been blocked by Kryex Labs.")
    return {"user_id": uid, "email": email or "", "device_id": device}


# ── auth: the person's browser, through the kryex-web broker ────────────────
def broker_mac(uid: str, device: str, ts: int, method: str, path: str, body: bytes, key: str | None = None) -> str:
    """Domain-separated from the machine credential and the presence report."""
    k = (key if key is not None else os.environ.get("KRYEX_WEB_CLIENT_KEY", "")).encode()
    msg = f"kryex-web-broker:{uid}:{device}:{int(ts)}:{method.upper()}:{path}:{hashlib.sha256(body or b'').hexdigest()}"
    return hmac.new(k, msg.encode(), hashlib.sha256).hexdigest()


async def broker_user(request: Request) -> dict:
    """X-Kryex-Broker: "<user id>:<device id>:<unix ts>:<hex mac>" over method, path and body. Only the broker holds
    the key; a machine can't call these routes."""
    from . import web_client as _wc
    from .main import db
    if not _wc.enabled():
        raise HTTPException(404, "Not Found")
    parts = (request.headers.get("x-kryex-broker") or "").split(":")
    if len(parts) != 4:
        raise HTTPException(401, "Invalid broker signature")
    uid, device, ts, mac = parts
    body = await request.body()
    try:
        fresh = abs(time.time() - int(ts)) <= BROKER_SKEW_S
    except ValueError:
        fresh = False
    want = broker_mac(uid, device, int(ts) if fresh else 0, request.method, request.url.path, body)
    if not fresh or not hmac.compare_digest(want, mac.lower()):
        raise HTTPException(401, "Invalid broker signature")
    request.state.kx_known = True           # whatever this call is answered, it never counts against the shared address

    def _status():
        with db() as con:
            r = con.run("select status from kryex.profiles where user_id = cast(:u as uuid)", u=uid)
        return r[0][0] if r else None
    st = await anyio.to_thread.run_sync(_status)
    if st is None:
        # Signed in on the web but the account was never set up (its first sign-in didn't finish): signing in again
        # runs it (/v1/web/chat-signin). The web app answers a 401 by sending the person to sign in.
        raise HTTPException(401, "Sign in again to finish setting up your Kryex account.")
    if st != "active":
        raise HTTPException(403, "This Kryex account is not active.")
    return {"user_id": uid, "device_id": device[:64], "body": body}


# ── the person's GitHub authorization (server-side only) ─────────────────────
def github_token(uid: str) -> str:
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
            raise HTTPException(403, "Connect GitHub first (the Code tab on app.kryexlabs.com).")
        fresh = _c._fresh_access_token(con, cat, tok)
    if not fresh.get("ok"):
        raise HTTPException(403, "Your GitHub connection needs to be reconnected (the Code tab on app.kryexlabs.com).")
    return fresh["access_token"]


def _gh_api(token: str, path: str, params: dict | None = None) -> requests.Response:
    return requests.get(f"{GITHUB_API}{path}", params=params, timeout=(5, 20), allow_redirects=False,
                        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                                 "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "kryex-cloud"})


def _grants(uid: str, device: str) -> list:
    from .main import db
    with db() as con:
        rows = con.run("""select repo, status, can_push, allow_delete, updated_at, push_requested_at
                            from kryex.web_repo_grants
                           where user_id = cast(:u as uuid) and device_id = :d order by updated_at desc""", u=uid, d=device)
    out = []
    for repo, status, can_push, allow_delete, updated, push_at in rows:
        push_ask = push_at is not None and not (status == "allowed" and can_push)   # may push already: nothing to ask
        asked = push_at if push_ask else (updated if status == "requested" else None)
        out.append({"repo": repo, "status": status, "can_push": bool(can_push), "allow_delete": bool(allow_delete),
                    # the machine tried to push here: the browser offers "Allow with pushing" (first, for a push ask)
                    "push_requested": bool(push_ask),
                    "asked_at": int(asked.timestamp()) if asked is not None else 0})
    return out


def _list_repos(token: str) -> tuple[list, int]:
    out, seen = [], set()
    r = _gh_api(token, "/user/installations", {"per_page": 100})
    if r.status_code in (401, 403):
        raise HTTPException(403, "Your GitHub connection needs to be reconnected (the Code tab on app.kryexlabs.com).")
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
                if fn and fn.lower() not in seen:
                    seen.add(fn.lower())
                    out.append({"full_name": fn, "private": bool(x.get("private")), "default_branch": x.get("default_branch") or "main",
                                "pushed_at": x.get("pushed_at") or "", "description": (x.get("description") or "")[:200]})
            if len(batch) < 100:
                break
            page += 1
    out.sort(key=lambda x: x["pushed_at"], reverse=True)
    return out[:MAX_REPOS], len(installs)


@router.get("/web/github/b/repos")
async def b_repos(request: Request):
    who = await broker_user(request)
    token = await anyio.to_thread.run_sync(github_token, who["user_id"])
    repos, installs = await anyio.to_thread.run_sync(_list_repos, token)
    grants = await anyio.to_thread.run_sync(_grants, who["user_id"], who["device_id"])
    return {"repos": repos, "installations": installs, "grants": grants, "install_url": INSTALL_URL}


@router.get("/web/github/b/grants")
async def b_grants(request: Request):
    who = await broker_user(request)
    return {"grants": await anyio.to_thread.run_sync(_grants, who["user_id"], who["device_id"])}


class GrantBody(BaseModel):
    repo: str
    allowed: bool = True
    can_push: bool = False
    allow_delete: bool = False


@router.post("/web/github/b/grants")
async def b_set_grant(request: Request):
    who = await broker_user(request)
    try:
        g = GrantBody(**json.loads(who["body"] or b"{}"))
    except Exception:
        raise HTTPException(422, "repo, allowed, can_push, allow_delete")
    repo = _canon(g.repo)
    if not repo:
        raise HTTPException(422, "That isn't a GitHub repo name (owner/repo).")

    def _write():
        from . import policy as _policy
        from .main import db
        with db() as con:
            if g.allowed:
                # an answer to any ask for this repo (push_requested_at cleared): "Allow read-only" on a push ask
                # means read-only, and a git push waiting for the answer is told so at once
                con.run("""insert into kryex.web_repo_grants (user_id, device_id, repo, status, can_push, allow_delete)
                           values (cast(:u as uuid), :d, :r, 'allowed', :p, :x)
                           on conflict (user_id, device_id, repo) do update
                              set status = 'allowed', can_push = :p, allow_delete = :x, push_requested_at = null,
                                  updated_at = now()""",
                        u=who["user_id"], d=who["device_id"], r=repo, p=g.can_push, x=g.can_push and g.allow_delete)
            else:
                con.run("delete from kryex.web_repo_grants where user_id = cast(:u as uuid) and device_id = :d and repo = :r",
                        u=who["user_id"], d=who["device_id"], r=repo)
            _policy.audit_event(con, "user", who["user_id"], "web.git.grant",
                                {"repo": repo, "allowed": g.allowed, "can_push": g.can_push, "allow_delete": g.allow_delete,
                                 "device_id": who["device_id"]}, org_id=_policy.DEFAULT_ORG)
    await anyio.to_thread.run_sync(_write)
    return {"ok": True, "grants": await anyio.to_thread.run_sync(_grants, who["user_id"], who["device_id"])}


# ── the git proxy (machine) ──────────────────────────────────────────────────
def _grant_row(con, who: dict, repo: str) -> dict | None:
    r = con.run("""select status, can_push, allow_delete, push_requested_at from kryex.web_repo_grants
                    where user_id = cast(:u as uuid) and device_id = :d and repo = :r""",
                u=who["user_id"], d=who["device_id"], r=repo)
    if not r:
        return None
    return {"status": r[0][0], "can_push": bool(r[0][1]), "allow_delete": bool(r[0][2]), "push_asked": r[0][3] is not None}


def _grant_for(who: dict, repo: str, push: bool = False) -> dict | None:
    """The machine's grant for repo ({can_push, allow_delete}) when it is allowed at all, else None. What it may NOT do
    yet is recorded for the person's browser / app: a repo it can't use ('requested'; push_requested_at when the ask was
    a push), or a push to a repo it may only read (push_requested_at on the 'allowed' row)."""
    from .main import db
    with db() as con:
        g = _grant_row(con, who, repo)
        if g and g["status"] == "allowed":
            if push and not g["can_push"]:      # "Your cloud machine wants to push to owner/repo"
                con.run("""update kryex.web_repo_grants set push_requested_at = now()
                            where user_id = cast(:u as uuid) and device_id = :d and repo = :r""",
                        u=who["user_id"], d=who["device_id"], r=repo)
            return {"can_push": g["can_push"], "allow_delete": g["allow_delete"]}
        if g:          # asked before, not answered yet: a push now makes it a push ask
            if push:
                con.run("""update kryex.web_repo_grants set push_requested_at = now()
                            where user_id = cast(:u as uuid) and device_id = :d and repo = :r and status = 'requested'""",
                        u=who["user_id"], d=who["device_id"], r=repo)
            return None
        # remember the ask, so the person's browser can offer "Allow this machine to use owner/repo?"
        n = con.run("""select count(*) from kryex.web_repo_grants
                        where user_id = cast(:u as uuid) and device_id = :d and status = 'requested'""",
                    u=who["user_id"], d=who["device_id"])[0][0]
        if int(n or 0) < 20:
            con.run("""insert into kryex.web_repo_grants (user_id, device_id, repo, status, push_requested_at)
                       values (cast(:u as uuid), :d, :r, 'requested', case when :p then now() end)
                       on conflict do nothing""",
                    u=who["user_id"], d=who["device_id"], r=repo, p=bool(push))
    return None


def _answer(who: dict, repo: str, push: bool) -> tuple[str, dict | None]:
    """Where the person's answer stands: ('yes', grant) -- allowed, with push when this is a push; ('no', grant|None)
    -- they said Not now (the ask is gone) or allowed read-only for a push; ('waiting', grant|None)."""
    from .main import db
    with db() as con:
        g = _grant_row(con, who, repo)
    if not g:
        return "no", None                                   # "Not now" deletes the ask
    if g["status"] != "allowed":
        return "waiting", None
    grant = {"can_push": g["can_push"], "allow_delete": g["allow_delete"]}
    if not push or g["can_push"]:
        return "yes", grant
    return ("waiting", grant) if g["push_asked"] else ("no", grant)   # answered read-only: the ask was cleared


def _hold_enter(uid: str) -> bool:
    with _lock:
        if _holding.get(uid, 0) >= MAX_HOLDS:
            return False
        _holding[uid] = _holding.get(uid, 0) + 1
        return True


def _hold_leave(uid: str) -> None:
    with _lock:
        _holding[uid] = max(0, _holding.get(uid, 1) - 1)


async def _wait_for_answer(who: dict, repo: str, push: bool) -> tuple[str, dict | None]:
    """Waits (up to HOLD_S) while the person is asked in their browser / app. Never allows anything itself."""
    if HOLD_S <= 0 or not _hold_enter(who["user_id"]):
        return "waiting", None
    try:
        end = time.monotonic() + HOLD_S
        state, grant = "waiting", None
        while time.monotonic() < end:
            await anyio.sleep(min(HOLD_POLL_S, max(0.05, end - time.monotonic())))
            state, grant = await anyio.to_thread.run_sync(_answer, who, repo, push)
            if state != "waiting":
                break
        return state, grant
    finally:
        _hold_leave(who["user_id"])


def _refuse(status: int, msg: str) -> PlainTextResponse:
    """A refusal git SHOWS: git prints a text/plain error body as "remote: <message>" (http.c show_http_message) but
    drops a JSON one, so until 2026-11-28 the agent saw only "The requested URL returned error: 403" -- asked to move a
    project into a repo it had just created, it reported failing without knowing it only needed the person's OK."""
    return PlainTextResponse(msg.rstrip() + "\n", status_code=status)


def _bytes_today(uid: str) -> int:
    from .main import db
    with db() as con:
        r = con.run("select n from kryex.rate_counters where key = :k and bucket = date_trunc('day', now())", k=f"gitb:{uid}")
    return int(r[0][0]) if r else 0


def _add_bytes(uid: str, n: int) -> None:
    if n <= 0:
        return
    from .main import db
    with db() as con:
        con.run("""insert into kryex.rate_counters (key, bucket, n) values (:k, date_trunc('day', now()), :n)
                   on conflict (key, bucket) do update set n = least(kryex.rate_counters.n + :n, 2147483647)""",
                k=f"gitb:{uid}", n=min(int(n), 2147483647))


def _audit(who: dict, repo: str, service: str, result: str, up: int = 0, down: int = 0) -> None:
    try:
        from . import policy as _policy
        from .main import db
        with db() as con:
            _policy.audit_event(con, "user", who["email"] or who["user_id"], "web.git",
                                {"repo": repo, "service": service, "result": result, "bytes_up": up, "bytes_down": down,
                                 "device_id": who["device_id"]}, org_id=_policy.DEFAULT_ORG)
    except Exception as e:
        log.info("git audit skipped: %s", e)


_flowing: dict = {}          # user id -> bytes moved by their operations still running (this instance)


def _flow(uid: str, n: int) -> int:
    """Add n bytes to the person's running operations; their total so far today (counted + running)."""
    with _lock:
        _flowing[uid] = _flowing.get(uid, 0) + n
        return _flowing[uid]


def _settle(uid: str, n: int) -> None:
    """An operation ended: its bytes leave the running total and are charged to today (failed ones too)."""
    with _lock:
        _flowing[uid] = max(0, _flowing.get(uid, 0) - n)
    try:
        _add_bytes(uid, n)
    except Exception as e:
        log.info("git byte accounting skipped: %s", e)


def _enter(uid: str) -> bool:
    with _lock:
        if _busy.get(uid, 0) >= MAX_CONCURRENT:
            return False
        _busy[uid] = _busy.get(uid, 0) + 1
        return True


def _leave(uid: str) -> None:
    with _lock:
        _busy[uid] = max(0, _busy.get(uid, 1) - 1)


def _headers(token: str, request: Request) -> dict:
    """Only what git needs (protocol v2 included); the client's Authorization and everything else is dropped."""
    h = {"User-Agent": "git/kryex-web-proxy",
         "Authorization": "Basic " + base64.b64encode(f"x-access-token:{token}".encode()).decode()}
    for name in _FORWARD:
        v = request.headers.get(name)
        if v:
            h[name] = v
    return h


def parse_ref_commands(head: bytes) -> tuple[list, bool]:
    """receive-pack request: the pkt-line ref updates before the flush-pkt. ([(old, new, ref)], complete)."""
    cmds, i = [], 0
    while i + 4 <= len(head):
        try:
            n = int(head[i:i + 4], 16)
        except ValueError:
            raise HTTPException(400, "Not a git push.")
        if n == 0:
            return cmds, True
        if n < 4 or i + n > len(head):
            return cmds, False
        line = head[i + 4:i + n].split(b"\0", 1)[0].strip()
        parts = line.split(b" ")
        if len(parts) >= 3:
            cmds.append((parts[0].decode(errors="replace"), parts[1].decode(errors="replace"),
                         parts[2].decode(errors="replace")))
        i += n
    return cmds, False


async def _proxy(request: Request, owner: str, repo_name: str, service: str, method: str):
    repo = _canon(f"{owner}/{repo_name}")        # the ONE name: checked against the grant and fetched upstream
    if not repo:
        return _refuse(404, "Not Found")
    url = (f"{GITHUB}/{repo}.git/info/refs?service={service}" if method == "GET"
           else f"{GITHUB}/{repo}.git/{service}")
    who = await anyio.to_thread.run_sync(machine_user, request)
    push = service == "git-receive-pack"
    grant = await anyio.to_thread.run_sync(_grant_for, who, repo, push)
    if (not grant or (push and not grant["can_push"])) and method == "GET":
        # the first request of a git operation: the person is being asked right now -- wait for their answer
        await anyio.to_thread.run_sync(_audit, who, repo, service, "asked")
        state, answered = await _wait_for_answer(who, repo, push)
        if state == "yes":
            grant = answered
            await anyio.to_thread.run_sync(_audit, who, repo, service, "allowed_while_waiting")
        elif state == "no":
            await anyio.to_thread.run_sync(_audit, who, repo, service, "declined")
            if answered and push:
                return _refuse(403, f"The person kept {repo} read-only on this cloud machine for now (no pushing). Don't "
                                    f"retry the push: tell them your commits are saved here, and that they can let Kryex "
                                    f"push any time from the repo chip in the Code tab (tick \"Let Kryex push changes\").")
            return _refuse(403, f"The person chose \"Not now\" for {repo} on this cloud machine. Don't retry: ask them "
                                f"whether Kryex should use it.")
    if not grant:
        await anyio.to_thread.run_sync(_audit, who, repo, service, "not_allowed")
        verb = "push to" if push else "use"
        return _refuse(403, f"This cloud machine can't {verb} {repo} yet. The person is being asked right now: a prompt "
                            f"in their Code tab (app.kryexlabs.com or the Kryex app) says \"Your cloud machine is asking to "
                            f"{verb} {repo}\". Tell them in one sentence to allow it there"
                            f"{' (Allow with pushing)' if push else ''}, then run the same git command again once they say "
                            f"it's allowed. Your work is safe here meanwhile.")
    if push and not grant["can_push"]:
        await anyio.to_thread.run_sync(_audit, who, repo, service, "read_only")
        return _refuse(403, f"{repo} is read-only on this cloud machine. The person is being asked right now: a prompt in "
                            f"their Code tab (app.kryexlabs.com or the Kryex app) says \"Your cloud machine is asking to push "
                            f"to {repo}\". Tell them in one sentence to click Allow pushing there, then run the same git push "
                            f"again once they say it's allowed. Your commits are safe here meanwhile.")
    used = await anyio.to_thread.run_sync(_bytes_today, who["user_id"])
    over = lambda: used + _flow(who["user_id"], 0) > DAILY_BYTES   # counted today + everything running right now
    if over():
        return _refuse(429, "Today's GitHub transfer limit on Kryex web is used up. It resets at midnight UTC.")
    token = await anyio.to_thread.run_sync(github_token, who["user_id"])
    if not _enter(who["user_id"]):
        return _refuse(429, "Three GitHub operations are already running on this cloud machine. Try again when one finishes.")
    sent = {"up": 0, "down": 0}
    stream = request.stream().__aiter__()
    head = b""
    try:
        if method == "POST" and push:
            # The ref updates come first: refuse deletions (new id all zeros) unless the person allowed them.
            done = False
            while not done and len(head) < HEAD_MAX:
                try:
                    head += await stream.__anext__()
                except StopAsyncIteration:
                    break
                cmds, done = parse_ref_commands(head)
            cmds, done = parse_ref_commands(head)
            if not done:
                _leave(who["user_id"])
                return _refuse(400, "Not a git push.")
            if any(set(new) == {"0"} for _, new, _ in cmds) and not grant["allow_delete"]:
                _leave(who["user_id"])
                await anyio.to_thread.run_sync(_audit, who, repo, service, "delete_refused")
                return _refuse(403, f"Deleting branches or tags in {repo} isn't allowed from this cloud machine.")

        def body_iter():
            if head:
                sent["up"] += len(head)
                _flow(who["user_id"], len(head))
                yield head
            while True:
                try:
                    chunk = anyio.from_thread.run(stream.__anext__)
                except StopAsyncIteration:
                    return
                sent["up"] += len(chunk)
                _flow(who["user_id"], len(chunk))
                if over():
                    raise IOError("daily transfer limit reached")
                yield chunk

        def call():
            return requests.request(method, url, headers=_headers(token, request),
                                    data=body_iter() if method == "POST" else None, stream=True,
                                    timeout=UPSTREAM_TIMEOUT, allow_redirects=False)
        try:
            r = await anyio.to_thread.run_sync(call)
        except Exception as e:
            _leave(who["user_id"])
            await anyio.to_thread.run_sync(_settle, who["user_id"], sent["up"])
            await anyio.to_thread.run_sync(_audit, who, repo, service, f"error:{type(e).__name__}", sent["up"])
            return _refuse(502, "GitHub couldn't be reached, or today's transfer limit was reached.")
    except BaseException:
        _leave(who["user_id"])
        raise
    if r.status_code in (401, 403) or 300 <= r.status_code < 400 or r.status_code == 404:
        r.close()
        _leave(who["user_id"])
        await anyio.to_thread.run_sync(_settle, who["user_id"], sent["up"])
        await anyio.to_thread.run_sync(_audit, who, repo, service, f"upstream_{r.status_code}", sent["up"])
        if r.status_code == 404:
            return _refuse(404, f"{repo} isn't available to Kryex. Install the Kryex GitHub App on it ({INSTALL_URL}).")
        if 300 <= r.status_code < 400:
            return _refuse(502, "GitHub answered with a redirect; Kryex doesn't follow those.")
        return _refuse(403, "GitHub refused this. Reconnect GitHub in the Code tab on app.kryexlabs.com.")
    keep = {k: v for k, v in r.headers.items() if k.lower() in ("content-type", "cache-control", "content-encoding", "expires", "pragma")}

    def relay():
        try:
            for c in r.iter_content(65536):
                if not c:
                    continue
                sent["down"] += len(c)
                _flow(who["user_id"], len(c))
                if over():
                    sent["capped"] = True
                    break
                yield c
        finally:
            r.close()
            _leave(who["user_id"])
            _settle(who["user_id"], sent["up"] + sent["down"])
            try:
                _audit(who, repo, service, "cap_reached" if sent.get("capped") else "ok", sent["up"], sent["down"])
            except Exception as e:
                log.info("git audit skipped: %s", e)
    return StreamingResponse(relay(), status_code=r.status_code, headers=keep)


@router.get("/web/git/github/{owner}/{repo}/info/refs")
async def web_git_refs(owner: str, repo: str, request: Request, service: str = ""):
    if service not in ("git-upload-pack", "git-receive-pack"):
        return _refuse(403, "Only git smart HTTP is supported (no LFS on Kryex web yet).")
    return await _proxy(request, owner, repo, service, "GET")


@router.post("/web/git/github/{owner}/{repo}/{service}")
async def web_git_pack(owner: str, repo: str, service: str, request: Request):
    if service not in ("git-upload-pack", "git-receive-pack"):
        return _refuse(404, "Not Found")
    return await _proxy(request, owner, repo, service, "POST")
