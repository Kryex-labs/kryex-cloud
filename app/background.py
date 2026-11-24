"""Background work that keeps working on hosts that give CPU only while a request is being served.

Two modes, chosen by KRYEX_BG_MODE:

  * "threads" (default) -- daemon threads inside the process: emails go out on a thread after the reply,
    the periodic jobs (connector health, sign-up alerts, sealing old secrets) loop on their own threads.
    Right for a host whose CPU is always on (Railway, a VM, a local run).

  * "cloud" -- Google Cloud Run with request-based billing, where a thread left running after the reply
    is starved of CPU until the next request arrives. There:
      - each email is a Cloud Tasks task pushed straight back to POST /internal/tasks/notify, so it runs
        inside a request (with CPU) within moments, and a failed send is retried with backoff;
      - each periodic job is a Cloud Scheduler job calling POST /internal/jobs/<name> on its timetable.
    Both endpoints accept only a Google-signed OIDC token for the KRYEX_INTERNAL_INVOKER service account,
    with KRYEX_INTERNAL_AUDIENCE as its audience. Anything else gets 401/403; in "threads" mode they are 404.

Cloud mode needs KRYEX_INTERNAL_AUDIENCE (the service's own run.app URL) and KRYEX_INTERNAL_INVOKER; the
email queue also needs KRYEX_TASKS_QUEUE (projects/<p>/locations/<l>/queues/<q>). If any is missing the
process stays in threads mode rather than silently dropping work, and if Cloud Tasks can't be reached an
email falls back to a thread -- late is better than lost.
"""
import base64
import json
import logging
import os
import threading
import time

import jwt
import requests
from fastapi import APIRouter, HTTPException, Request
from starlette.concurrency import run_in_threadpool

log = logging.getLogger("kryex.background")

MODE = os.environ.get("KRYEX_BG_MODE", "threads").strip().lower()
AUDIENCE = os.environ.get("KRYEX_INTERNAL_AUDIENCE", "").strip().rstrip("/")
INVOKER = os.environ.get("KRYEX_INTERNAL_INVOKER", "").strip()
QUEUE = os.environ.get("KRYEX_TASKS_QUEUE", "").strip()

_GOOGLE_ISSUERS = ("https://accounts.google.com", "accounts.google.com")
_GOOGLE_CERTS = "https://www.googleapis.com/oauth2/v3/certs"
_METADATA_TOKEN = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"


def cloud_mode() -> bool:
    """True only when cloud mode is asked for AND fully configured."""
    return MODE == "cloud" and bool(AUDIENCE and INVOKER)


def threads_mode() -> bool:
    return not cloud_mode()


def tasks_enabled() -> bool:
    return cloud_mode() and bool(QUEUE)


if MODE == "cloud" and not cloud_mode():
    log.warning("KRYEX_BG_MODE=cloud but KRYEX_INTERNAL_AUDIENCE / KRYEX_INTERNAL_INVOKER are not set: "
                "staying on background threads")


# ── Enqueue (emails) ─────────────────────────────────────────────────────────
_http = requests.Session()
_token = {"value": "", "exp": 0.0}
_token_lock = threading.Lock()


def _access_token() -> str:
    """This instance's service-account token from the metadata server, cached until shortly before expiry."""
    with _token_lock:
        if _token["value"] and time.time() < _token["exp"] - 120:
            return _token["value"]
        r = _http.get(_METADATA_TOKEN, headers={"Metadata-Flavor": "Google"}, timeout=3)
        r.raise_for_status()
        d = r.json()
        _token["value"], _token["exp"] = d["access_token"], time.time() + float(d.get("expires_in", 300))
        return _token["value"]


def enqueue(fn: str, args: list, kwargs: dict) -> bool:
    """Queue one call of a registered notify task. True when Cloud Tasks accepted it; never raises."""
    if not tasks_enabled():
        return False
    try:
        body = json.dumps({"fn": fn, "args": args, "kwargs": kwargs}, default=str).encode()
        task = {"httpRequest": {
            "httpMethod": "POST",
            "url": f"{AUDIENCE}/internal/tasks/notify",
            "headers": {"Content-Type": "application/json"},
            "body": base64.b64encode(body).decode(),
            "oidcToken": {"serviceAccountEmail": INVOKER, "audience": AUDIENCE},
        }}
        r = _http.post(f"https://cloudtasks.googleapis.com/v2/{QUEUE}/tasks",
                       headers={"Authorization": f"Bearer {_access_token()}"}, json={"task": task}, timeout=5)
        if r.status_code != 200:
            log.warning("cloud tasks refused %s (%s): %s", fn, r.status_code, r.text[:200])
            return False
        return True
    except Exception as e:
        log.warning("cloud tasks unreachable for %s: %s", fn, e)
        return False


# ── Who may call the internal endpoints ──────────────────────────────────────
_jwks = jwt.PyJWKClient(_GOOGLE_CERTS, cache_keys=True, lifespan=3600)


def _verify(request: Request) -> None:
    if not cloud_mode():
        raise HTTPException(404, "Not Found")
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(401, "missing token")
    tok = auth[7:].strip()
    try:
        key = _jwks.get_signing_key_from_jwt(tok).key
        claims = jwt.decode(tok, key, algorithms=["RS256"], audience=AUDIENCE, issuer=_GOOGLE_ISSUERS,
                            options={"require": ["exp", "iat", "aud", "iss"]}, leeway=30)
    except Exception:
        raise HTTPException(401, "invalid token")
    if claims.get("email") != INVOKER or not claims.get("email_verified"):
        raise HTTPException(403, "not allowed")


# ── Endpoints ────────────────────────────────────────────────────────────────
router = APIRouter()


@router.post("/internal/tasks/notify", include_in_schema=False)
async def run_notify_task(request: Request):
    """One queued email job. The caller is checked before the body is even read; the work runs in the
    thread pool (it does database and HTTP calls)."""
    await run_in_threadpool(_verify, request)
    raw = await request.body()
    return await run_in_threadpool(_run_notify, raw)


def _run_notify(raw: bytes):
    """503 asks Cloud Tasks to retry (the send failed and released its claim)."""
    try:
        payload = json.loads(raw or b"{}")
        if not isinstance(payload, dict):
            raise ValueError("not an object")
    except ValueError:
        log.warning("malformed notify task dropped")
        return {"ok": False, "dropped": True}        # 2xx: a malformed task never gets better by retrying
    from . import notify
    fn = notify.TASKS.get(str(payload.get("fn", "")))
    if fn is None:
        log.warning("unknown notify task %r dropped", payload.get("fn"))
        return {"ok": False, "dropped": True}        # 2xx: retrying an unknown task can never help
    args = payload.get("args") or []
    kwargs = payload.get("kwargs") or {}
    if not isinstance(args, list) or not isinstance(kwargs, dict):
        log.warning("notify task %r with malformed arguments dropped", payload.get("fn"))
        return {"ok": False, "dropped": True}
    res = fn(*args, **kwargs)
    if res == notify.FAILED:
        raise HTTPException(503, "send failed; retry")
    return {"ok": True, "result": res}


def _jobs():
    from . import audit_seal, connector_health, crypto_vault, provider_costs, signups, status_page
    from .chat import memory as chat_memory
    return {"chat-memory-daily": chat_memory.daily_tick,
            "connector-health": connector_health.tick,
            "signup-notify": signups.tick,
            "seal-existing": crypto_vault.tick,
            "audit-seal": audit_seal.tick,
            "provider-costs": provider_costs.tick,
            "status-probe": status_page.tick}


@router.post("/internal/jobs/{name}", include_in_schema=False)
def run_job(name: str, request: Request):
    _verify(request)
    job = _jobs().get(name)
    if job is None:
        raise HTTPException(404, "unknown job")
    t = time.time()
    res = job()
    log.info("job %s: %s (%.1fs)", name, res, time.time() - t)
    return {"ok": True, "job": name, "result": res}
