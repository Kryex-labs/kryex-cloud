"""Who is calling /v1/chat/*.

  * the desktop app: its Kryex licence (Authorization: Bearer ...), exactly gateway.license_user;
  * the web: the broker signs the call for the signed-in person (X-Kryex-Broker, app/web_github.broker_user: a key no
    machine holds). No machine starts for it. The identity built here is the same one a web licence gets in
    gateway.license_user: client "web", the person's live status and blocks, their browser's address and when it was
    last seen (the free plan's network rules judge THAT, app/web_client.free_models_ip), and whether their
    organization allows personal API keys.
"""
from __future__ import annotations

from fastapi import HTTPException, Request
from starlette.concurrency import run_in_threadpool


def _web_claims(uid: str, device_id: str) -> dict:
    from ..main import db
    from .. import user_admin
    from .. import web_client as _wc
    with db() as con:
        rows = con.run(_wc.WEB_PRESENCE_SQL, uid=uid, did=device_id)
        prof = con.run("select p.email, p.org_id::text, coalesce((select e.tier from kryex.entitlements e "
                       "where e.user_id = p.user_id limit 1), '') from kryex.profiles p where p.user_id = cast(:u as uuid)", u=uid)
    if not rows:
        raise HTTPException(401, "Sign in again to finish setting up your Kryex account.")
    if rows[0][0] != "active":
        raise HTTPException(403, "Account suspended")
    email = (prof[0][0] if prof else "") or ""
    if user_admin.is_blocked(db, email):
        raise HTTPException(403, "This account has been blocked.")
    if rows[0][1] is not None:
        raise HTTPException(401, "This device's access has been revoked.")
    claims = {"sub": uid, "email": email, "org_id": (prof[0][1] if prof else None) or None,
              "tier": (prof[0][2] if prof else "") or "", "client": "web", "device_id": device_id,
              "local_models_enabled": rows[0][2] != "false",
              "web_ip": rows[0][4] or "", "web_seen_s": float(rows[0][5]) if rows[0][5] is not None else None}
    if claims["web_ip"] and user_admin.network_blocked(db, claims["web_ip"]):
        raise HTTPException(403, _wc.NETWORK_BLOCKED)
    return claims


async def chat_user(request: Request) -> dict:
    if request.headers.get("x-kryex-broker"):
        from ..web_github import broker_user
        b = await broker_user(request)                       # signature + an active account
        return await run_in_threadpool(_web_claims, b["user_id"], b["device_id"])
    from ..gateway import license_user
    return await run_in_threadpool(license_user, request, request.headers.get("authorization") or "")
