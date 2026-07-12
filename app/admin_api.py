"""
Admin API — powers the kryex-admin panel (Vercel). Auth: X-Admin-Token header
matching the ADMIN_TOKEN env var. v1 is single-admin (the pilot); Phase 2
replaces this with role-based org admins on the same endpoints.

Upstream api_key material is NEVER returned — masked to last 4 chars.
"""
import os
from datetime import date, timedelta

from fastapi import APIRouter, Depends, HTTPException, Header
from pydantic import BaseModel

from .main import db, current_tier

router = APIRouter(prefix="/admin")

ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")


def admin_auth(x_admin_token: str = Header(...)):
    if not ADMIN_TOKEN or x_admin_token != ADMIN_TOKEN:
        raise HTTPException(401, "Bad admin token")


# ── Users ────────────────────────────────────────────────────────────────────
@router.get("/users", dependencies=[Depends(admin_auth)])
def users():
    with db() as con:
        rows = con.run("""
            select p.user_id::text, p.email, p.status, p.created_at::text,
                   coalesce(u.tin,0), coalesce(u.tout,0), u.last_ts::text,
                   coalesce(q.tokens_used,0)
              from kryex.profiles p
              left join (select user_id, sum(tokens_in) tin, sum(tokens_out) tout,
                                max(ts) last_ts
                           from kryex.gateway_usage group by user_id) u
                     on u.user_id = p.user_id
              left join kryex.quota_counters q
                     on q.user_id = p.user_id and q.day = current_date
             order by p.created_at desc""")
        out = []
        for r in rows:
            tier = current_tier(con, r[0])
            grants = [g[0] for g in con.run(
                "select model_key from kryex.user_model_access where user_id=:u order by 1",
                u=r[0])]
            out.append({"user_id": r[0], "email": r[1], "status": r[2],
                        "created_at": r[3], "tier": tier,
                        "tokens_in": r[4], "tokens_out": r[5],
                        "last_active": r[6], "tokens_today": r[7],
                        "granted_models": grants})
    return {"users": out}


class StatusBody(BaseModel):
    user_id: str
    status: str          # active | suspended


@router.post("/users/status", dependencies=[Depends(admin_auth)])
def set_status(body: StatusBody):
    if body.status not in ("active", "suspended"):
        raise HTTPException(422, "status must be active|suspended")
    with db() as con:
        n = con.run("update kryex.profiles set status=:s where user_id=:u returning user_id",
                    s=body.status, u=body.user_id)
    if not n:
        raise HTTPException(404, "user not found")
    return {"ok": True}


# ── Model catalog ────────────────────────────────────────────────────────────
def _mask(k: str) -> str:
    return ("•" * 8 + k[-4:]) if k and len(k) > 4 else "••••"


@router.get("/models", dependencies=[Depends(admin_auth)])
def models():
    with db() as con:
        rows = con.run("""select key, display_name, kind, base_url, upstream_model,
                                 api_key, api_version, enabled, open_to_all, created_at::text
                            from kryex.gateway_models order by key""")
        usage = {r[0]: {"tin": r[1], "tout": r[2], "users": r[3]} for r in con.run(
            """select model, sum(tokens_in), sum(tokens_out), count(distinct user_id)
                 from kryex.gateway_usage group by model""")}
    return {"models": [{
        "key": r[0], "display_name": r[1], "kind": r[2], "base_url": r[3],
        "upstream_model": r[4], "api_key_masked": _mask(r[5]), "api_version": r[6],
        "enabled": r[7], "open_to_all": r[8], "created_at": r[9],
        "usage": usage.get(r[0], {"tin": 0, "tout": 0, "users": 0}),
    } for r in rows]}


class ModelBody(BaseModel):
    key: str
    display_name: str
    kind: str = "openai"
    base_url: str
    upstream_model: str
    api_key: str = ""            # empty on update = keep existing
    api_version: str = ""
    enabled: bool = True
    open_to_all: bool = False


@router.post("/models", dependencies=[Depends(admin_auth)])
def upsert_model(body: ModelBody):
    if body.kind not in ("openai", "anthropic"):
        raise HTTPException(422, "kind must be openai|anthropic")
    with db() as con:
        exists = con.run("select api_key from kryex.gateway_models where key=:k", k=body.key)
        api_key = body.api_key or (exists[0][0] if exists else "")
        if not api_key:
            raise HTTPException(422, "api_key required for a new model")
        con.run("""insert into kryex.gateway_models
                     (key, display_name, kind, base_url, upstream_model,
                      api_key, api_version, enabled, open_to_all)
                   values (:k,:d,:kd,:b,:um,:ak,:av,:en,:oa)
                   on conflict (key) do update set
                     display_name=:d, kind=:kd, base_url=:b, upstream_model=:um,
                     api_key=:ak, api_version=:av, enabled=:en, open_to_all=:oa""",
                k=body.key, d=body.display_name, kd=body.kind, b=body.base_url,
                um=body.upstream_model, ak=api_key, av=body.api_version,
                en=body.enabled, oa=body.open_to_all)
    return {"ok": True, "key": body.key}


class ToggleBody(BaseModel):
    key: str
    enabled: bool | None = None
    open_to_all: bool | None = None


@router.post("/models/toggle", dependencies=[Depends(admin_auth)])
def toggle_model(body: ToggleBody):
    with db() as con:
        if body.enabled is not None:
            con.run("update kryex.gateway_models set enabled=:v where key=:k",
                    v=body.enabled, k=body.key)
        if body.open_to_all is not None:
            con.run("update kryex.gateway_models set open_to_all=:v where key=:k",
                    v=body.open_to_all, k=body.key)
        row = con.run("select enabled, open_to_all from kryex.gateway_models where key=:k",
                      k=body.key)
    if not row:
        raise HTTPException(404, "model not found")
    return {"ok": True, "enabled": row[0][0], "open_to_all": row[0][1]}


# ── Per-user access grants ───────────────────────────────────────────────────
class GrantBody(BaseModel):
    user_id: str
    model_key: str


@router.post("/access/grant", dependencies=[Depends(admin_auth)])
def grant(body: GrantBody):
    with db() as con:
        con.run("""insert into kryex.user_model_access(user_id, model_key)
                   values (:u,:m) on conflict do nothing""",
                u=body.user_id, m=body.model_key)
    return {"ok": True}


@router.post("/access/revoke", dependencies=[Depends(admin_auth)])
def revoke(body: GrantBody):
    with db() as con:
        con.run("delete from kryex.user_model_access where user_id=:u and model_key=:m",
                u=body.user_id, m=body.model_key)
    return {"ok": True}


# ── Usage & coupons overview ─────────────────────────────────────────────────
@router.get("/usage/summary", dependencies=[Depends(admin_auth)])
def usage_summary(days: int = 14):
    since = date.today() - timedelta(days=max(1, min(days, 90)))
    with db() as con:
        daily = con.run("""select ts::date::text, model, sum(tokens_in+tokens_out), count(*)
                             from kryex.gateway_usage where ts >= :s
                            group by 1,2 order by 1,2""", s=since)
        recent = con.run("""select g.ts::text, p.email, g.model, g.tokens_in,
                                   g.tokens_out, g.duration_ms, g.status
                              from kryex.gateway_usage g
                              join kryex.profiles p on p.user_id = g.user_id
                             order by g.ts desc limit 50""")
    return {"daily": [{"day": r[0], "model": r[1], "tokens": r[2], "requests": r[3]}
                      for r in daily],
            "recent": [{"ts": r[0], "email": r[1], "model": r[2], "tokens_in": r[3],
                        "tokens_out": r[4], "duration_ms": r[5], "status": r[6]}
                       for r in recent]}


@router.get("/coupons", dependencies=[Depends(admin_auth)])
def coupons():
    with db() as con:
        rows = con.run("""select c.code, c.entitlement_template, c.minted_at::text,
                                 p.email, c.redeemed_at::text
                            from kryex.coupons c
                            left join kryex.profiles p on p.user_id = c.redeemed_by
                           order by c.minted_at desc""")
    return {"coupons": [{"code": r[0], "template": r[1], "minted_at": r[2],
                         "redeemed_by": r[3], "redeemed_at": r[4]} for r in rows]}
