# -*- coding: utf-8 -*-
"""One-time: give the models that existed before tenants an owner, without changing who can use what.

Before migration 018 the model catalog was one global list. This assigns every ownerless model to
the `kryex-free-users` org (the tenant Kryex's free users live in), fills in each model's
provider, and gives every existing user OUTSIDE that org an explicit grant to the open models
they could already use (open_to_all now means "everyone in the owning org").

The safety check that matters: for EVERY existing profile it computes the set of models the user
could call under the OLD rule, applies the change, computes the set under the NEW rule (the
gateway's real query), and compares. If even one user would gain or lose a model, everything is
rolled back and nothing is changed. Nothing is ever deleted; API keys are not touched.

    python scripts/convert_models_to_orgs.py            dry run: prints the plan, changes nothing
    python scripts/convert_models_to_orgs.py --apply    do it (only if the check above passes)

Reads DATABASE_URL from .env, or from deploy/railway.env.json with --env-json.
"""
import json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
FREE_ORG_NAME = "kryex-free-users"
MODEL_PREFIX = "kryex"          # public ids stay 'kryex/...' for that org's new models too


def load_env():
    if "--env-json" in sys.argv:
        for k, v in json.load(open(os.path.join(ROOT, "deploy", "railway.env.json"), encoding="utf-8")).items():
            os.environ[k] = v
    elif not os.environ.get("DATABASE_URL"):
        with open(os.path.join(ROOT, ".env"), encoding="utf-8") as f:
            for line in f:
                if "=" in line and not line.strip().startswith("#"):
                    k, v = line.strip().split("=", 1)
                    os.environ.setdefault(k, v)


OLD_RULE = """select m.key from kryex.gateway_models m
               where m.enabled and (m.open_to_all or exists (
                       select 1 from kryex.user_model_access a where a.model_key = m.key and a.user_id = cast(:u as uuid)))"""


def main():
    apply = "--apply" in sys.argv
    load_env()
    from app.main import db                       # noqa: E402  (needs the env loaded first)
    from app import gateway as gw, model_config as mc, policy
    with db() as con:
        rows = con.run("select id from kryex.orgs where name = :n", n=FREE_ORG_NAME)
        if len(rows) != 1:
            raise SystemExit(f"Expected exactly one org named '{FREE_ORG_NAME}', found {len(rows)}. Nothing changed.")
        free = str(rows[0][0])
        users = [(str(r[0]), r[1], str(r[2]) if r[2] else policy.DEFAULT_ORG)
                 for r in con.run("select user_id, email, org_id from kryex.profiles order by email")]
        ownerless = con.run("select key, kind, base_url, enabled, open_to_all from kryex.gateway_models where org_id is null order by key")
        print(f"free-users org: {free}")
        print(f"users: {len(users)} | ownerless models: {len(ownerless)}")
        old = {u: {r[0] for r in con.run(OLD_RULE, u=u)} for u, _, _ in users}

        con.run("begin")
        try:
            con.run("""update kryex.orgs set settings = coalesce(settings, '{}'::jsonb) || cast(:s as jsonb)
                        where id = cast(:o as uuid)""", s=json.dumps({"model_prefix": MODEL_PREFIX}), o=free)
            for key, kind, base, enabled, open_all in ownerless:
                prov = mc.infer_provider(kind, base)
                con.run("update kryex.gateway_models set org_id = cast(:o as uuid), provider = :p where key = :k and org_id is null",
                        o=free, p=prov, k=key)
                policy.audit_event(con, "system", "migration-018", "model.assigned_to_org",
                                   {"key": key, "provider": prov, "org_id": free}, org_id=free)
                print(f"  {key}: owner -> {FREE_ORG_NAME}, provider = {prov}")
            granted = 0
            for uid, email, org in users:
                if org == free:
                    continue
                for key, kind, base, enabled, open_all in ownerless:
                    if enabled and open_all:
                        n = con.run("""insert into kryex.user_model_access (user_id, model_key, granted_by)
                                       values (cast(:u as uuid), :k, 'migration-018') on conflict do nothing returning 1""",
                                    u=uid, k=key)
                        granted += len(n)
            print(f"explicit grants added for users outside {FREE_ORG_NAME}: {granted}")

            new = {u: {r[0] for r in gw._allowed_models(con, u)} for u, _, _ in users}
            diffs = [(email, sorted(old[u] - new[u]), sorted(new[u] - old[u])) for u, email, _ in users if old[u] != new[u]]
            if diffs:
                print("\nSAFETY CHECK FAILED: these users would change access. Rolling back, nothing changed:")
                for email, lost, gained in diffs:
                    print(f"   {email}: loses {lost} gains {gained}")
                con.run("rollback")
                raise SystemExit(1)
            print(f"\nSAFETY CHECK PASSED: all {len(users)} users can call exactly the same models as before.")
            if apply:
                con.run("commit")
                print("APPLIED.")
            else:
                con.run("rollback")
                print("Dry run: rolled back, nothing changed. Re-run with --apply to do it.")
        except SystemExit:
            raise
        except Exception:
            con.run("rollback")
            raise


if __name__ == "__main__":
    main()
