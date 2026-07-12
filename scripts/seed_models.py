"""Seed the gateway model catalog from the pilot's provider pool.
Idempotent: upserts by key. Run: python scripts/seed_models.py
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.main import db

MODELS = [
    # key, display, kind, base_url, upstream_model, api_key_env, api_version, open_to_all
    dict(key="kryex/mistral-7b", display_name="Mistral 7B (free)", kind="openai",
         base_url="https://api.mistral.ai/v1", upstream_model="open-mistral-7b",
         api_key=os.environ["POOL_MISTRAL_KEY"], api_version="", open_to_all=True),
    dict(key="kryex/mistral-small", display_name="Mistral Small (free)", kind="openai",
         base_url="https://api.mistral.ai/v1", upstream_model="mistral-small-2506",
         api_key=os.environ["POOL_MISTRAL_KEY"], api_version="", open_to_all=True),
    dict(key="kryex/gemini-flash-lite", display_name="Gemini 3.1 Flash Lite (free)", kind="openai",
         base_url="https://generativelanguage.googleapis.com/v1beta/openai",
         upstream_model="gemini-3.1-flash-lite",
         api_key=os.environ["POOL_GEMINI_KEY"], api_version="", open_to_all=True),
    dict(key="kryex/laguna-xs", display_name="Poolside Laguna XS 2.1 (free)", kind="openai",
         base_url="https://openrouter.ai/api/v1", upstream_model="poolside/laguna-xs-2.1:free",
         api_key=os.environ["POOL_OPENROUTER_KEY"], api_version="", open_to_all=True),
    # Grant-only (admin decides per user):
    dict(key="kryex/qwen3-coder", display_name="Qwen3 Coder", kind="openai",
         base_url="https://openrouter.ai/api/v1", upstream_model="qwen/qwen3-coder",
         api_key=os.environ["POOL_OPENROUTER_KEY"], api_version="", open_to_all=False),
    dict(key="kryex/opus-4.5", display_name="Claude Opus 4.5", kind="anthropic",
         base_url=os.environ["POOL_ANTHROPIC_URL"], upstream_model="claude-opus-4-5",
         api_key=os.environ["POOL_ANTHROPIC_KEY"],
         api_version=os.environ.get("POOL_ANTHROPIC_APIVER", ""), open_to_all=False),
]

with db() as con:
    for m in MODELS:
        con.run(
            """insert into kryex.gateway_models
                 (key, display_name, kind, base_url, upstream_model, api_key, api_version, open_to_all)
               values (:key, :display_name, :kind, :base_url, :upstream_model, :api_key, :api_version, :open_to_all)
               on conflict (key) do update set
                 display_name=excluded.display_name, kind=excluded.kind,
                 base_url=excluded.base_url, upstream_model=excluded.upstream_model,
                 api_key=excluded.api_key, api_version=excluded.api_version""",
            **m)
    rows = con.run("select key, enabled, open_to_all from kryex.gateway_models order by key")
    print("catalog:")
    for r in rows:
        print(f"  {r[0]:26s} enabled={r[1]} open_to_all={r[2]}")
