"""
Kryex voice gateway — server-held Groq credential for the desktop app's
mic-dictation feature. Free/general kryex-desktop build only; a self-hosted
enterprise deployment has no reason to route through this at all.

    POST /v1/voice/transcribe   → {text} from one short audio chunk

Kept in its own module (mirrors kryex-desktop's own voice_stt.py isolation,
same reasoning) rather than folded into gateway.py: this isn't a chat LLM
call and doesn't belong in gateway_models/_allowed_models/quota — it's one
fixed, Kryex-funded capability, not a per-org-configurable model a tenant
can grant or revoke. Auth re-uses gateway.py's license_user (same Bearer
license JWT every other gateway call already requires) so the desktop app
needs zero new credential of its own — same free pass every pool model
already gets.

Upstream: Groq's OpenAI-compatible transcription endpoint. Batch only (no
realtime/streaming API exists on Groq as of this writing — confirmed
against their docs before writing this, not assumed) — the client sends
short rolling audio chunks and gets each one's text back, same shape ASR
integrations like Pipecat use for Groq. whisper-large-v3-turbo: fast,
multilingual, and the one Groq documents for this endpoint.

The key (POOL_GROQ_KEY) lives only in this process's environment (Railway
env var), same POOL_<PROVIDER>_KEY convention as POOL_ANTHROPIC_KEY /
POOL_GEMINI_KEY / POOL_MISTRAL_KEY / POOL_OPENROUTER_KEY already in .env —
never written to a client, never logged.

No separate Kryex-side quota layer here on purpose: Groq enforces its own
free-tier limit, and a 429/rate-limit from them is relayed to the client
as a clear, specific error (see _groq_error_code) rather than silently
retried or duplicated server-side — same "surface the real reason, don't
invent our own" principle gateway.py's quota blocks already follow.
"""
import base64
import os

import requests
from fastapi import APIRouter, Depends, HTTPException, Request

from .gateway import license_user

router = APIRouter()

_GROQ_URL = "https://api.groq.com/openai/v1/audio/transcriptions"
_GROQ_MODEL = "whisper-large-v3-turbo"
_UPSTREAM_TIMEOUT = (5, 30)   # connect, read — one short chunk, never a long call


def _groq_error_code(status: int, body: dict) -> str:
    msg = str((body or {}).get("error", {}).get("message", "") or "").lower()
    if status == 429 or "rate limit" in msg or "quota" in msg:
        return "quota_exceeded"
    if status == 401:
        return "upstream_auth_failed"   # POOL_GROQ_KEY missing/invalid — a Kryex-side config problem, not the user's
    return "upstream_error"


@router.post("/v1/voice/transcribe")
async def voice_transcribe(request: Request, user: dict = Depends(license_user)):
    api_key = os.environ.get("POOL_GROQ_KEY", "")
    if not api_key:
        # Config gap on OUR side — tell the truth rather than a generic 500,
        # same reasoning as gateway.py's model_access_denied structured code.
        raise HTTPException(503, detail={
            "code": "voice_not_configured",
            "message": "Voice dictation isn't configured on this server yet.",
        })

    body = await request.json()
    audio_b64 = str(body.get("audio_b64") or "")
    mime = str(body.get("mime") or "audio/webm")
    if not audio_b64:
        raise HTTPException(400, "audio_b64 is required")

    try:
        audio_bytes = base64.b64decode(audio_b64)
    except Exception:
        raise HTTPException(400, "audio_b64 is not valid base64")

    ext = "webm" if "webm" in mime else ("wav" if "wav" in mime else "ogg")
    try:
        resp = requests.post(
            _GROQ_URL,
            headers={"Authorization": f"Bearer {api_key}"},
            files={"file": (f"chunk.{ext}", audio_bytes, mime)},
            data={"model": _GROQ_MODEL, "response_format": "json"},
            timeout=_UPSTREAM_TIMEOUT,
        )
    except requests.exceptions.RequestException as e:
        raise HTTPException(502, detail={"code": "upstream_unreachable", "message": str(e)})

    if resp.status_code >= 400:
        try:
            err_body = resp.json()
        except Exception:
            err_body = {}
        raise HTTPException(resp.status_code, detail={
            "code": _groq_error_code(resp.status_code, err_body),
            "message": (err_body.get("error", {}) or {}).get("message", "Transcription failed"),
        })

    data = resp.json()
    return {"text": data.get("text", "")}
