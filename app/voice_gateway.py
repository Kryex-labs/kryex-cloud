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

Hallucination filtering (_is_hallucinated_segment): Whisper (Groq's
whisper-large-v3-turbo included) invents plausible-sounding text on
silence/background noise/music rather than returning nothing — confirmed
live, a TV running in the background produced fabricated sentences
including "Субтитры делал DimaTorzok", a well-documented, language-
specific "subtitle credit" phantom Whisper memorized from its training
data (the same family as the documented Arabic/German equivalents) and
reliably reproduces on low-signal audio. Groq's docs confirm they apply no
server-side suppression and say to filter client-side using the same
segment-level confidence signals OpenAI's own reference Whisper
implementation uses for exactly this (no_speech_prob, avg_logprob,
compression_ratio) — requires response_format=verbose_json, which
_GROQ_MODEL calls now use. Thresholds below are OpenAI Whisper's own
documented defaults for this exact purpose, not invented here.
"""
import base64
import os
import re

import requests
from fastapi import APIRouter, Body, Depends, HTTPException, Request

from .gateway import license_user, _free_caller_ip
from .main import db
from . import free_guard as _free_guard

# One dictation chunk is a few seconds of compressed audio (tens of KB). Groq takes up to 25 MB; nobody dictates that in
# one chunk, and a body that size is someone using Kryex's transcription as a free service.
_MAX_AUDIO_B64 = 6_000_000            # characters of base64 (~4.5 MB of audio)

router = APIRouter()

_GROQ_URL = "https://api.groq.com/openai/v1/audio/transcriptions"
_GROQ_MODEL = "whisper-large-v3-turbo"
_UPSTREAM_TIMEOUT = (5, 30)   # connect, read — one short chunk, never a long call

# Module-level, reused across every call: a plain requests.post() opens a
# brand new TCP connection AND redoes the full TLS handshake to Groq EVERY
# single request — real, measurable latency (100-300ms+ depending on
# network/region) paid again on every one of the many short chunks a
# dictation session sends. A Session keeps the connection alive (HTTP
# keep-alive) and pools it, so only the FIRST call in a while pays that
# cost; every call after reuses the warm connection. Safe to share across
# concurrent requests — Session's connection pool is thread-safe for this.
_groq_session = requests.Session()

# OpenAI Whisper's reference decoder's defaults are 0.6/-1.0/2.4 (verified
# against their transcribe.py). Tightened deliberately below that default,
# on explicit instruction: zero tolerance for hallucination even at the
# cost of occasionally dropping a real quiet/short word — the user's own
# stated priority, not a guess at what they'd want. A real dictated
# sentence is rarely a single low-confidence segment on its own, so this
# trade mostly costs isolated short utterances, not normal dictation.
_NO_SPEECH_THRESHOLD = 0.5
_LOGPROB_THRESHOLD = -0.8
_COMPRESSION_RATIO_THRESHOLD = 2.0
_MIN_SEGMENT_DURATION_S = 0.4   # raised from 0.25s — most observed hallucinated segments were brief fragments

# Second line of defense, confirmed necessary live: a quiet-room test still
# produced "Terima kasih.", "Obrigado.", "E aí", "Thank you. Bye." — short,
# CONFIDENT hallucinations the confidence-score check above doesn't catch,
# because the model isn't uncertain here, it's just wrong. This is a known,
# documented Whisper failure mode (multiple real projects fighting the
# identical bug land on the same fix): these exact phrases recur reliably
# across unrelated silence/noise because Whisper memorized them from
# training data, so an exact-match blocklist is a legitimate second signal.
# Unconditional (no no_speech gate) — see _is_hallucinated_segment's own
# comment for why gating on it didn't work.
_HALLUCINATION_PHRASES = {
    "thank you", "thank you so much", "thank you very much",
    "thanks for watching", "thank you for watching", "please subscribe",
    "bye", "bye bye", "you", "amen", "e ai",
    # Deliberately NOT included: bare "yes"/"no"/"okay"/"stop" and similar —
    # genuinely plausible as a real user's entire intended utterance for a
    # coding assistant ("Yes." "No." "Okay, do that."). Everything below is
    # a foreign-language filler/interjection a user dictating prompts in
    # English is in practice never intending as actual content — confirmed
    # live, each one of these specific strings appeared as a hallucination
    # on silence/ambient noise, not something anyone said.
    "obrigado", "terima kasih", "gracias", "adios", "exacto", "de nada",
    "danke", "bitte", "merci", "gracias por ver", "muchas gracias",
    "시청해주셔서 감사합니다",   # Korean: "thanks for watching" — the same documented family, different language
    "субтитры делал dimatorzok", "ترجمة نانسي قنقر",
    "untertitelung des zdf für funk 2017",
}


def _normalize_phrase(text: str) -> str:
    return re.sub(r"[^\w\s]", "", text.strip().lower()).strip()


def _is_hallucinated_segment(seg: dict) -> bool:
    no_speech = seg.get("no_speech_prob")
    avg_logprob = seg.get("avg_logprob")
    compression_ratio = seg.get("compression_ratio")
    start, end = seg.get("start"), seg.get("end")

    if start is not None and end is not None and (end - start) < _MIN_SEGMENT_DURATION_S:
        return True
    # High compression ratio = suspiciously repetitive output, Whisper's own
    # signal for a failed/degenerate decode (e.g. looping on one phrase).
    if compression_ratio is not None and compression_ratio > _COMPRESSION_RATIO_THRESHOLD:
        return True
    if (no_speech is not None and avg_logprob is not None
            and no_speech > _NO_SPEECH_THRESHOLD and avg_logprob < _LOGPROB_THRESHOLD):
        return True
    # Unconditional, no no_speech gate — confirmed live (twice) that Whisper
    # reports LOW no_speech_prob for these phrases, because something WAS
    # genuinely audible (room noise, a breath, a click); no_speech_prob
    # measures "was anything audible", not "is this transcription real", so
    # gating on it let "Obrigado." through even after this exact blocklist
    # was added. The realistic risk of a user's actual dictated prompt
    # being the bare word "Obrigado"/"Terima kasih" on its own is
    # negligible next to a now twice-confirmed real failure.
    if _normalize_phrase(seg.get("text", "")) in _HALLUCINATION_PHRASES:
        return True
    return False


def _groq_error_code(status: int, body: dict) -> str:
    msg = str((body or {}).get("error", {}).get("message", "") or "").lower()
    if status == 429 or "rate limit" in msg or "quota" in msg:
        return "quota_exceeded"
    if status == 401:
        return "upstream_auth_failed"   # POOL_GROQ_KEY missing/invalid — a Kryex-side config problem, not the user's
    return "upstream_error"


@router.post("/v1/voice/transcribe")
def voice_transcribe(request: Request, body: dict = Body(...), user: dict = Depends(license_user)):
    # A plain (sync) route: FastAPI runs it on a worker thread, so the call to Groq never stalls the server.
    return transcribe(request, user, body)


def _audio_ext(mime: str) -> str:
    """The file name Groq reads the format from. Safari (iPhone, iPad, Mac) records audio/mp4 (AAC): before 2026-11-26
    anything not webm/wav was named .ogg, which would have misread it."""
    m = (mime or "").lower()
    for key, ext in (("webm", "webm"), ("wav", "wav"), ("mp4", "mp4"), ("m4a", "m4a"), ("aac", "m4a"), ("mpeg", "mp3"),
                     ("mp3", "mp3"), ("flac", "flac")):
        if key in m:
            return ext
    return "ogg"


def transcribe(request: Request, user: dict, body: dict) -> dict:
    """One dictation chunk -> {text}. The desktop app's /v1/voice/transcribe (its licence) and the web app's Chat / Code
    (app/chat/rpc.py code/voice/transcribe_groq, signed by the broker: no machine) both come here, so both get the same
    pacing, free-plan rules (the person's own browser address on the web) and hallucination filter."""
    api_key = os.environ.get("POOL_GROQ_KEY", "")
    if not api_key:
        # Config gap on OUR side — tell the truth rather than a generic 500,
        # same reasoning as gateway.py's model_access_denied structured code.
        raise HTTPException(503, detail={
            "code": "voice_not_configured",
            "message": "Voice dictation isn't configured on this server yet.",
        })

    if not isinstance(body, dict):
        raise HTTPException(400, "The request body must be a JSON object.")
    audio_b64 = str(body.get("audio_b64") or "")
    mime = str(body.get("mime") or "audio/webm")
    if not audio_b64:
        raise HTTPException(400, "audio_b64 is required")
    if len(audio_b64) > _MAX_AUDIO_B64:
        raise HTTPException(413, detail={"code": "audio_too_large",
                                         "message": "That recording is too long for one dictation chunk."})
    # Kryex pays for this: an account whose free models are off (or a blocked / hosting network) gets nothing, and
    # every account is paced (app/free_guard.py voice_check).
    with db() as con:
        _free_guard.voice_check(con, user["sub"], _free_caller_ip(request, user))

    try:
        audio_bytes = base64.b64decode(audio_b64)
    except Exception:
        raise HTTPException(400, "audio_b64 is not valid base64")

    ext = _audio_ext(mime)
    try:
        resp = _groq_session.post(
            _GROQ_URL,
            headers={"Authorization": f"Bearer {api_key}"},
            files={"file": (f"chunk.{ext}", audio_bytes, mime)},
            data={"model": _GROQ_MODEL, "response_format": "verbose_json"},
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
    segments = data.get("segments")
    if not segments:
        # verbose_json without a segments array (shouldn't happen, but a
        # format change on Groq's end must degrade to the old unfiltered
        # behavior, not break transcription entirely).
        return {"text": data.get("text", "")}

    kept = [seg.get("text", "") for seg in segments if not _is_hallucinated_segment(seg)]
    return {"text": " ".join(t.strip() for t in kept if t.strip())}
