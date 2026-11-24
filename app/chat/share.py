"""Sharing a cloud chat with named people, and opening one someone shared -- the desktop's /code/share/* answers
(app/backend/session_share.py there), built from the chat stored here. The shares themselves are Kryex Cloud's own
(app/session_shares.py, migration 070): the same inbox, the same links, the same organization rules.

Before anything is shared, anything that looks like a key, token, password or private key is replaced by
"[removed: ...]" -- the desktop's rules, word for word -- and the dialog says how many were removed. Opening a shared
chat makes a NEW chat of the recipient's own (nothing links back to the sharer's copy), marked "Shared by <name>".
"""
from __future__ import annotations

import json
import re
import time

from fastapi import HTTPException

MAX_PAYLOAD_BYTES = 8 * 1024 * 1024
_SAFE_PAYLOAD_BYTES = 7_500_000
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# ── secrets (session_share.py on the desktop, unchanged) ─────────────────────────────────────────────────────────────
_SECRET_RXS = [
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("API key", re.compile(r"\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_\-]{16,}")),
    ("API key", re.compile(r"\b(?:sk|rk|pk|whsec)_(?:live_|test_)?[A-Za-z0-9]{16,}")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}")),
    ("AWS key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("token", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-~+/]{16,}=*")),
    ("password", re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://[^\s:/@]+:)([^\s@/]{3,})(@)")),
]
_SECRET_NAME = r"[A-Za-z0-9_.\-]*(?:api[_-]?key|secret|token|passw(?:or)?d|pwd|private[_-]?key|access[_-]?key|client[_-]?secret|auth)[A-Za-z0-9_.\-]*"
_NAMED_RXS = [
    re.compile(r"(?im)^(\s*(?:[-*•>]\s+)?(?:export\s+|set\s+)?" + _SECRET_NAME + r"\s*[=:]\s*)(['\"]?)([^'\"\s#]{6,})(\2)"),
    re.compile(r"(?i)(\"" + _SECRET_NAME + r"\"\s*:\s*\")([^\"]{6,})(\")"),
]
_PLACEHOLDER_RE = re.compile(r"^(?:\[removed[^\]]*\]|<[^>]*>|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|x{4,}|\*{4,}|your[_-].*|changeme|example.*|null|none|true|false)$", re.I)


def scrub_text(text: str, counts: dict) -> str:
    if not isinstance(text, str) or not text:
        return text
    for kind, rx in _SECRET_RXS:
        if kind == "password":
            def _pw(m):
                counts[kind] = counts.get(kind, 0) + 1
                return f"{m.group(1)}[removed: password]{m.group(3)}"
            text = rx.sub(_pw, text)
            continue

        def _sub(m, kind=kind):
            counts[kind] = counts.get(kind, 0) + 1
            return f"[removed: {kind}]"
        text = rx.sub(_sub, text)

    def _named(m):
        val = m.group(3) if m.re.groups >= 4 else m.group(2)
        if val.startswith("[removed") or _PLACEHOLDER_RE.match(val):
            return m.group(0)
        counts["secret"] = counts.get("secret", 0) + 1
        if m.re.groups >= 4:
            return f"{m.group(1)}{m.group(2)}[removed: secret]{m.group(4)}"
        return f"{m.group(1)}[removed: secret]{m.group(3)}"
    for rx in _NAMED_RXS:
        text = rx.sub(_named, text)
    return text


def scrub(obj, counts: dict, depth: int = 0):
    if depth > 40:
        return obj
    if isinstance(obj, str):
        return scrub_text(obj, counts)
    if isinstance(obj, list):
        return [scrub(v, counts, depth + 1) for v in obj]
    if isinstance(obj, dict):
        if obj.get("type") in ("base64",) and "data" in obj:
            return dict(obj)
        return {k: (v if k in ("data", "_id", "id", "tool_use_id") else scrub(v, counts, depth + 1)) for k, v in obj.items()}
    return obj


def _strip_images(msgs: list) -> tuple[list, int]:
    out, n = [], 0
    for m in msgs:
        c = m.get("content") if isinstance(m, dict) else None
        if isinstance(c, list) and any(isinstance(b, dict) and b.get("type") == "image" for b in c):
            nb = []
            for b in c:
                if isinstance(b, dict) and b.get("type") == "image":
                    n += 1
                    nb.append({"type": "text", "text": "[An image was attached here; it was left out of the shared copy to fit the size limit.]"})
                else:
                    nb.append(b)
            m = dict(m, content=nb)
        out.append(m)
    return out, n


def snapshot(view: dict) -> dict:
    """{payload, title, removed, images_dropped, bytes} from a chat as /code/sessions/load shows it."""
    display = [m for m in view.get("messages") or [] if isinstance(m, dict)
               and m.get("_display_kind") not in ("import_notice", "memory_saved")]
    if not any(m.get("role") == "user" and not m.get("_nudge") for m in display):
        raise ValueError("There's nothing in this conversation to share yet.")
    counts: dict = {}
    disp = scrub(display, counts)
    title = str(view.get("title") or "").strip() or "Untitled session"
    payload = {"messages": disp, "working_notes": "", "plan": None,
               "meta": {"format": 1, "title": title, "repo_name": "", "model_label": str(view.get("model_id") or "")[:80],
                        "shared_at": time.time(), "app_version": "kryex-chat"}}
    images_dropped = 0
    raw = len(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    if raw > _SAFE_PAYLOAD_BYTES:
        payload["messages"], images_dropped = _strip_images(payload["messages"])
        raw = len(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    return {"payload": payload, "title": title[:120], "model_label": payload["meta"]["model_label"], "removed": counts,
            "images_dropped": images_dropped, "bytes": raw}


def http_error(e: HTTPException, fallback401: str = "Sign in to Kryex to share sessions."):
    d = e.detail
    if isinstance(d, str) and d:
        msg = d
    elif isinstance(d, dict) and d.get("message"):
        msg = str(d["message"])
    elif e.status_code == 401:
        msg = fallback401
    elif e.status_code == 404:
        msg = "Not found."
    else:
        msg = f"Kryex said {e.status_code}."
    code = e.status_code if e.status_code in (401, 403, 404, 410, 413, 422, 429) else 502
    return code, msg
