"""A chat's artifacts, in the cloud -- the same artifacts Kryex Code makes (app/backend/artifacts_store.py on the
desktop), so its Artifacts pane, cards, versions and history replay work unchanged for a cloud chat.

An artifact is a live HTML page (a report, a dashboard, a one-page tool) built with the artifact kit. Each one
belongs to a conversation and keeps every version. Stored with the conversation (store.py):

    k/<conversation id>/a/<artifact id>/meta.json   {"id", "title", "created", "updated", "versions": [{"n", "ts", "chars", "note", "tool_id"}]}
    k/<conversation id>/a/<artifact id>/v<n>.html

Ids, limits, messages and return shapes are the desktop's, word for word where the model reads them.
"""
from __future__ import annotations

import json
import re
import time
import uuid

from . import store as _store

MAX_ARTIFACT_CHARS = 400_000
MAX_TITLE_CHARS = 120
_ID_RE = re.compile(r"^art_[0-9a-f]{8}$")


def valid_id(artifact_id: str) -> bool:
    return bool(_ID_RE.match(str(artifact_id or "")))


def _meta_rel(aid: str) -> str:
    if not valid_id(aid):
        raise ValueError(f"not an artifact id: {aid!r}")
    return f"a/{aid}/meta.json"


def _read_meta(uid: str, cid: str, aid: str) -> dict | None:
    raw = _store.get_obj(uid, cid, _meta_rel(aid))
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return None


def _write_meta(uid: str, cid: str, meta: dict) -> None:
    _store.put_obj(uid, cid, _meta_rel(meta["id"]), json.dumps(meta, ensure_ascii=False).encode("utf-8"), "application/json")


def save(uid: str, cid: str, title: str, html: str, artifact_id: str | None = None, note: str = "",
         tool_id: str = "") -> dict:
    """Create an artifact, or add a new version when artifact_id is given -> {"id", "title", "version", "versions"}.
    Raises ValueError with a message meant for the model."""
    title = (title or "").strip()[:MAX_TITLE_CHARS]
    if not isinstance(html, str) or not html.strip():
        raise ValueError("html is empty")
    if len(html) > MAX_ARTIFACT_CHARS:
        raise ValueError(f"html is {len(html)} chars; the limit is {MAX_ARTIFACT_CHARS}")
    if artifact_id:
        meta = _read_meta(uid, cid, artifact_id)
        if not meta:
            raise ValueError(f"no artifact {artifact_id} in this conversation")
        if title:
            meta["title"] = title
    else:
        if not title:
            raise ValueError("title is required for a new artifact")
        artifact_id = "art_" + uuid.uuid4().hex[:8]
        now = time.time()
        meta = {"id": artifact_id, "title": title, "created": now, "updated": now, "versions": []}
    n = (meta["versions"][-1]["n"] + 1) if meta.get("versions") else 1
    _store.put_obj(uid, cid, f"a/{artifact_id}/v{n}.html", html.encode("utf-8"), "text/html; charset=utf-8")
    now = time.time()
    meta.setdefault("versions", []).append({"n": n, "ts": now, "chars": len(html), "note": (note or "")[:200],
                                             "tool_id": (tool_id or "")[:80]})
    meta["updated"] = now
    _write_meta(uid, cid, meta)
    return {"id": artifact_id, "title": meta["title"], "version": n, "versions": len(meta["versions"])}


def restore(uid: str, cid: str, artifact_id: str, title: str, versions: list) -> bool:
    """A chat copied from a computer keeps its artifacts under their own ids (the cards in its messages name them):
    every version, oldest first. False (nothing written) for a bad id, an id already here or no usable version."""
    if not valid_id(artifact_id) or _read_meta(uid, cid, artifact_id):
        return False
    good = [h for h in versions if isinstance(h, str) and h.strip() and len(h) <= MAX_ARTIFACT_CHARS][:50]
    if not good:
        return False
    now = time.time()
    meta = {"id": artifact_id, "title": (str(title or "").strip() or "Artifact")[:MAX_TITLE_CHARS], "created": now,
            "updated": now, "versions": []}
    for n, h in enumerate(good, 1):
        _store.put_obj(uid, cid, f"a/{artifact_id}/v{n}.html", h.encode("utf-8"), "text/html; charset=utf-8")
        meta["versions"].append({"n": n, "ts": now, "chars": len(h), "note": "", "tool_id": ""})
    _write_meta(uid, cid, meta)
    return True


def read(uid: str, cid: str, artifact_id: str, version: int | None = None) -> dict:
    """{"id", "title", "version", "versions", "html"}; raises ValueError."""
    meta = _read_meta(uid, cid, artifact_id)
    if not meta or not meta.get("versions"):
        raise ValueError(f"no artifact {artifact_id} in this conversation")
    n = int(version) if version else meta["versions"][-1]["n"]
    raw = _store.get_obj(uid, cid, f"a/{artifact_id}/v{n}.html")
    if raw is None:
        raise ValueError(f"{artifact_id} has no version {n}")
    return {"id": artifact_id, "title": meta.get("title", ""), "version": n, "versions": len(meta["versions"]),
            "html": raw.decode("utf-8")}


def edit(uid: str, cid: str, artifact_id: str, old_str: str, new_str: str, title: str = "", tool_id: str = "") -> dict:
    """Replace exactly one occurrence of old_str in the latest version, saved as a new version."""
    cur = read(uid, cid, artifact_id)
    html = cur["html"]
    if not old_str:
        raise ValueError("old_str is empty")
    count = html.count(old_str)
    if count == 0:
        raise ValueError("old_str was not found in the latest version — call read_artifact "
                         "and copy the exact text, including spaces and line breaks")
    if count > 1:
        raise ValueError(f"old_str matches {count} places — include more surrounding text "
                         "so it matches exactly one")
    return save(uid, cid, title, html.replace(old_str, new_str, 1), artifact_id, note="edit", tool_id=tool_id)


def list_for_conv(uid: str, cid: str) -> list[dict]:
    out = []
    for rel in _store.list_objs(uid, cid, "a/"):
        parts = rel.split("/")
        if len(parts) != 3 or parts[2] != "meta.json" or not valid_id(parts[1]):
            continue
        meta = _read_meta(uid, cid, parts[1])
        if meta and meta.get("versions"):
            out.append({"id": meta["id"], "title": meta.get("title", ""), "version": meta["versions"][-1]["n"],
                        "versions": len(meta["versions"]), "updated": meta.get("updated", 0),
                        "tools": {v.get("tool_id"): v["n"] for v in meta["versions"] if v.get("tool_id")}})
    out.sort(key=lambda a: a["updated"])
    return out


def summary(uid: str, cid: str, limit: int = 12) -> str:
    """One line per artifact for the note the model sees (titles and ids, never the HTML)."""
    arts = list_for_conv(uid, cid)
    if not arts:
        return ""
    shown = arts[-limit:]
    lines = [f"- {a['id']} \"{a['title']}\" (v{a['version']})" for a in shown]
    more = f"\n- …and {len(arts) - len(shown)} older" if len(arts) > len(shown) else ""
    return ("Artifacts in this conversation (call read_artifact for the current HTML "
            "before editing one):\n" + "\n".join(lines) + more)
