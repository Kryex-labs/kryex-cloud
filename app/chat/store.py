"""Where a chat's content lives: Cloud Storage in production, a folder on disk for tests and development.

Layout, per person (their folder is a hash of their user id, never the id or email itself):
    u/<hash>/c/<conversation id>.json     the conversation (messages, its artifacts' and files' metadata)
    u/<hash>/a/<artifact id>/v<n>          each version of an artifact (text)
    u/<hash>/f/<file id>                   a file the person attached (bytes)

KRYEX_CHAT_STORE:
    gcs:<bucket>      Cloud Storage, through its JSON API with the service's own identity (Cloud Run's metadata
                      server token) -- no extra library. Encrypted at rest by Google.
    local:<folder>    a folder (tests, development). The default is a temporary folder.
Nothing here is ever logged with its content.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import quote

import requests

MAX_OBJECT = 25 * 1024 * 1024          # one stored object (a file the person attaches is capped lower in api.py)


def user_folder(user_id: str) -> str:
    return "u/" + hashlib.sha256(f"kryex-chat:{user_id}".encode()).hexdigest()[:32]


class LocalBackend:
    def __init__(self, root: str):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _p(self, path: str) -> Path:
        p = (self.root / path).resolve()
        if self.root.resolve() not in p.parents and p != self.root.resolve():
            raise ValueError("bad path")
        return p

    def get(self, path: str) -> bytes | None:
        p = self._p(path)
        return p.read_bytes() if p.is_file() else None

    def put(self, path: str, data: bytes, content_type: str = "application/octet-stream") -> None:
        if len(data) > MAX_OBJECT:
            raise ValueError("too big")
        p = self._p(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, p)

    def delete_prefix(self, prefix: str) -> int:
        n = 0
        base = self._p(prefix)
        if base.is_file():
            base.unlink()
            return 1
        if base.is_dir():
            for f in sorted(base.rglob("*"), reverse=True):
                if f.is_file():
                    f.unlink(); n += 1
                elif f.is_dir():
                    try: f.rmdir()
                    except OSError: pass
            try: base.rmdir()
            except OSError: pass
        return n


class GCSBackend:
    API = "https://storage.googleapis.com"
    META = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"

    def __init__(self, bucket: str):
        self.bucket = bucket
        self._tok = ("", 0.0)
        self._lock = threading.Lock()

    def _token(self) -> str:
        with self._lock:
            tok, exp = self._tok
            if tok and time.time() < exp - 60:
                return tok
            r = requests.get(self.META, headers={"Metadata-Flavor": "Google"}, timeout=5)
            r.raise_for_status()
            j = r.json()
            self._tok = (j["access_token"], time.time() + float(j.get("expires_in") or 300))
            return self._tok[0]

    def _h(self) -> dict:
        return {"Authorization": f"Bearer {self._token()}"}

    def get(self, path: str) -> bytes | None:
        r = requests.get(f"{self.API}/storage/v1/b/{self.bucket}/o/{quote(path, safe='')}?alt=media",
                         headers=self._h(), timeout=30)
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.content

    def put(self, path: str, data: bytes, content_type: str = "application/octet-stream") -> None:
        if len(data) > MAX_OBJECT:
            raise ValueError("too big")
        r = requests.post(f"{self.API}/upload/storage/v1/b/{self.bucket}/o?uploadType=media&name={quote(path, safe='')}",
                          headers={**self._h(), "Content-Type": content_type}, data=data, timeout=60)
        r.raise_for_status()

    def delete_prefix(self, prefix: str) -> int:
        n, token = 0, ""
        while True:
            q = f"{self.API}/storage/v1/b/{self.bucket}/o?prefix={quote(prefix, safe='')}&fields=items(name),nextPageToken"
            if token:
                q += f"&pageToken={quote(token, safe='')}"
            r = requests.get(q, headers=self._h(), timeout=30)
            r.raise_for_status()
            j = r.json()
            for it in j.get("items") or []:
                d = requests.delete(f"{self.API}/storage/v1/b/{self.bucket}/o/{quote(it['name'], safe='')}",
                                    headers=self._h(), timeout=30)
                if d.status_code in (200, 204, 404):
                    n += 1
            token = j.get("nextPageToken") or ""
            if not token:
                return n


_BACKEND = None
_BLOCK = threading.Lock()


def backend():
    global _BACKEND
    with _BLOCK:
        if _BACKEND is None:
            spec = os.environ.get("KRYEX_CHAT_STORE", "").strip()
            if spec.startswith("gcs:") and spec[4:]:
                _BACKEND = GCSBackend(spec[4:])
            elif spec.startswith("local:") and spec[6:]:
                _BACKEND = LocalBackend(spec[6:])
            else:
                _BACKEND = LocalBackend(os.path.join(tempfile.gettempdir(), "kryex-chat-store"))
        return _BACKEND


def set_backend(b) -> None:          # tests
    global _BACKEND
    with _BLOCK:
        _BACKEND = b


# ── conversations, artifacts, files ─────────────────────────────────────────────────────────────────────────────────
def _conv_path(uid: str, cid: str) -> str:
    return f"{user_folder(uid)}/c/{cid}.json"


def load_conv(uid: str, cid: str) -> dict:
    raw = backend().get(_conv_path(uid, cid))
    if not raw:
        return {"v": 1, "id": cid, "messages": [], "artifacts": {}, "files": {}}
    d = json.loads(raw.decode("utf-8"))
    d.setdefault("messages", []); d.setdefault("artifacts", {}); d.setdefault("files", {})
    return d


def save_conv(uid: str, cid: str, conv: dict) -> None:
    backend().put(_conv_path(uid, cid), json.dumps(conv, ensure_ascii=False).encode("utf-8"), "application/json")


def put_artifact(uid: str, aid: str, version: int, text: str) -> None:
    backend().put(f"{user_folder(uid)}/a/{aid}/v{int(version)}", text.encode("utf-8"), "text/plain; charset=utf-8")


def get_artifact(uid: str, aid: str, version: int) -> str | None:
    raw = backend().get(f"{user_folder(uid)}/a/{aid}/v{int(version)}")
    return raw.decode("utf-8") if raw is not None else None


def put_file(uid: str, fid: str, data: bytes, mime: str) -> None:
    backend().put(f"{user_folder(uid)}/f/{fid}", data, mime or "application/octet-stream")


def get_file(uid: str, fid: str) -> bytes | None:
    return backend().get(f"{user_folder(uid)}/f/{fid}")


def delete_conv(uid: str, conv: dict) -> None:
    """A deleted chat goes with everything it made and everything attached to it."""
    b = backend()
    for aid in (conv.get("artifacts") or {}):
        b.delete_prefix(f"{user_folder(uid)}/a/{aid}/")
    for fid in (conv.get("files") or {}):
        b.delete_prefix(f"{user_folder(uid)}/f/{fid}")
    b.delete_prefix(_conv_path(uid, conv.get("id") or ""))
