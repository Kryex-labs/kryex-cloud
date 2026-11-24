"""Where a chat's content lives: Cloud Storage in production, a folder on disk for tests and development.

Layout, per person (their folder is a hash of their user id, never the id or email itself):
    u/<hash>/c/<conversation id>.json                 the conversation (messages in Kryex Code's own format, meta)
    u/<hash>/k/<conversation id>/a/<art_id>/meta.json an artifact's versions (artifacts.py, like Kryex Code's)
    u/<hash>/k/<conversation id>/a/<art_id>/v<n>.html each version of it
    u/<hash>/k/<conversation id>/f/<file id>          a file or image the person attached (bytes)
    u/<hash>/k/<conversation id>/w/<key>              a file the reply wrote (write_file)
Everything a chat made or was given is under its own k/<conversation id>/, so deleting a chat deletes all of it.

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
        # A temp name of its own (two saves of one chat at once never share one), and a short retry: on Windows the
        # rename fails while a reader still has the file open (local runs and tests; production uses Cloud Storage).
        tmp = p.with_suffix(p.suffix + f".{os.getpid()}.{threading.get_ident()}.tmp")
        tmp.write_bytes(data)
        for attempt in range(20):
            try:
                os.replace(tmp, p)
                return
            except PermissionError:
                if attempt == 19:
                    tmp.unlink(missing_ok=True)
                    raise
                time.sleep(0.05)

    def list_prefix(self, prefix: str) -> list:
        base = self._p(prefix)
        if not base.is_dir():
            return []
        root = self.root.resolve()
        return sorted(str(f.resolve().relative_to(root)).replace("\\", "/") for f in base.rglob("*")
                      if f.is_file() and not f.name.endswith(".tmp"))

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

    def list_prefix(self, prefix: str) -> list:
        out, token = [], ""
        while True:
            q = f"{self.API}/storage/v1/b/{self.bucket}/o?prefix={quote(prefix, safe='')}&fields=items(name),nextPageToken"
            if token:
                q += f"&pageToken={quote(token, safe='')}"
            r = requests.get(q, headers=self._h(), timeout=30)
            r.raise_for_status()
            j = r.json()
            out += [it["name"] for it in j.get("items") or []]
            token = j.get("nextPageToken") or ""
            if not token:
                return sorted(out)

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


# ── conversations and what belongs to them ─────────────────────────────────────────────────────────────────────────
def _conv_path(uid: str, cid: str) -> str:
    return f"{user_folder(uid)}/c/{cid}.json"


def kpath(uid: str, cid: str, rel: str) -> str:
    """An object that belongs to one conversation (its artifacts, attached files, written files)."""
    return f"{user_folder(uid)}/k/{cid}/{rel}"


def load_conv(uid: str, cid: str) -> dict:
    raw = backend().get(_conv_path(uid, cid))
    if not raw:
        return {"v": 2, "id": cid, "messages": [], "turn_meta": [], "attachments": [], "files": {}, "written": {}}
    d = json.loads(raw.decode("utf-8"))
    for k, v in (("messages", []), ("turn_meta", []), ("attachments", []), ("files", {}), ("written", {})):
        d.setdefault(k, v)
    return d


def save_conv(uid: str, cid: str, conv: dict) -> None:
    backend().put(_conv_path(uid, cid), json.dumps(conv, ensure_ascii=False).encode("utf-8"), "application/json")


def put_obj(uid: str, cid: str, rel: str, data: bytes, mime: str = "application/octet-stream") -> None:
    backend().put(kpath(uid, cid, rel), data, mime or "application/octet-stream")


def get_obj(uid: str, cid: str, rel: str) -> bytes | None:
    return backend().get(kpath(uid, cid, rel))


def list_objs(uid: str, cid: str, rel_prefix: str) -> list:
    """Paths relative to the conversation's own folder."""
    base = kpath(uid, cid, "")
    return [p[len(base):] for p in backend().list_prefix(kpath(uid, cid, rel_prefix)) if p.startswith(base)]


def copy_conv_objs(uid: str, src: str, dst: str, rel_prefix: str = "") -> int:
    """A fork keeps what the original chat made (artifacts, files) as its own copies."""
    n = 0
    for rel in list_objs(uid, src, rel_prefix):
        raw = get_obj(uid, src, rel)
        if raw is not None:
            put_obj(uid, dst, rel, raw)
            n += 1
    return n


def delete_conv(uid: str, cid: str) -> None:
    """A deleted chat goes with everything it made and everything attached to it."""
    b = backend()
    b.delete_prefix(f"{user_folder(uid)}/k/{cid}/")
    b.delete_prefix(_conv_path(uid, cid))
