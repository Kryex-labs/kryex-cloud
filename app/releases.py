"""The newest published Kryex Code desktop release, for pushing to running apps.

The app used to find a new version only by asking GitHub itself, 30 s after launch and then every 6 hours, so an app
left open could go most of a day without hearing about a release. Now the server knows and tells every signed-in app
over the live stream it already holds (/v1/manifest/stream, see gateway.py): within a few minutes of a release.

One GitHub request per server instance every few minutes at most (cached, conditional with ETag: a 304 doesn't count
against GitHub's limit). Never raises: no answer just means no push, and the app's own slow check still works.
"""
import json
import logging
import os
import threading
import time
import urllib.error
import urllib.request

log = logging.getLogger("kryex.releases")

REPO = os.environ.get("KRYEX_RELEASES_REPO", "Kryex-labs/kryex-code-releases")
TTL_S = 180
_lock = threading.Lock()
_cache = {"at": 0.0, "etag": "", "value": None}


def _fetch(etag: str):
    req = urllib.request.Request(f"https://api.github.com/repos/{REPO}/releases/latest",
                                 headers={"Accept": "application/vnd.github+json", "User-Agent": "kryex-cloud"})
    if etag:
        req.add_header("If-None-Match", etag)
    token = os.environ.get("GITHUB_TOKEN", "")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            return r.status, r.headers.get("ETag", ""), json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, "", None


def latest_desktop() -> dict | None:
    """{"version": "0.2.35", "url": <release page>, "published_at": ...} or None when unknown."""
    now = time.time()
    with _lock:
        if now - _cache["at"] < TTL_S:
            return _cache["value"]
        etag = _cache["etag"]
        _cache["at"] = now                       # one caller fetches; the others keep the last answer meanwhile
    try:
        status, new_etag, body = _fetch(etag)
        if status == 304:
            return _cache["value"]
        if status == 200 and isinstance(body, dict) and body.get("tag_name") and not body.get("draft") \
                and not body.get("prerelease"):
            value = {"version": str(body["tag_name"]).lstrip("v"), "url": body.get("html_url") or "",
                     "published_at": body.get("published_at") or ""}
            with _lock:
                _cache.update(value=value, etag=new_etag)
            return value
        log.info("latest release lookup: GitHub answered %s", status)
    except Exception as e:
        log.info("latest release lookup failed: %s", e)
    return _cache["value"]
