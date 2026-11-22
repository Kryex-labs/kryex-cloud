"""What a chat may use, server-side (no machine). Named like Kryex Code's own tools so an organization's rules
(app/tool_caps.py, app/brain.py) judge them the same way: web_research = network, the artifact tools and read_file =
reading / making things in the chat (never "running programs" or "changing files").

    web_research   search the web (query) or read one page (url)
    create_artifact / edit_artifact / read_artifact
                   documents, web pages, diagrams and CODE FILES the person can open, copy, download and share
    read_file      a file the person attached to this chat

Reading a link is SSRF-safe: http(s) only, ports 80/443, every address the name resolves to must be public, and the
connection goes to the address that was checked (pinned), so a name that changes its answer can't reach anything
internal (the cloud metadata server, private networks). Redirects are followed by hand, each hop checked again.
"""
from __future__ import annotations

import html
import ipaddress
import json
import os
import re
import socket
import uuid
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import certifi
import urllib3

from . import store as _store

READ_MAX_BYTES = 2_000_000
READ_MAX_CHARS = 20_000
ARTIFACT_MAX_CHARS = 400_000
SEARCH_DAILY = int(os.environ.get("KRYEX_CHAT_SEARCH_DAILY", "20") or 20)
ARTIFACT_KINDS = ("html", "markdown", "code", "svg", "mermaid", "text")

TOOL_DEFS = [
    {"type": "function", "function": {
        "name": "web_research",
        "description": ("Search the web, or read one web page. Give `query` to search (results: title, link, snippet), "
                        "or `url` to read that page's text. Use it for anything recent, specific or checkable, and cite "
                        "the links you used."),
        "parameters": {"type": "object", "properties": {
            "query": {"type": "string", "description": "What to search for."},
            "url": {"type": "string", "description": "A page to read (http or https)."},
        }}}},
    {"type": "function", "function": {
        "name": "create_artifact",
        "description": ("Make something the person can open, copy, download or share, shown as a card beside your "
                        "answer: a document (markdown), a web page or interactive demo (html), a diagram (svg or "
                        "mermaid), or a CODE FILE (kind code, with a filename and language). Use it for anything "
                        "longer than a short snippet that they'll want to keep or reuse; keep short code inline."),
        "parameters": {"type": "object", "properties": {
            "title": {"type": "string"},
            "kind": {"type": "string", "enum": list(ARTIFACT_KINDS)},
            "content": {"type": "string", "description": "The full content."},
            "filename": {"type": "string", "description": "For code / text: the file name, e.g. app.py"},
            "language": {"type": "string", "description": "For code: the language, e.g. python"},
        }, "required": ["title", "kind", "content"]}}},
    {"type": "function", "function": {
        "name": "edit_artifact",
        "description": ("Change an artifact you made in this chat (makes a new version). Either replace an exact "
                        "piece of text (old_text -> new_text, it must appear exactly once) or give the full new content."),
        "parameters": {"type": "object", "properties": {
            "id": {"type": "string"}, "old_text": {"type": "string"}, "new_text": {"type": "string"},
            "content": {"type": "string"},
        }, "required": ["id"]}}},
    {"type": "function", "function": {
        "name": "read_artifact",
        "description": "Read the current content of an artifact made in this chat.",
        "parameters": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}}},
    {"type": "function", "function": {
        "name": "read_file",
        "description": "Read a file the person attached to this chat (by its id from the attachment note).",
        "parameters": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}}},
]
TOOL_NAMES = {t["function"]["name"] for t in TOOL_DEFS}


class ToolError(Exception):
    pass


# ── reading a page ──────────────────────────────────────────────────────────────────────────────────────────────────
def _public_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved
                or a.is_unspecified or (a.version == 6 and a.ipv4_mapped and not _public_ip(str(a.ipv4_mapped))))


def _resolve_public(host: str, port: int) -> str:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise ToolError(f"couldn't find {host}")
    ips = sorted({i[4][0] for i in infos})
    if not ips or not all(_public_ip(ip) for ip in ips):
        raise ToolError("that address isn't on the public internet")
    return ips[0]


class _Text(HTMLParser):
    SKIP = {"script", "style", "noscript", "svg", "head", "nav", "footer", "form", "iframe"}
    BLOCK = {"p", "div", "br", "li", "h1", "h2", "h3", "h4", "h5", "h6", "tr", "section", "article", "pre", "blockquote"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out, self.skip, self.title, self._in_title = [], 0, "", False

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.skip += 1
        if tag == "title":
            self._in_title = True
        if tag in self.BLOCK:
            self.out.append("\n")

    def handle_endtag(self, tag):
        if tag in self.SKIP and self.skip:
            self.skip -= 1
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif not self.skip:
            self.out.append(data)


def page_text(raw: bytes, ctype: str) -> tuple[str, str]:
    charset = (re.search(r"charset=([\w-]+)", ctype or "") or [None, "utf-8"])[1]
    try:
        s = raw.decode(charset, errors="replace")
    except LookupError:
        s = raw.decode("utf-8", errors="replace")
    if "html" not in (ctype or "").lower() and not s.lstrip().lower().startswith(("<!doctype", "<html")):
        return "", s
    p = _Text()
    try:
        p.feed(s)
    except Exception:
        pass
    text = re.sub(r"[ \t\r\f\v]+", " ", "".join(p.out))
    text = re.sub(r"\n\s*\n+", "\n\n", text).strip()
    return html.unescape(p.title.strip()), text


def read_url(url: str) -> dict:
    url = str(url or "").strip()
    for _hop in range(4):
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ToolError("only http and https links can be read")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        if port not in (80, 443):
            raise ToolError("only links on the standard web ports can be read")
        host = parts.hostname
        ip = _resolve_public(host, port)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        headers = {"Host": host if port in (80, 443) else f"{host}:{port}", "User-Agent": "KryexChat/1.0 (+https://kryexlabs.com)",
                   "Accept": "text/html,text/plain,application/json;q=0.9,*/*;q=0.5"}
        if parts.scheme == "https":
            pool = urllib3.HTTPSConnectionPool(ip, port, server_hostname=host, assert_hostname=host,
                                               cert_reqs="CERT_REQUIRED", ca_certs=certifi.where(), retries=False,
                                               timeout=urllib3.Timeout(connect=6, read=12))
        else:
            pool = urllib3.HTTPConnectionPool(ip, port, retries=False, timeout=urllib3.Timeout(connect=6, read=12))
        try:
            r = pool.urlopen("GET", path, headers=headers, redirect=False, preload_content=False)
        except Exception as e:
            raise ToolError(f"couldn't open that page ({type(e).__name__})")
        try:
            if r.status in (301, 302, 303, 307, 308) and r.headers.get("Location"):
                url = urljoin(url, r.headers["Location"])
                continue
            if r.status != 200:
                raise ToolError(f"the page answered HTTP {r.status}")
            raw = r.read(READ_MAX_BYTES + 1, decode_content=True)
        finally:
            r.release_conn()
        if len(raw) > READ_MAX_BYTES:
            raw = raw[:READ_MAX_BYTES]
        title, text = page_text(raw, r.headers.get("Content-Type", ""))
        cut = len(text) > READ_MAX_CHARS
        return {"url": url, "title": title, "text": text[:READ_MAX_CHARS] + ("\n[…cut: the page is longer]" if cut else "")}
    raise ToolError("too many redirects")


# ── searching ───────────────────────────────────────────────────────────────────────────────────────────────────────
def _db():
    from ..main import db
    return db()


def search(uid: str, query: str) -> list:
    """The org's own search key when it has one (its own allowance), else Kryex's key with the daily allowance.
    A database connection is held only for the key lookup and the count, never during the search itself."""
    from .. import org_search as _os
    from fastapi import HTTPException
    query = str(query or "").strip()[:400]
    if not query:
        raise ToolError("a search needs a query")
    try:
        with _db() as con:
            org, provider, key = _os._caller_key(con, uid)
        try:
            out = _os.search_with(provider, key, query, max_results=6)
            _os._count(org, uid, True)
            return out
        except _os.UpstreamError as e:
            _os._count(org, uid, False)
            raise ToolError(str(e))
    except HTTPException:
        pass                                     # no org key (the free plan): Kryex's own key below
    provider = os.environ.get("KRYEX_CHAT_SEARCH_PROVIDER", "").strip()
    key = os.environ.get("KRYEX_CHAT_SEARCH_KEY", "").strip()
    if not provider or not key:
        raise ToolError("web search isn't set up yet; answer from what you know and say so")
    from . import index as _index
    with _db() as con:
        allowed = SEARCH_DAILY > 0 and _index.take_search(con, uid, SEARCH_DAILY)
    if not allowed:
        raise ToolError(f"today's {SEARCH_DAILY} web searches are used up; answer from what you know and say so")
    try:
        return _os.search_with(provider, key, query, max_results=6)
    except _os.UpstreamError as e:
        raise ToolError(str(e))


# ── artifacts ───────────────────────────────────────────────────────────────────────────────────────────────────────
def _art_meta(conv: dict, aid: str) -> dict:
    a = (conv.get("artifacts") or {}).get(str(aid or ""))
    if not a:
        raise ToolError("no artifact with that id in this chat")
    return a


def create_artifact(uid: str, conv: dict, args: dict) -> dict:
    kind = str(args.get("kind") or "markdown").lower()
    if kind not in ARTIFACT_KINDS:
        kind = "text"
    content = str(args.get("content") or "")
    if not content.strip():
        raise ToolError("an artifact needs content")
    if len(content) > ARTIFACT_MAX_CHARS:
        raise ToolError(f"too long ({len(content)} characters, the limit is {ARTIFACT_MAX_CHARS}); split it")
    aid = "a" + uuid.uuid4().hex[:16]
    meta = {"id": aid, "title": str(args.get("title") or "Untitled")[:200], "kind": kind,
            "filename": re.sub(r"[\\/:*?\"<>|]", "_", str(args.get("filename") or ""))[:120],
            "language": str(args.get("language") or "")[:40], "version": 1, "size": len(content)}
    _store.put_artifact(uid, aid, 1, content)
    conv.setdefault("artifacts", {})[aid] = meta
    return meta


def edit_artifact(uid: str, conv: dict, args: dict) -> dict:
    meta = _art_meta(conv, args.get("id"))
    cur = _store.get_artifact(uid, meta["id"], meta["version"]) or ""
    if args.get("content") is not None and str(args.get("content")).strip():
        new = str(args["content"])
    else:
        old, rep = str(args.get("old_text") or ""), str(args.get("new_text") or "")
        if not old:
            raise ToolError("give old_text and new_text, or the full content")
        n = cur.count(old)
        if n != 1:
            raise ToolError("old_text must appear exactly once" + (" (it doesn't appear)" if n == 0 else f" (it appears {n} times)"))
        new = cur.replace(old, rep)
    if len(new) > ARTIFACT_MAX_CHARS:
        raise ToolError("the new version is too long")
    meta["version"] += 1
    meta["size"] = len(new)
    _store.put_artifact(uid, meta["id"], meta["version"], new)
    return meta


def read_artifact(uid: str, conv: dict, args: dict) -> str:
    meta = _art_meta(conv, args.get("id"))
    return _store.get_artifact(uid, meta["id"], meta["version"]) or ""


def read_file(uid: str, conv: dict, args: dict) -> str:
    f = (conv.get("files") or {}).get(str(args.get("id") or ""))
    if not f:
        raise ToolError("no attached file with that id in this chat")
    raw = _store.get_file(uid, f["id"])
    if raw is None:
        raise ToolError("that file isn't available any more")
    if f.get("kind") == "image":
        return "[This is an image; it was shown to you with the message it came with.]"
    text = raw.decode("utf-8", errors="replace")
    return text[:200_000] + ("\n[…cut]" if len(text) > 200_000 else "")


def summary(name: str, args: dict) -> str:
    """One line for the person: what this step does."""
    a = args or {}
    if name == "web_research":
        return f"Reading {a.get('url')}" if a.get("url") else f"Searching: {str(a.get('query') or '')[:120]}"
    if name == "create_artifact":
        return f"Making {a.get('filename') or a.get('title') or 'an artifact'}"
    if name == "edit_artifact":
        return "Updating the artifact"
    if name in ("read_artifact", "read_file"):
        return "Reading"
    return name


def run(uid: str, conv: dict, name: str, args: dict) -> tuple[str, dict | None]:
    """-> (text for the model, an event for the person or None)."""
    if name == "web_research":
        if args.get("url"):
            page = read_url(args["url"])
            return (json.dumps({"url": page["url"], "title": page["title"], "text": page["text"]}, ensure_ascii=False),
                    {"type": "source", "url": page["url"], "title": page["title"]})
        res = search(uid, args.get("query"))
        return json.dumps({"results": res}, ensure_ascii=False), {"type": "sources", "results": res}
    if name == "create_artifact":
        m = create_artifact(uid, conv, args)
        return (f"Created artifact {m['id']} ({m['kind']}, '{m['title']}'). The person sees it as a card; don't paste "
                f"its content again in your answer."), {"type": "artifact", **m}
    if name == "edit_artifact":
        m = edit_artifact(uid, conv, args)
        return f"Updated artifact {m['id']} to version {m['version']}.", {"type": "artifact", **m}
    if name == "read_artifact":
        return read_artifact(uid, conv, args), None
    if name == "read_file":
        return read_file(uid, conv, args), None
    raise ToolError(f"{name} isn't available in Chat")
