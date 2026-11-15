"""Kryex's own MCP servers for Google: Gmail, Google Drive (with Docs, Sheets, Slides), Google Calendar, Contacts.

Google offers no hosted MCP server for its consumer/Workspace apps, so Kryex hosts these, one endpoint per connector:

    POST /mcp/google/gmail      POST /mcp/google/drive      POST /mcp/google/calendar      POST /mcp/google/contacts

They are ordinary personal connectors (app/connectors.py, migration 069): each person connects their own Google
account in Kryex Code > Settings > Connectors; connectors.py refreshes the token and sends it here as
`Authorization: Bearer <google access token>` on every call, after the org's policy, tool blocks and argument rules
have passed. This module is stateless: it never stores a token or any data, it only turns one MCP tool call into
Google API requests made with the caller's own token, so the person's Google permissions always apply.

Transport: MCP Streamable HTTP, JSON responses (initialize, notifications/*, ping, tools/list, tools/call). Only fixed
Google API hosts are ever called; every id from a caller is URL-encoded into a fixed path. A token Google rejects
answers HTTP 401 so connectors.py refreshes it once and retries; other Google failures come back as a readable tool
error (isError) the model and the person can act on.

Tool risk (op_class, used by Kryex's approvals and org rules): read = look things up; write = create or change the
person's own items; admin = reaches other people or is hard to undo (send email, share a file, trash, delete).
"""
from __future__ import annotations

import base64
import csv
import html
import io
import json
import re
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import getaddresses
from html.parser import HTMLParser
from urllib.parse import quote

import requests
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response

router = APIRouter()

PROTOCOL_VERSION = "2025-03-26"
SERVER_VERSION = "1.0.0"
TIMEOUT = 30
MAX_TEXT = 60_000          # characters of file / email text handed back in one call
MAX_LIST = 50

GMAIL = "https://gmail.googleapis.com/gmail/v1/users/me"
DRIVE = "https://www.googleapis.com/drive/v3"
DRIVE_UPLOAD = "https://www.googleapis.com/upload/drive/v3/files"
DOCS = "https://docs.googleapis.com/v1/documents"
SHEETS = "https://sheets.googleapis.com/v4/spreadsheets"
SLIDES = "https://slides.googleapis.com/v1/presentations"
CAL = "https://www.googleapis.com/calendar/v3"
PEOPLE = "https://people.googleapis.com/v1"

GDOC, GSHEET, GSLIDES, GFOLDER = ("application/vnd.google-apps.document", "application/vnd.google-apps.spreadsheet",
                                  "application/vnd.google-apps.presentation", "application/vnd.google-apps.folder")


class GoogleAuthError(Exception):
    """Google refused the token itself (expired / revoked): answered as HTTP 401 so it gets refreshed."""


class ToolError(Exception):
    """A failure the person or the model can act on: returned as an isError tool result."""


# ── Google HTTP ──────────────────────────────────────────────────────────────────────────────────────────────────
_PRODUCT_NAME = {"gmail": "Gmail", "drive": "Google Drive", "calendar": "Google Calendar", "contacts": "Google Contacts"}


def _explain(status: int, body: dict | str, product: str) -> str:
    err = body.get("error") if isinstance(body, dict) else None
    msg = (err.get("message") if isinstance(err, dict) else str(err or body or "")) or ""
    reasons = " ".join(str(e.get("reason", "")) for e in (err.get("errors") or [])) if isinstance(err, dict) else ""
    low = (msg + " " + reasons).lower()
    name = _PRODUCT_NAME.get(product, "Google")
    if status == 403 and ("insufficient" in low or "scope" in low):
        return (f"{name} didn't give Kryex permission for this. Reconnect {name} in Settings → Connectors and leave "
                f"every permission ticked on Google's screen.")
    if status == 403 and ("has not been used" in low or "disabled" in low or "accessnotconfigured" in low):
        return f"{name} isn't switched on for Kryex yet. This is on Kryex's side; the team has been told."
    if status == 403 and ("ratelimit" in low or "quota" in low or "userratelimit" in low):
        return f"{name} is asking Kryex to slow down. Try again in a minute."
    if status == 404:
        return f"{name} couldn't find that item (it may have been deleted, or it isn't shared with this account)."
    if status == 429:
        return f"{name} is asking Kryex to slow down. Try again in a minute."
    if status >= 500:
        return f"{name} had a problem on its side ({status}). Try again in a moment."
    return f"{name} answered {status}: {msg[:300] or 'request refused'}"


def _call(token: str, method: str, url: str, product: str, *, params=None, json_body=None, data=None,
          headers=None, raw: bool = False):
    h = {"Authorization": f"Bearer {token}", "Accept": "application/json", "User-Agent": "Kryex-MCP"}
    if headers:
        h.update(headers)
    for attempt in (0, 1):
        try:
            r = requests.request(method, url, params=params, json=json_body, data=data, headers=h, timeout=TIMEOUT)
        except requests.RequestException:
            if attempt:
                raise ToolError(f"Couldn't reach {_PRODUCT_NAME.get(product, 'Google')}. Try again in a moment.")
            time.sleep(0.6)
            continue
        if r.status_code in (429, 503) and attempt == 0:
            time.sleep(1.2)
            continue
        break
    if r.status_code == 401:
        raise GoogleAuthError("HTTP 401 unauthorized: Google rejected the access token")
    if r.status_code >= 400:
        try:
            body = r.json()
        except ValueError:
            body = r.text[:500]
        raise ToolError(_explain(r.status_code, body, product))
    if raw:
        return r
    if r.status_code == 204 or not r.content:
        return {}
    try:
        return r.json()
    except ValueError:
        return {"text": r.text}


def _clip(text: str, limit: int = MAX_TEXT) -> str:
    text = text or ""
    return text if len(text) <= limit else text[:limit] + f"\n\n[… cut at {limit} characters of {len(text)}]"


def _n(v, default: int, lo: int = 1, hi: int = MAX_LIST) -> int:
    try:
        return max(lo, min(int(v), hi))
    except (TypeError, ValueError):
        return default


def _req(args: dict, key: str) -> str:
    v = args.get(key)
    if v is None or (isinstance(v, str) and not v.strip()):
        raise ToolError(f"'{key}' is required.")
    return v.strip() if isinstance(v, str) else v


def _id(v: str) -> str:
    """A Google id / resource name from a caller, safe inside a fixed URL path."""
    v = str(v or "").strip()
    if not v or len(v) > 300:
        raise ToolError("That id doesn't look right.")
    return quote(v, safe="")


class _Text(HTMLParser):
    def __init__(self):
        super().__init__()
        self.out, self.skip = [], 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "head"):
            self.skip += 1
        if tag in ("br", "p", "div", "tr", "li", "h1", "h2", "h3", "h4", "table"):
            self.out.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head") and self.skip:
            self.skip -= 1

    def handle_data(self, d):
        if not self.skip:
            self.out.append(d)


def html_to_text(s: str) -> str:
    p = _Text()
    try:
        p.feed(s or "")
    except Exception:
        return re.sub(r"<[^>]+>", " ", s or "")
    return re.sub(r"\n\s*\n\s*\n+", "\n\n", html.unescape("".join(p.out))).strip()


# ── Gmail ────────────────────────────────────────────────────────────────────────────────────────────────────────
def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode((s or "") + "=" * (-len(s or "") % 4))


def _hdr(payload: dict, name: str) -> str:
    for h in payload.get("headers") or []:
        if h.get("name", "").lower() == name.lower():
            return h.get("value", "")
    return ""


def _body_text(payload: dict) -> str:
    plain, htm = [], []

    def walk(p):
        mt = p.get("mimeType", "")
        data = (p.get("body") or {}).get("data")
        if data and not p.get("filename"):
            txt = _b64d(data).decode("utf-8", "replace")
            (plain if mt == "text/plain" else htm if mt == "text/html" else plain).append(txt)
        for c in p.get("parts") or []:
            walk(c)
    walk(payload)
    return "\n".join(plain).strip() if plain else html_to_text("\n".join(htm))


def _attachments(payload: dict) -> list:
    out = []

    def walk(p):
        if p.get("filename"):
            out.append({"name": p["filename"], "type": p.get("mimeType", ""), "size": (p.get("body") or {}).get("size", 0)})
        for c in p.get("parts") or []:
            walk(c)
    walk(payload)
    return out


def _msg_summary(m: dict) -> dict:
    p = m.get("payload") or {}
    return {"id": m.get("id"), "thread_id": m.get("threadId"), "from": _hdr(p, "From"), "to": _hdr(p, "To"),
            "subject": _hdr(p, "Subject"), "date": _hdr(p, "Date"), "snippet": html.unescape(m.get("snippet", "")),
            "labels": m.get("labelIds", []), "unread": "UNREAD" in (m.get("labelIds") or [])}


def _msg_full(m: dict) -> dict:
    p = m.get("payload") or {}
    return {**_msg_summary(m), "cc": _hdr(p, "Cc"), "body": _clip(_body_text(p), 30_000),
            "attachments": _attachments(p)}


def _addresses(v) -> str:
    if isinstance(v, list):
        v = ", ".join(str(x) for x in v)
    v = str(v or "").strip()
    pairs = getaddresses([v])
    good = [a for _, a in pairs if re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", a or "")]
    if v and not good:
        raise ToolError(f"'{v[:80]}' isn't a valid email address.")
    return ", ".join(good)


def _build_raw(token: str, args: dict) -> tuple[str, str | None]:
    msg = EmailMessage()
    to = _addresses(args.get("to"))
    reply_id = str(args.get("reply_to_message_id") or "").strip()
    thread_id = None
    subject = str(args.get("subject") or "")
    if reply_id:
        orig = _call(token, "GET", f"{GMAIL}/messages/{_id(reply_id)}", "gmail",
                     params={"format": "metadata", "metadataHeaders": ["Message-ID", "References", "Subject", "From", "Reply-To"]})
        p = orig.get("payload") or {}
        thread_id = orig.get("threadId")
        mid = _hdr(p, "Message-ID")
        if mid:
            msg["In-Reply-To"] = mid
            msg["References"] = (_hdr(p, "References") + " " + mid).strip()
        if not subject:
            s = _hdr(p, "Subject")
            subject = s if s.lower().startswith("re:") else f"Re: {s}"
        if not to:
            to = _addresses(_hdr(p, "Reply-To") or _hdr(p, "From"))
    if not to:
        raise ToolError("Who should it go to? 'to' needs at least one email address.")
    msg["To"] = to
    cc, bcc = _addresses(args.get("cc")), _addresses(args.get("bcc"))
    if cc:
        msg["Cc"] = cc
    if bcc:
        msg["Bcc"] = bcc
    msg["Subject"] = subject
    body = str(args.get("body") or "")
    if args.get("html"):
        msg.set_content(html_to_text(body))
        msg.add_alternative(body, subtype="html")
    else:
        msg.set_content(body)
    return base64.urlsafe_b64encode(msg.as_bytes()).decode(), thread_id


def gmail_search(t, a):
    q = str(a.get("query") or "").strip()
    n = _n(a.get("max_results"), 15)
    lst = _call(t, "GET", f"{GMAIL}/messages", "gmail", params={"q": q, "maxResults": n,
                                                                 "includeSpamTrash": bool(a.get("include_spam_trash"))})
    out = []
    for ref in (lst.get("messages") or [])[:n]:
        m = _call(t, "GET", f"{GMAIL}/messages/{_id(ref['id'])}", "gmail",
                  params={"format": "metadata", "metadataHeaders": ["From", "To", "Subject", "Date"]})
        out.append(_msg_summary(m))
    return {"query": q, "count": len(out), "messages": out,
            "more": bool(lst.get("nextPageToken")), "hint": "" if out else "No emails matched. Gmail search syntax works, e.g. from:anna newer_than:7d has:attachment."}


def gmail_read_message(t, a):
    return _msg_full(_call(t, "GET", f"{GMAIL}/messages/{_id(_req(a, 'message_id'))}", "gmail", params={"format": "full"}))


def gmail_read_thread(t, a):
    th = _call(t, "GET", f"{GMAIL}/threads/{_id(_req(a, 'thread_id'))}", "gmail", params={"format": "full"})
    msgs = [_msg_full(m) for m in th.get("messages") or []]
    for m in msgs[:-3]:                 # keep the thread readable: full text for the latest three
        m["body"] = _clip(m["body"], 2_000)
    return {"thread_id": th.get("id"), "count": len(msgs), "messages": msgs}


def gmail_list_labels(t, a):
    labels = _call(t, "GET", f"{GMAIL}/labels", "gmail").get("labels") or []
    return {"labels": [{"id": l["id"], "name": l.get("name"), "type": l.get("type")} for l in labels]}


def gmail_create_draft(t, a):
    raw, thread = _build_raw(t, a)
    msg = {"raw": raw, **({"threadId": thread} if thread else {})}
    d = _call(t, "POST", f"{GMAIL}/drafts", "gmail", json_body={"message": msg})
    return {"draft_id": d.get("id"), "message_id": (d.get("message") or {}).get("id"),
            "note": "Saved as a draft in Gmail. Nothing was sent."}


def gmail_send(t, a):
    raw, thread = _build_raw(t, a)
    m = _call(t, "POST", f"{GMAIL}/messages/send", "gmail", json_body={"raw": raw, **({"threadId": thread} if thread else {})})
    return {"sent": True, "message_id": m.get("id"), "thread_id": m.get("threadId")}


def gmail_send_draft(t, a):
    m = _call(t, "POST", f"{GMAIL}/drafts/send", "gmail", json_body={"id": str(_req(a, "draft_id"))})
    return {"sent": True, "message_id": m.get("id"), "thread_id": m.get("threadId")}


def _label_ids(t, names) -> list:
    if not names:
        return []
    names = [names] if isinstance(names, str) else list(names)
    labels = _call(t, "GET", f"{GMAIL}/labels", "gmail").get("labels") or []
    by = {l.get("name", "").lower(): l["id"] for l in labels} | {l["id"].lower(): l["id"] for l in labels}
    out = []
    for n in names:
        lid = by.get(str(n).lower())
        if not lid:
            raise ToolError(f"There's no Gmail label called '{n}'. Use gmail_list_labels to see them.")
        out.append(lid)
    return out


def gmail_modify_labels(t, a):
    mid = _id(_req(a, "message_id"))
    add, remove = _label_ids(t, a.get("add_labels")), _label_ids(t, a.get("remove_labels"))
    if a.get("mark_read") is True:
        remove.append("UNREAD")
    if a.get("mark_read") is False:
        add.append("UNREAD")
    if a.get("archive"):
        remove.append("INBOX")
    if not add and not remove:
        raise ToolError("Nothing to change: give add_labels, remove_labels, mark_read or archive.")
    m = _call(t, "POST", f"{GMAIL}/messages/{mid}/modify", "gmail", json_body={"addLabelIds": add, "removeLabelIds": remove})
    return {"message_id": m.get("id"), "labels": m.get("labelIds", [])}


def gmail_trash(t, a):
    m = _call(t, "POST", f"{GMAIL}/messages/{_id(_req(a, 'message_id'))}/trash", "gmail")
    return {"trashed": True, "message_id": m.get("id"), "note": "Moved to Trash (Gmail empties it after 30 days)."}


# ── Drive, Docs, Sheets, Slides ──────────────────────────────────────────────────────────────────────────────────
_FILE_FIELDS = "id,name,mimeType,modifiedTime,createdTime,size,webViewLink,parents,owners(displayName,emailAddress),trashed,shared"
_KIND = {GDOC: "Google Doc", GSHEET: "Google Sheet", GSLIDES: "Google Slides", GFOLDER: "folder",
         "application/pdf": "PDF"}


def _file(f: dict) -> dict:
    return {"id": f.get("id"), "name": f.get("name"), "type": _KIND.get(f.get("mimeType", ""), f.get("mimeType", "")),
            "modified": f.get("modifiedTime"), "link": f.get("webViewLink"),
            "owner": ((f.get("owners") or [{}])[0]).get("emailAddress", ""), "size": f.get("size"),
            "parents": f.get("parents", [])}


def _drive_q(text: str, mime: str = "", folder: str = "") -> str:
    text = (text or "").strip()
    if re.search(r"\b(contains|=|!=|<|>|in parents|trashed)\b", text):
        q = text                                         # already Drive query syntax
    else:
        safe = text.replace("\\", "\\\\").replace("'", "\\'")
        q = f"(name contains '{safe}' or fullText contains '{safe}')" if safe else ""
    parts = [p for p in (q, "trashed = false" if "trashed" not in q else "") if p]
    m = {"doc": GDOC, "document": GDOC, "sheet": GSHEET, "spreadsheet": GSHEET, "slides": GSLIDES,
         "presentation": GSLIDES, "folder": GFOLDER, "pdf": "application/pdf"}.get((mime or "").lower(), mime)
    if m:
        parts.append(f"mimeType = '{m}'")
    if folder:
        parts.append(f"'{folder.replace(chr(39), '')}' in parents")
    return " and ".join(parts)


def drive_search(t, a):
    q = _drive_q(str(a.get("query") or ""), str(a.get("type") or ""), str(a.get("folder_id") or ""))
    r = _call(t, "GET", f"{DRIVE}/files", "drive", params={
        "q": q, "pageSize": _n(a.get("max_results"), 20), "fields": f"nextPageToken,files({_FILE_FIELDS})",
        "orderBy": "modifiedTime desc" if not a.get("query") else None, "supportsAllDrives": True,
        "includeItemsFromAllDrives": True, "corpora": "allDrives"})
    files = [_file(f) for f in r.get("files") or []]
    return {"count": len(files), "files": files, "more": bool(r.get("nextPageToken"))}


def drive_get_file(t, a):
    f = _call(t, "GET", f"{DRIVE}/files/{_id(_req(a, 'file_id'))}", "drive",
              params={"fields": _FILE_FIELDS, "supportsAllDrives": True})
    return _file(f)


def _sheet_text(t, sid: str, rng: str = "", max_rows: int = 500) -> dict:
    meta = _call(t, "GET", f"{SHEETS}/{_id(sid)}", "drive", params={"fields": "properties.title,sheets.properties"})
    tabs = [s["properties"]["title"] for s in meta.get("sheets") or []]
    ranges = [rng] if rng else [f"'{x}'" for x in tabs[:8]]
    vals = _call(t, "GET", f"{SHEETS}/{_id(sid)}/values:batchGet", "drive", params={"ranges": ranges})
    out = []
    for vr in vals.get("valueRanges") or []:
        rows = (vr.get("values") or [])[:max_rows]
        out.append({"range": vr.get("range"), "rows": rows, "row_count": len(vr.get("values") or [])})
    return {"title": (meta.get("properties") or {}).get("title"), "tabs": tabs, "data": out}


def drive_read_file(t, a):
    fid = _req(a, "file_id")
    f = _call(t, "GET", f"{DRIVE}/files/{_id(fid)}", "drive", params={"fields": _FILE_FIELDS, "supportsAllDrives": True})
    mt = f.get("mimeType", "")
    info = _file(f)
    if mt == GSHEET:
        return {**info, **_sheet_text(t, fid)}
    if mt in (GDOC, GSLIDES):
        r = _call(t, "GET", f"{DRIVE}/files/{_id(fid)}/export", "drive", params={"mimeType": "text/plain"}, raw=True)
        return {**info, "text": _clip(r.content.decode("utf-8", "replace"))}
    if mt.startswith("application/vnd.google-apps"):
        raise ToolError(f"Kryex can't read this kind of Google file ({info['type']}) yet. Open it here: {info['link']}")
    textual = mt.startswith("text/") or mt in ("application/json", "application/xml", "application/csv",
                                                "application/javascript", "application/x-yaml")
    size = int(f.get("size") or 0)
    if not textual:
        raise ToolError(f"'{f.get('name')}' is a {info['type'] or 'binary'} file; Kryex reads Google Docs, Sheets, "
                        f"Slides and text files here. Open it: {info['link']}")
    if size > 5_000_000:
        raise ToolError(f"'{f.get('name')}' is {size // 1_000_000} MB, too large to read in one go.")
    r = _call(t, "GET", f"{DRIVE}/files/{_id(fid)}", "drive", params={"alt": "media", "supportsAllDrives": True}, raw=True)
    return {**info, "text": _clip(r.content.decode("utf-8", "replace"))}


def _multipart(meta: dict, content: str, mime: str) -> tuple[bytes, str]:
    boundary = "kryex" + base64.urlsafe_b64encode(str(time.time()).encode()).decode().strip("=")
    body = (f"--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{json.dumps(meta)}\r\n"
            f"--{boundary}\r\nContent-Type: {mime}; charset=UTF-8\r\n\r\n").encode() + content.encode("utf-8") + \
           f"\r\n--{boundary}--".encode()
    return body, f"multipart/related; boundary={boundary}"


def drive_create_file(t, a):
    name = str(_req(a, "name"))
    content = str(a.get("content") or "")
    mime = str(a.get("mime_type") or "text/plain")
    meta = {"name": name, **({"parents": [str(a["folder_id"])]} if a.get("folder_id") else {})}
    body, ctype = _multipart(meta, content, mime)
    f = _call(t, "POST", DRIVE_UPLOAD, "drive", params={"uploadType": "multipart", "fields": _FILE_FIELDS,
                                                         "supportsAllDrives": True},
              data=body, headers={"Content-Type": ctype})
    return _file(f)


def drive_create_folder(t, a):
    meta = {"name": str(_req(a, "name")), "mimeType": GFOLDER,
            **({"parents": [str(a["parent_id"])]} if a.get("parent_id") else {})}
    return _file(_call(t, "POST", f"{DRIVE}/files", "drive", json_body=meta,
                       params={"fields": _FILE_FIELDS, "supportsAllDrives": True}))


def drive_update_file(t, a):
    fid = _id(_req(a, "file_id"))
    meta, params = {}, {"fields": _FILE_FIELDS, "supportsAllDrives": True}
    if a.get("name"):
        meta["name"] = str(a["name"])
    if a.get("move_to_folder_id"):
        cur = _call(t, "GET", f"{DRIVE}/files/{fid}", "drive", params={"fields": "parents", "supportsAllDrives": True})
        params["addParents"] = str(a["move_to_folder_id"])
        if cur.get("parents"):
            params["removeParents"] = ",".join(cur["parents"])
    if not meta and "addParents" not in params:
        raise ToolError("Nothing to change: give a new name or move_to_folder_id.")
    return _file(_call(t, "PATCH", f"{DRIVE}/files/{fid}", "drive", json_body=meta, params=params))


def drive_share(t, a):
    fid = _id(_req(a, "file_id"))
    role = str(a.get("role") or "reader")
    if role not in ("reader", "commenter", "writer"):
        raise ToolError("role must be reader, commenter or writer.")
    email = _addresses(_req(a, "email"))
    p = _call(t, "POST", f"{DRIVE}/files/{fid}/permissions", "drive",
              params={"sendNotificationEmail": bool(a.get("notify", True)), "supportsAllDrives": True,
                      **({"emailMessage": str(a["message"])[:1000]} if a.get("message") else {})},
              json_body={"type": "user", "role": role, "emailAddress": email.split(",")[0].strip()})
    return {"shared": True, "with": email, "role": role, "permission_id": p.get("id")}


def drive_trash(t, a):
    f = _call(t, "PATCH", f"{DRIVE}/files/{_id(_req(a, 'file_id'))}", "drive", json_body={"trashed": True},
              params={"fields": _FILE_FIELDS, "supportsAllDrives": True})
    return {"trashed": True, **_file(f), "note": "Moved to Drive's Trash; it can be restored for 30 days."}


def docs_create(t, a):
    d = _call(t, "POST", DOCS, "drive", json_body={"title": str(_req(a, "title"))})
    did = d.get("documentId")
    if a.get("content"):
        _call(t, "POST", f"{DOCS}/{_id(did)}:batchUpdate", "drive",
              json_body={"requests": [{"insertText": {"location": {"index": 1}, "text": str(a["content"])}}]})
    if a.get("folder_id"):
        drive_update_file(t, {"file_id": did, "move_to_folder_id": a["folder_id"]})
    return {"document_id": did, "title": d.get("title"), "link": f"https://docs.google.com/document/d/{did}/edit"}


def docs_append_text(t, a):
    did = _req(a, "document_id")
    doc = _call(t, "GET", f"{DOCS}/{_id(did)}", "drive", params={"fields": "body.content(endIndex)"})
    end = max(1, ((doc.get("body") or {}).get("content") or [{}])[-1].get("endIndex", 2) - 1)
    text = str(_req(a, "text"))
    _call(t, "POST", f"{DOCS}/{_id(did)}:batchUpdate", "drive",
          json_body={"requests": [{"insertText": {"location": {"index": end}, "text": ("\n" if end > 1 else "") + text}}]})
    return {"document_id": did, "appended_characters": len(text), "link": f"https://docs.google.com/document/d/{did}/edit"}


def docs_replace_text(t, a):
    did = _req(a, "document_id")
    r = _call(t, "POST", f"{DOCS}/{_id(did)}:batchUpdate", "drive", json_body={"requests": [{"replaceAllText": {
        "containsText": {"text": str(_req(a, "find")), "matchCase": bool(a.get("match_case", True))},
        "replaceText": str(a.get("replace") or "")}}]})
    n = ((r.get("replies") or [{}])[0].get("replaceAllText") or {}).get("occurrencesChanged", 0)
    return {"document_id": did, "replaced": n}


def _values(v) -> list:
    if isinstance(v, str):
        v = list(csv.reader(io.StringIO(v)))
    if not isinstance(v, list) or not all(isinstance(r, list) for r in v):
        raise ToolError("values must be a list of rows, e.g. [[\"Name\", \"Total\"], [\"Anna\", 12]].")
    return v


def sheets_read(t, a):
    return _sheet_text(t, _req(a, "spreadsheet_id"), str(a.get("range") or ""), _n(a.get("max_rows"), 500, 1, 5000))


def sheets_update(t, a):
    sid, rng = _req(a, "spreadsheet_id"), _req(a, "range")
    r = _call(t, "PUT", f"{SHEETS}/{_id(sid)}/values/{quote(rng, safe='')}", "drive",
              params={"valueInputOption": "USER_ENTERED"}, json_body={"values": _values(_req(a, "values"))})
    return {"updated_range": r.get("updatedRange"), "updated_cells": r.get("updatedCells", 0)}


def sheets_append(t, a):
    sid, rng = _req(a, "spreadsheet_id"), str(a.get("range") or "A1")
    r = _call(t, "POST", f"{SHEETS}/{_id(sid)}/values/{quote(rng, safe='')}:append", "drive",
              params={"valueInputOption": "USER_ENTERED", "insertDataOption": "INSERT_ROWS"},
              json_body={"values": _values(_req(a, "values"))})
    u = r.get("updates") or {}
    return {"updated_range": u.get("updatedRange"), "appended_rows": u.get("updatedRows", 0)}


def sheets_create(t, a):
    s = _call(t, "POST", SHEETS, "drive", json_body={"properties": {"title": str(_req(a, "title"))}})
    sid = s.get("spreadsheetId")
    if a.get("values"):
        sheets_update(t, {"spreadsheet_id": sid, "range": "A1", "values": a["values"]})
    if a.get("folder_id"):
        drive_update_file(t, {"file_id": sid, "move_to_folder_id": a["folder_id"]})
    return {"spreadsheet_id": sid, "link": s.get("spreadsheetUrl")}


def slides_create(t, a):
    p = _call(t, "POST", SLIDES, "drive", json_body={"title": str(_req(a, "title"))})
    pid = p.get("presentationId")
    slides = a.get("slides") or []
    if not isinstance(slides, list):
        raise ToolError("slides must be a list of {title, body}.")
    reqs = []
    for i, s in enumerate(slides[:50]):
        s = s if isinstance(s, dict) else {"title": str(s)}
        sid, tid, bid = f"kx_s{i}", f"kx_t{i}", f"kx_b{i}"
        reqs.append({"createSlide": {"objectId": sid, "slideLayoutReference": {"predefinedLayout": "TITLE_AND_BODY"},
                                     "placeholderIdMappings": [
                                         {"layoutPlaceholder": {"type": "TITLE"}, "objectId": tid},
                                         {"layoutPlaceholder": {"type": "BODY"}, "objectId": bid}]}})
        if s.get("title"):
            reqs.append({"insertText": {"objectId": tid, "text": str(s["title"])}})
        if s.get("body"):
            reqs.append({"insertText": {"objectId": bid, "text": str(s["body"])}})
    if reqs:
        _call(t, "POST", f"{SLIDES}/{_id(pid)}:batchUpdate", "drive", json_body={"requests": reqs})
    return {"presentation_id": pid, "slides_added": len(slides[:50]),
            "link": f"https://docs.google.com/presentation/d/{pid}/edit"}


# ── Calendar ─────────────────────────────────────────────────────────────────────────────────────────────────────
def _when(v, tz: str = "") -> dict:
    v = str(v or "").strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}$", v):
        return {"date": v}
    if not re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}", v):
        raise ToolError(f"'{v}' isn't a date/time. Use 2026-11-05T14:00:00 (with a time_zone) or 2026-11-05 for all day.")
    return {"dateTime": v, **({"timeZone": tz} if tz and not re.search(r"(Z|[+-]\d{2}:\d{2})$", v) else {})}


def _event(e: dict) -> dict:
    s, en = e.get("start") or {}, e.get("end") or {}
    return {"id": e.get("id"), "title": e.get("summary", "(no title)"), "start": s.get("dateTime") or s.get("date"),
            "end": en.get("dateTime") or en.get("date"), "time_zone": s.get("timeZone"), "location": e.get("location"),
            "description": _clip(e.get("description") or "", 2000),
            "attendees": [{"email": x.get("email"), "response": x.get("responseStatus")} for x in e.get("attendees") or []],
            "meet": e.get("hangoutLink"), "link": e.get("htmlLink"), "status": e.get("status"),
            "organizer": (e.get("organizer") or {}).get("email")}


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def calendar_list_calendars(t, a):
    r = _call(t, "GET", f"{CAL}/users/me/calendarList", "calendar")
    return {"calendars": [{"id": c["id"], "name": c.get("summaryOverride") or c.get("summary"),
                           "primary": bool(c.get("primary")), "access": c.get("accessRole"), "time_zone": c.get("timeZone")}
                          for c in r.get("items") or []]}


def calendar_list_events(t, a):
    cid = _id(a.get("calendar_id") or "primary")
    now = datetime.now(timezone.utc)
    params = {"singleEvents": True, "orderBy": "startTime", "maxResults": _n(a.get("max_results"), 25),
              "timeMin": a.get("time_min") or _iso(now), "timeMax": a.get("time_max") or _iso(now + timedelta(days=7))}
    if a.get("query"):
        params["q"] = str(a["query"])
    r = _call(t, "GET", f"{CAL}/calendars/{cid}/events", "calendar", params=params)
    return {"calendar_time_zone": r.get("timeZone"), "from": params["timeMin"], "to": params["timeMax"],
            "events": [_event(e) for e in r.get("items") or []]}


def calendar_get_event(t, a):
    return _event(_call(t, "GET", f"{CAL}/calendars/{_id(a.get('calendar_id') or 'primary')}/events/{_id(_req(a, 'event_id'))}", "calendar"))


def calendar_find_free_time(t, a):
    tmin, tmax = _req(a, "time_min"), _req(a, "time_max")
    dur = _n(a.get("duration_minutes"), 30, 5, 24 * 60)
    ids = a.get("calendar_ids") or ["primary"]
    ids = [ids] if isinstance(ids, str) else ids
    r = _call(t, "POST", f"{CAL}/freeBusy", "calendar", json_body={
        "timeMin": tmin, "timeMax": tmax, "items": [{"id": str(i)} for i in ids[:20]],
        **({"timeZone": a["time_zone"]} if a.get("time_zone") else {})})
    busy = []
    for cid, c in (r.get("calendars") or {}).items():
        for b in c.get("busy") or []:
            busy.append((b["start"], b["end"]))
    parse = lambda s: datetime.fromisoformat(s.replace("Z", "+00:00"))
    busy.sort(key=lambda x: parse(x[0]))
    free, cur, end = [], parse(r.get("timeMin") or tmin), parse(r.get("timeMax") or tmax)
    for s, e in busy:
        s, e = parse(s), parse(e)
        if s > cur and (s - cur) >= timedelta(minutes=dur):
            free.append({"start": _iso(cur), "end": _iso(s)})
        cur = max(cur, e)
    if end > cur and (end - cur) >= timedelta(minutes=dur):
        free.append({"start": _iso(cur), "end": _iso(end)})
    return {"duration_minutes": dur, "busy": [{"start": s, "end": e} for s, e in busy], "free": free[:40],
            "note": "Times are UTC (Z). Convert to the person's time zone when you tell them."}


def _event_body(a: dict, partial: bool = False) -> dict:
    tz = str(a.get("time_zone") or "")
    body = {}
    if not partial or a.get("title"):
        body["summary"] = str(a.get("title") or "") if partial else str(_req(a, "title"))
    for k_in, k_out in (("description", "description"), ("location", "location")):
        if a.get(k_in) is not None:
            body[k_out] = str(a[k_in])
    if not partial or a.get("start"):
        body["start"] = _when(a.get("start") if partial else _req(a, "start"), tz)
    if not partial or a.get("end"):
        body["end"] = _when(a.get("end") if partial else _req(a, "end"), tz)
    if a.get("attendees") is not None:
        att = a["attendees"] if isinstance(a["attendees"], list) else str(a["attendees"]).split(",")
        body["attendees"] = [{"email": e} for e in _addresses(att).split(", ") if e]
    if a.get("add_google_meet"):
        body["conferenceData"] = {"createRequest": {"requestId": f"kryex-{int(time.time() * 1000)}",
                                                    "conferenceSolutionKey": {"type": "hangoutsMeet"}}}
    return body


def calendar_create_event(t, a):
    cid = _id(a.get("calendar_id") or "primary")
    e = _call(t, "POST", f"{CAL}/calendars/{cid}/events", "calendar", json_body=_event_body(a),
              params={"sendUpdates": "all" if a.get("notify_attendees") else "none",
                      "conferenceDataVersion": 1 if a.get("add_google_meet") else 0})
    return {"created": True, **_event(e)}


def calendar_update_event(t, a):
    cid, eid = _id(a.get("calendar_id") or "primary"), _id(_req(a, "event_id"))
    body = _event_body(a, partial=True)
    if not body:
        raise ToolError("Nothing to change: give a new title, start, end, description, location or attendees.")
    e = _call(t, "PATCH", f"{CAL}/calendars/{cid}/events/{eid}", "calendar", json_body=body,
              params={"sendUpdates": "all" if a.get("notify_attendees") else "none",
                      "conferenceDataVersion": 1 if a.get("add_google_meet") else 0})
    return {"updated": True, **_event(e)}


def calendar_delete_event(t, a):
    cid, eid = _id(a.get("calendar_id") or "primary"), _id(_req(a, "event_id"))
    _call(t, "DELETE", f"{CAL}/calendars/{cid}/events/{eid}", "calendar",
          params={"sendUpdates": "all" if a.get("notify_attendees") else "none"})
    return {"deleted": True, "event_id": a.get("event_id")}


# ── Contacts ─────────────────────────────────────────────────────────────────────────────────────────────────────
_PERSON_FIELDS = "names,emailAddresses,phoneNumbers,organizations"


def _person(p: dict) -> dict:
    return {"name": ((p.get("names") or [{}])[0]).get("displayName", ""),
            "emails": [e.get("value") for e in p.get("emailAddresses") or []],
            "phones": [e.get("value") for e in p.get("phoneNumbers") or []],
            "organization": ((p.get("organizations") or [{}])[0]).get("name", ""), "resource": p.get("resourceName")}


def contacts_search(t, a):
    q = str(_req(a, "query"))
    _call(t, "GET", f"{PEOPLE}/people:searchContacts", "contacts", params={"query": "", "readMask": "names"})   # warm-up (Google asks for it)
    r = _call(t, "GET", f"{PEOPLE}/people:searchContacts", "contacts",
              params={"query": q, "readMask": _PERSON_FIELDS, "pageSize": _n(a.get("max_results"), 10, 1, 30)})
    people = [_person(x.get("person") or {}) for x in r.get("results") or []]
    return {"query": q, "count": len(people), "contacts": people}


def contacts_list(t, a):
    r = _call(t, "GET", f"{PEOPLE}/people/me/connections", "contacts",
              params={"personFields": _PERSON_FIELDS, "pageSize": _n(a.get("max_results"), 50, 1, 200), "sortOrder": "LAST_MODIFIED_DESCENDING"})
    return {"count": len(r.get("connections") or []), "contacts": [_person(p) for p in r.get("connections") or []],
            "total": r.get("totalPeople")}


# ── Tool definitions ─────────────────────────────────────────────────────────────────────────────────────────────
def _s(props: dict, required: list | None = None) -> dict:
    return {"type": "object", "properties": props, "required": required or [], "additionalProperties": False}


_STR = {"type": "string"}
_INT = {"type": "integer"}
_BOOL = {"type": "boolean"}
_ADDR = {"description": "One email address, several separated by commas, or a list.",
         "anyOf": [{"type": "string"}, {"type": "array", "items": {"type": "string"}}]}
_ROWS = {"type": "array", "items": {"type": "array", "items": {}}, "description": "Rows of cells, e.g. [[\"Name\",\"Total\"],[\"Anna\",12]]."}

TOOLS = {
    "gmail": [
        ("gmail_search", "read", "Search the person's Gmail with Gmail's own search syntax (from:, to:, subject:, newer_than:7d, is:unread, has:attachment, label:). Returns sender, subject, date and a snippet for each email.",
         _s({"query": {**_STR, "description": "Gmail search, e.g. 'from:anna invoice newer_than:30d'. Empty = latest emails."},
             "max_results": {**_INT, "description": "1-50, default 15."}, "include_spam_trash": _BOOL}), gmail_search),
        ("gmail_read_message", "read", "Read one email in full: headers, the text of the body and the list of attachments.",
         _s({"message_id": _STR}, ["message_id"]), gmail_read_message),
        ("gmail_read_thread", "read", "Read a whole conversation (thread), oldest first.", _s({"thread_id": _STR}, ["thread_id"]), gmail_read_thread),
        ("gmail_list_labels", "read", "List the person's Gmail labels (folders).", _s({}), gmail_list_labels),
        ("gmail_create_draft", "write", "Write an email and save it as a Gmail draft without sending it. Give reply_to_message_id to draft a reply in that conversation.",
         _s({"to": _ADDR, "subject": _STR, "body": {**_STR, "description": "Plain text (or HTML with html=true)."}, "cc": _ADDR, "bcc": _ADDR,
             "html": _BOOL, "reply_to_message_id": _STR}, ["body"]), gmail_create_draft),
        ("gmail_send", "admin", "Send an email from the person's Gmail. Prefer gmail_create_draft unless the person clearly asked to send. Give reply_to_message_id to reply in that conversation.",
         _s({"to": _ADDR, "subject": _STR, "body": _STR, "cc": _ADDR, "bcc": _ADDR, "html": _BOOL, "reply_to_message_id": _STR}, ["body"]), gmail_send),
        ("gmail_send_draft", "admin", "Send a draft that already exists in Gmail.", _s({"draft_id": _STR}, ["draft_id"]), gmail_send_draft),
        ("gmail_modify_labels", "write", "Organize an email: add or remove labels, mark it read or unread, or archive it (remove from Inbox).",
         _s({"message_id": _STR, "add_labels": {"type": "array", "items": _STR}, "remove_labels": {"type": "array", "items": _STR},
             "mark_read": _BOOL, "archive": _BOOL}, ["message_id"]), gmail_modify_labels),
        ("gmail_trash", "admin", "Move an email to Gmail's Trash (it can be restored for 30 days).", _s({"message_id": _STR}, ["message_id"]), gmail_trash),
    ],
    "drive": [
        ("drive_search", "read", "Find files in the person's Google Drive (including shared drives) by name or content. type narrows it: doc, sheet, slides, folder, pdf.",
         _s({"query": {**_STR, "description": "Words to look for, or a Drive query like \"name contains 'budget'\". Empty = recent files."},
             "type": _STR, "folder_id": _STR, "max_results": _INT}), drive_search),
        ("drive_get_file", "read", "Details of one Drive file: name, type, owner, last change, link.", _s({"file_id": _STR}, ["file_id"]), drive_get_file),
        ("drive_read_file", "read", "Read the content of a Google Doc, Sheet (every tab), Slides deck or text file in Drive.",
         _s({"file_id": _STR}, ["file_id"]), drive_read_file),
        ("drive_create_file", "write", "Create a plain file in Drive (text, Markdown, CSV, JSON...).",
         _s({"name": _STR, "content": _STR, "mime_type": {**_STR, "description": "Default text/plain."}, "folder_id": _STR}, ["name"]), drive_create_file),
        ("drive_create_folder", "write", "Create a folder in Drive.", _s({"name": _STR, "parent_id": _STR}, ["name"]), drive_create_folder),
        ("drive_update_file", "write", "Rename a Drive file or move it to another folder.",
         _s({"file_id": _STR, "name": _STR, "move_to_folder_id": _STR}, ["file_id"]), drive_update_file),
        ("drive_share", "admin", "Share a Drive file with someone by email (reader, commenter or writer). They get Google's email unless notify is false.",
         _s({"file_id": _STR, "email": _STR, "role": _STR, "notify": _BOOL, "message": _STR}, ["file_id", "email"]), drive_share),
        ("drive_trash", "admin", "Move a Drive file to Trash (restorable for 30 days).", _s({"file_id": _STR}, ["file_id"]), drive_trash),
        ("docs_create", "write", "Create a Google Doc, optionally with its first text.", _s({"title": _STR, "content": _STR, "folder_id": _STR}, ["title"]), docs_create),
        ("docs_append_text", "write", "Add text at the end of a Google Doc.", _s({"document_id": _STR, "text": _STR}, ["document_id", "text"]), docs_append_text),
        ("docs_replace_text", "write", "Replace every occurrence of some text in a Google Doc.",
         _s({"document_id": _STR, "find": _STR, "replace": _STR, "match_case": _BOOL}, ["document_id", "find"]), docs_replace_text),
        ("sheets_read", "read", "Read cells from a Google Sheet: a range like 'Sheet1!A1:D50', or every tab when range is empty.",
         _s({"spreadsheet_id": _STR, "range": _STR, "max_rows": _INT}, ["spreadsheet_id"]), sheets_read),
        ("sheets_update", "write", "Write cells in a Google Sheet starting at a range (formulas work).",
         _s({"spreadsheet_id": _STR, "range": _STR, "values": _ROWS}, ["spreadsheet_id", "range", "values"]), sheets_update),
        ("sheets_append", "write", "Add rows to the end of a table in a Google Sheet.",
         _s({"spreadsheet_id": _STR, "range": {**_STR, "description": "The table, e.g. 'Sheet1!A1'."}, "values": _ROWS}, ["spreadsheet_id", "values"]), sheets_append),
        ("sheets_create", "write", "Create a Google Sheet, optionally filled with rows.", _s({"title": _STR, "values": _ROWS, "folder_id": _STR}, ["title"]), sheets_create),
        ("slides_create", "write", "Create a Google Slides deck with title-and-body slides.",
         _s({"title": _STR, "slides": {"type": "array", "items": {"type": "object", "properties": {"title": _STR, "body": _STR}}}}, ["title"]), slides_create),
    ],
    "calendar": [
        ("calendar_list_calendars", "read", "List the calendars the person can see.", _s({}), calendar_list_calendars),
        ("calendar_list_events", "read", "List events in a time window (default: the next 7 days of the main calendar). Times are ISO 8601, e.g. 2026-11-05T00:00:00Z.",
         _s({"calendar_id": _STR, "time_min": _STR, "time_max": _STR, "query": _STR, "max_results": _INT}), calendar_list_events),
        ("calendar_get_event", "read", "Details of one event.", _s({"event_id": _STR, "calendar_id": _STR}, ["event_id"]), calendar_get_event),
        ("calendar_find_free_time", "read", "Find free slots of a given length between two times, across one or more calendars.",
         _s({"time_min": _STR, "time_max": _STR, "duration_minutes": _INT, "calendar_ids": {"type": "array", "items": _STR}, "time_zone": _STR},
            ["time_min", "time_max"]), calendar_find_free_time),
        ("calendar_create_event", "write", "Create a calendar event. start/end: 2026-11-05T14:00:00 with time_zone (e.g. Asia/Kolkata), or 2026-11-05 for all day. Invitations go out only when notify_attendees is true.",
         _s({"title": _STR, "start": _STR, "end": _STR, "time_zone": _STR, "description": _STR, "location": _STR, "attendees": _ADDR,
             "add_google_meet": _BOOL, "notify_attendees": _BOOL, "calendar_id": _STR}, ["title", "start", "end"]), calendar_create_event),
        ("calendar_update_event", "write", "Change an event's title, time, description, location or attendees.",
         _s({"event_id": _STR, "title": _STR, "start": _STR, "end": _STR, "time_zone": _STR, "description": _STR, "location": _STR,
             "attendees": _ADDR, "add_google_meet": _BOOL, "notify_attendees": _BOOL, "calendar_id": _STR}, ["event_id"]), calendar_update_event),
        ("calendar_delete_event", "admin", "Delete a calendar event.", _s({"event_id": _STR, "calendar_id": _STR, "notify_attendees": _BOOL}, ["event_id"]), calendar_delete_event),
    ],
    "contacts": [
        ("contacts_search", "read", "Find people in the person's Google Contacts by name, email or phone.", _s({"query": _STR, "max_results": _INT}, ["query"]), contacts_search),
        ("contacts_list", "read", "List the person's Google Contacts, most recently changed first.", _s({"max_results": _INT}), contacts_list),
    ],
}


def tool_list(product: str) -> list:
    """MCP tools/list entries for one connector."""
    out = []
    for name, op, desc, schema, _fn in TOOLS[product]:
        out.append({"name": name, "description": desc, "inputSchema": schema,
                    "annotations": {"readOnlyHint": op == "read", "destructiveHint": op == "admin",
                                    "openWorldHint": True}})
    return out


def catalog_tools(product: str) -> list:
    """The connector catalog's cached tool list (connectors.py format), with each tool's risk level."""
    return [{"name": n, "description": d, "schema": s, "op_class": op} for n, op, d, s, _f in TOOLS[product]]


# ── MCP endpoint ─────────────────────────────────────────────────────────────────────────────────────────────────
def _rpc(id_, result=None, error=None):
    return {"jsonrpc": "2.0", "id": id_, **({"error": error} if error else {"result": result})}


@router.post("/mcp/google/{product}")
async def google_mcp(product: str, request: Request):
    if product not in TOOLS:
        return JSONResponse({"error": "unknown connector"}, status_code=404)
    auth = request.headers.get("authorization") or ""
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    try:
        msg = await request.json()
    except Exception:
        return JSONResponse(_rpc(None, error={"code": -32700, "message": "Parse error"}), status_code=400)
    if isinstance(msg, list):
        return JSONResponse(_rpc(None, error={"code": -32600, "message": "Batches are not supported"}), status_code=400)
    method, id_, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
    if id_ is None:                                   # a notification: nothing to answer
        return Response(status_code=202)
    if not token:
        return JSONResponse(_rpc(id_, error={"code": -32001, "message": "Unauthorized: sign in with Google first"}),
                            status_code=401, headers={"WWW-Authenticate": "Bearer"})
    if method == "initialize":
        return JSONResponse(_rpc(id_, {"protocolVersion": params.get("protocolVersion") or PROTOCOL_VERSION,
                                       "capabilities": {"tools": {"listChanged": False}},
                                       "serverInfo": {"name": f"kryex-google-{product}", "version": SERVER_VERSION},
                                       "instructions": f"Kryex's {_PRODUCT_NAME[product]} tools, acting as the signed-in Google account."}))
    if method == "ping":
        return JSONResponse(_rpc(id_, {}))
    if method == "tools/list":
        return JSONResponse(_rpc(id_, {"tools": tool_list(product)}))
    if method != "tools/call":
        return JSONResponse(_rpc(id_, error={"code": -32601, "message": f"Method not found: {method}"}))
    name, args = params.get("name"), params.get("arguments") or {}
    fn = next((f for n, _o, _d, _s, f in TOOLS[product] if n == name), None)
    if not fn:
        return JSONResponse(_rpc(id_, error={"code": -32602, "message": f"Unknown tool: {name}"}))
    if not isinstance(args, dict):
        return JSONResponse(_rpc(id_, error={"code": -32602, "message": "arguments must be an object"}))
    try:
        from starlette.concurrency import run_in_threadpool
        result = await run_in_threadpool(fn, token, args)      # Google's API answers in seconds: never on the event loop
        text = json.dumps(result, ensure_ascii=False, default=str)
        return JSONResponse(_rpc(id_, {"content": [{"type": "text", "text": text}], "isError": False}))
    except GoogleAuthError as e:
        return JSONResponse(_rpc(id_, error={"code": -32001, "message": str(e)}), status_code=401,
                            headers={"WWW-Authenticate": "Bearer error=\"invalid_token\""})
    except ToolError as e:
        return JSONResponse(_rpc(id_, {"content": [{"type": "text", "text": str(e)}], "isError": True}))
    except Exception as e:                            # never leak internals; the person gets a clear message
        import logging
        logging.getLogger("kryex.google_mcp").warning("google %s/%s failed: %s", product, name, type(e).__name__)
        return JSONResponse(_rpc(id_, {"content": [{"type": "text", "text": f"Something went wrong running {name}. Try again."}],
                                       "isError": True}))


@router.get("/mcp/google/{product}")
def google_mcp_get(product: str):
    # Streamable HTTP lets a client open a server-to-client stream with GET; these servers never push, so: not here.
    return Response(status_code=405, headers={"Allow": "POST"})
