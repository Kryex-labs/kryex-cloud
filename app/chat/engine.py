"""One chat turn, server-side: the person's message -> the model -> the tools it asks for -> the model ... -> its answer.

Every model step goes through the gateway's own `_chat_completions(request, body, user)` -- the same function a
`POST /v1/chat/completions` runs -- so model access, the free plan's rules (IP blocks, pacing, budget), quotas,
the organization's rules (app/brain.py, tool calls checked before they're used), effort levels and the Claude ->
free-model fallback all apply exactly as they do for Kryex Code. Nothing is re-implemented or bypassed here.

The caller gets server-sent events (one JSON object per `data:` line):
    {"type": "start", "message_id"}                      the person's message is saved
    {"type": "text", "text"}                            a piece of the answer
    {"type": "tool", "id", "name", "summary", "status": "running" | "done" | "error", "error"?}
    {"type": "artifact", "id", "title", "kind", "filename", "language", "version", "size"}
    {"type": "sources", "results"} / {"type": "source", "url", "title"}
    {"type": "notice", "text"}                          e.g. another model answered (Claude couldn't)
    {"type": "error", "code", "message", ...}
    {"type": "title", "title"}                          the chat got its name (first turn)
    {"type": "done", "message_id", "stopped"?}
One turn per chat at a time, across every instance (index.take_lease); Stop is seen by any instance.
No limit on steps: a turn ends when the model answers, the person stops it, or the SAME tool calls repeat (runaway).
"""
from __future__ import annotations

import base64
import json
import logging
import time
import uuid

from fastapi import HTTPException
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from . import index as _index
from . import ownkey as _ownkey
from . import store as _store
from . import tools as _tools

log = logging.getLogger("kryex.chat")

SYSTEM = (
    "You are Kryex, a helpful, honest assistant made by Kryex Labs, talking with a person in Kryex Chat.\n"
    "- Answer clearly and directly. Use markdown when it helps (headings, lists, tables, code blocks).\n"
    "- For anything recent, specific or checkable, use web_research (search, or read a link the person gives) and "
    "cite the links you used. Never invent sources.\n"
    "- When you write something the person will want to keep or reuse -- a document, a web page or demo, a diagram, or "
    "a code file longer than a short snippet -- make it an artifact (create_artifact; kind code with a filename for "
    "code files) and refer to it, instead of pasting it all into the answer. Edit it with edit_artifact when asked.\n"
    "- Files the person attaches are described in their message; read text ones with read_file when needed.\n"
    "- You can't run code, open a terminal or browse interactively here. If the person needs that, suggest Kryex "
    "Code (the Code tab), which works in a real project folder.\n"
)
_LANG = {"en-US": ""}


def _ev(d: dict) -> bytes:
    return ("data: " + json.dumps(d, ensure_ascii=False) + "\n\n").encode("utf-8")


def _with_db(fn):
    from ..main import db
    with db() as con:
        return fn(con)


def _wire(uid: str, conv: dict) -> list:
    """The stored messages as the model receives them (attached images / PDFs expanded from storage)."""
    out = []
    files = conv.get("files") or {}
    for m in conv.get("messages") or []:
        role = m.get("role")
        if role == "user":
            parts = [{"type": "text", "text": m.get("content") or ""}] if (m.get("content") or "") else []
            for fid in m.get("attachments") or []:
                f = files.get(fid)
                if not f:
                    continue
                if f.get("kind") in ("image", "pdf"):
                    raw = _store.get_file(uid, fid)
                    if raw is None:
                        parts.append({"type": "text", "text": f"[attached {f['name']}: no longer available]"})
                        continue
                    b64 = base64.b64encode(raw).decode("ascii")
                    if f["kind"] == "image":
                        parts.append({"type": "image_url", "image_url": {"url": f"data:{f.get('mime') or 'image/png'};base64,{b64}"}})
                    else:
                        parts.append({"type": "file", "file": {"filename": f["name"], "file_data": f"data:application/pdf;base64,{b64}"}})
            out.append({"role": "user", "content": parts if any(p.get("type") != "text" for p in parts) else (m.get("content") or "")})
        elif role == "assistant":
            w = {"role": "assistant", "content": m.get("content") or None}
            if m.get("tool_calls"):
                w["tool_calls"] = m["tool_calls"]
            out.append(w)
        elif role == "tool":
            out.append({"role": "tool", "tool_call_id": m.get("tool_call_id"), "content": m.get("content") or ""})
    return out


def _system(ui_language: str) -> str:
    s = SYSTEM
    if ui_language and ui_language != "en-US":
        s += f"\nThe person reads Kryex in {ui_language}: answer in that language unless they write in another one.\n"
    return s


def _attachment_note(files: dict, ids: list) -> str:
    lines = []
    for fid in ids:
        f = files.get(fid)
        if f and f.get("kind") == "text":
            lines.append(f"- {f['name']} (id {fid}, {f.get('size', 0)} bytes): read it with read_file")
    return ("\n\n[Attached files]\n" + "\n".join(lines)) if lines else ""


def _error_from(e: HTTPException) -> dict:
    d = e.detail
    if isinstance(d, dict):
        return {"type": "error", "code": d.get("code") or f"http_{e.status_code}",
                "message": d.get("message") or json.dumps(d)[:500], "status": e.status_code}
    return {"type": "error", "code": f"http_{e.status_code}", "message": str(d)[:800], "status": e.status_code}


def _error_from_json(resp: JSONResponse) -> dict:
    try:
        body = json.loads(bytes(resp.body).decode("utf-8"))
    except Exception:
        body = {}
    if resp.status_code == 429:
        return {"type": "error", "code": "limit_reached", "status": 429,
                "message": body.get("message") or body.get("detail") or "This model's limit is reached for now.",
                "limit": body}
    return {"type": "error", "code": f"http_{resp.status_code}", "status": resp.status_code,
            "message": str(body.get("message") or body.get("detail") or body)[:800]}


def _words_title(text: str) -> str:
    w = " ".join(str(text or "").split()[:6])
    return (w[:60] + "...") if len(w) > 60 else w


async def _title(request, user, model_key: str, first_text: str, answer: str, own_spec: dict | None = None) -> str:
    from .. import gateway as _gw
    body = {"model": model_key, "kryex_call": "side", "stream": False, "max_tokens": 24,
            "messages": [{"role": "system", "content": "Name this chat in 2 to 6 words. Reply with the name only, no quotes."},
                         {"role": "user", "content": f"Person: {first_text[:1500]}\n\nAssistant: {answer[:800]}"}]}
    try:
        if own_spec:
            b = {k: v for k, v in body.items() if k != "kryex_call"}
            resp = await run_in_threadpool(_ownkey.complete, request, b, user, own_spec)
        else:
            resp = await run_in_threadpool(_gw._chat_completions, request, body, user)
        if not isinstance(resp, JSONResponse) or resp.status_code != 200:
            return ""
        j = json.loads(bytes(resp.body).decode("utf-8"))
        t = ((j.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
        return t.strip().strip('"\'').splitlines()[0][:80] if t.strip() else ""
    except Exception:
        return ""


async def turn(request, user: dict, cid: str, text: str, model_key: str, attach_ids: list, ui_language: str = "",
               own_key: dict | None = None):
    """The events of one turn (an async generator of SSE bytes). own_key: a key kept on the person's computer, for this
    turn only (never stored, never logged)."""
    from .. import gateway as _gw
    uid = user["sub"]
    own_spec = None
    if _ownkey.is_own(model_key):
        try:
            own_spec = await run_in_threadpool(_with_db, lambda con: _ownkey.resolve(con, user, model_key, own_key))
        except HTTPException as e:
            yield _ev(_error_from(e))
            return
    if not await run_in_threadpool(_with_db, lambda con: _index.take_lease(con, uid, cid)):
        yield _ev({"type": "error", "code": "busy", "message": "This chat is still answering. Wait for it, or press Stop."})
        return
    stopped = False
    live = {"conv": None, "partial": "", "saved": False}     # what a closed tab leaves behind is saved in `finally`
    try:
        conv = await run_in_threadpool(_store.load_conv, uid, cid)
        live["conv"] = conv
        first_turn = not any(m.get("role") == "user" for m in conv["messages"])
        files = conv.get("files") or {}
        ids = [i for i in (attach_ids or []) if i in files]
        mid = "m" + uuid.uuid4().hex[:16]
        conv["messages"].append({"role": "user", "content": (text or "") + _attachment_note(files, ids), "_id": mid,
                                 "_ts": time.time(), "attachments": ids, "_shown": text or ""})
        umsg = conv["messages"][-1]
        await run_in_threadpool(_store.save_conv, uid, cid, conv)
        yield _ev({"type": "start", "message_id": mid})
        last_sig, repeats, answer_text = None, 0, ""
        step = 0
        while True:
            step += 1
            if await run_in_threadpool(_with_db, lambda con: _index.stop_requested(con, uid, cid)):
                stopped = True
                break
            body = {"model": model_key, "stream": True, "stream_options": {"include_usage": True},
                    "messages": [{"role": "system", "content": _system(ui_language)}] + _wire(uid, conv),
                    "tools": _tools.TOOL_DEFS, "kryex_surface": "chat", "kryex_session": cid}
            try:
                if own_spec:
                    resp = await run_in_threadpool(_ownkey.complete, request, body, user, own_spec)
                else:
                    resp = await run_in_threadpool(_gw._chat_completions, request, body, user)
            except HTTPException as e:
                err = _error_from(e)
                umsg["_failed"] = {"code": err.get("code"), "message": err.get("message")}   # shown again on reopen
                yield _ev(err)
                break
            if isinstance(resp, JSONResponse) or getattr(resp, "status_code", 200) != 200 or not hasattr(resp, "body_iterator"):
                err = (_error_from_json(resp) if isinstance(resp, JSONResponse) else
                       {"type": "error", "code": "upstream", "message": "The model didn't answer."})
                umsg["_failed"] = {"code": err.get("code"), "message": err.get("message")}
                yield _ev(err)
                break
            fb = (getattr(resp, "headers", {}) or {}).get("x-kryex-fallback")
            if fb and step == 1:
                yield _ev({"type": "notice", "code": "fallback",
                           "text": "Claude couldn't answer just now, so another Kryex model answered."})
            content, calls, buf, last_check = "", {}, "", time.time()
            async for chunk in resp.body_iterator:
                buf += chunk.decode("utf-8", "replace") if isinstance(chunk, (bytes, bytearray)) else str(chunk)
                while "\n" in buf:
                    line, buf = buf.split("\n", 1)
                    line = line.strip()
                    if not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if not data or data == "[DONE]":
                        continue
                    try:
                        j = json.loads(data)
                    except Exception:
                        continue
                    if j.get("error"):
                        err = j["error"]
                        yield _ev({"type": "error", "code": "upstream",
                                   "message": (err.get("message") if isinstance(err, dict) else str(err))[:800]})
                        continue
                    for ch in j.get("choices") or []:
                        d = ch.get("delta") or {}
                        if d.get("content"):
                            content += d["content"]
                            yield _ev({"type": "text", "text": d["content"]})
                        live["partial"] = content
                        for tc in d.get("tool_calls") or []:
                            i = tc.get("index", 0)
                            slot = calls.setdefault(i, {"id": "", "name": "", "args": ""})
                            if tc.get("id"):
                                slot["id"] = tc["id"]
                            fn = tc.get("function") or {}
                            if fn.get("name"):
                                slot["name"] += fn["name"]
                            if fn.get("arguments"):
                                slot["args"] += fn["arguments"]
                if time.time() - last_check > 3:
                    last_check = time.time()
                    if await run_in_threadpool(_with_db, lambda con: _index.stop_requested(con, uid, cid)):
                        stopped = True
                        break
            # Stop pressed while the model was still writing: nothing it planned is run.
            if not stopped and calls and await run_in_threadpool(_with_db, lambda con: _index.stop_requested(con, uid, cid)):
                stopped = True
            tcs = [{"id": c["id"] or ("call_" + uuid.uuid4().hex[:12]), "type": "function",
                    "function": {"name": c["name"], "arguments": c["args"] or "{}"}}
                   for _, c in sorted(calls.items()) if c["name"]]
            msg = {"role": "assistant", "content": content or None, "_id": "m" + uuid.uuid4().hex[:16], "_ts": time.time(),
                   "_model": model_key}
            if tcs:
                msg["tool_calls"] = tcs
            conv["messages"].append(msg)
            live["partial"] = ""
            answer_text += content
            if stopped:
                # tool calls proposed but never run still get an answer, so the conversation stays valid
                for t in tcs:
                    conv["messages"].append({"role": "tool", "tool_call_id": t["id"], "content": "[Stopped by the person.]"})
                break
            if not tcs:
                if not content.strip() and not answer_text.strip():
                    # Nothing at all came back (the model declined, or answered empty): say so instead of a blank reply.
                    note = ("The model didn't answer this one (it may have declined). Try rephrasing it, or pick "
                            "another model.")
                    msg["content"] = note
                    msg["_note"] = "empty"
                    yield _ev({"type": "notice", "code": "empty", "text": note})
                break
            sig = json.dumps([(t["function"]["name"], t["function"]["arguments"]) for t in tcs], sort_keys=True)
            repeats = repeats + 1 if sig == last_sig else 0
            last_sig = sig
            for t in tcs:
                name = t["function"]["name"]
                try:
                    args = json.loads(t["function"]["arguments"] or "{}")
                    if not isinstance(args, dict):
                        raise ValueError
                except Exception:
                    args = None
                if args is None:
                    conv["messages"].append({"role": "tool", "tool_call_id": t["id"],
                                             "content": "[The arguments weren't valid JSON, so nothing was done.]"})
                    continue
                if repeats >= 2:
                    conv["messages"].append({"role": "tool", "tool_call_id": t["id"], "content": (
                        "[Not run: this is the third identical call in a row. Stop repeating it; answer with what you "
                        "have, or try something different.]")})
                    continue
                if name not in _tools.TOOL_NAMES:
                    conv["messages"].append({"role": "tool", "tool_call_id": t["id"], "content": f"[{name} isn't available in Chat.]"})
                    continue
                summ = _tools.summary(name, args)
                yield _ev({"type": "tool", "id": t["id"], "name": name, "summary": summ, "status": "running"})
                try:
                    result, event = await run_in_threadpool(_tools.run, uid, conv, name, args)
                    yield _ev({"type": "tool", "id": t["id"], "name": name, "summary": summ, "status": "done"})
                    if event:
                        yield _ev(event)
                except _tools.ToolError as e:
                    result = f"[{name} couldn't do that: {e}]"
                    yield _ev({"type": "tool", "id": t["id"], "name": name, "summary": summ, "status": "error", "error": str(e)})
                except Exception as e:
                    log.warning("chat tool %s failed: %s", name, type(e).__name__)
                    result = f"[{name} failed unexpectedly ({type(e).__name__}).]"
                    yield _ev({"type": "tool", "id": t["id"], "name": name, "summary": summ, "status": "error",
                               "error": "something went wrong"})
                conv["messages"].append({"role": "tool", "tool_call_id": t["id"], "content": str(result)})
            await run_in_threadpool(_store.save_conv, uid, cid, conv)
            await run_in_threadpool(_with_db, lambda con: _index.renew_lease(con, uid, cid))
        if stopped:
            umsg["_stopped"] = True
        await run_in_threadpool(_store.save_conv, uid, cid, conv)
        n_msgs = sum(1 for m in conv["messages"] if m.get("role") == "user")
        title = ""
        if first_turn and answer_text.strip():
            title = await _title(request, user, model_key, text or "", answer_text, own_spec) or _words_title(text)
        await run_in_threadpool(_with_db, lambda con: _index.update(
            con, uid, cid, message_count=n_msgs, model_key=model_key, touch=True, **({"title": title} if title else {})))
        if title:
            yield _ev({"type": "title", "title": title})
        live["saved"] = True
        last_answer = next((m.get("_id") for m in reversed(conv["messages"]) if m.get("role") == "assistant"), None)
        yield _ev({"type": "done", "message_id": last_answer, **({"stopped": True} if stopped else {})})
    finally:
        # Synchronous on purpose: this also runs when the person closed the tab (the request was cancelled), where
        # awaiting isn't reliable. The answer so far is kept, and the chat is released at once (not after the lease).
        try:
            c = live["conv"]
            if c is not None and not live["saved"]:
                if live["partial"]:
                    c["messages"].append({"role": "assistant", "content": live["partial"], "_partial": True,
                                          "_id": "m" + uuid.uuid4().hex[:16], "_ts": time.time(), "_model": model_key})
                # a tool call left without its answer would make the next turn invalid: close it
                calls_open = {t["id"] for m in c["messages"] if m.get("role") == "assistant" for t in (m.get("tool_calls") or [])}
                answered = {m.get("tool_call_id") for m in c["messages"] if m.get("role") == "tool"}
                for tid in calls_open - answered:
                    c["messages"].append({"role": "tool", "tool_call_id": tid, "content": "[Stopped: the chat was closed.]"})
                _store.save_conv(uid, cid, c)
        except Exception:
            pass
        try:
            _with_db(lambda con: _index.release_lease(con, uid, cid))
        except Exception:
            pass


def _sources_from(name: str, res: str) -> list:
    """The links a research step read or found (shown under the answer, like while it streamed)."""
    if name != "web_research" or not res or not res.startswith("{"):
        return []
    try:
        d = json.loads(res)
    except Exception:
        return []
    items = [d] if d.get("url") else (d.get("results") or [])
    return [{"url": x.get("url"), "title": x.get("title") or ""} for x in items
            if isinstance(x, dict) and str(x.get("url") or "").startswith(("http://", "https://"))]


def display_messages(conv: dict) -> list:
    """What the chat shows (no system text, attachment notes or raw tool plumbing). One answer per turn: the steps of
    every model call in the turn, its text, the links it used and the artifacts it made, like it looked while live."""
    out, tools_by_call = [], {}
    arts = conv.get("artifacts") or {}
    for m in conv.get("messages") or []:
        if m.get("role") == "tool":
            tools_by_call[m.get("tool_call_id")] = m.get("content") or ""
    cur, turn_user = None, None

    def finish():
        # how the turn ended (an error, Stop), on the turn's answer -- an empty one when nothing was said
        nonlocal cur
        if not turn_user or not (turn_user.get("_failed") or turn_user.get("_stopped")):
            return
        if cur is None:
            cur = {"role": "assistant", "id": None, "text": "", "steps": [], "sources": [], "model": None, "ts": None}
            out.append(cur)
        f = turn_user.get("_failed")
        if f:
            cur.setdefault("notices", []).append({"kind": "error", "code": f.get("code") or "", "text": f.get("message") or ""})
        if turn_user.get("_stopped"):
            cur["stopped"] = True

    for m in conv.get("messages") or []:
        r = m.get("role")
        if r == "user":
            finish()
            cur, turn_user = None, m
            out.append({"role": "user", "id": m.get("_id"), "text": m.get("_shown", m.get("content") or ""),
                        "attachments": [(conv.get("files") or {}).get(f) for f in m.get("attachments") or []
                                        if (conv.get("files") or {}).get(f)], "ts": m.get("_ts")})
        elif r == "assistant":
            if cur is None:
                cur = {"role": "assistant", "id": m.get("_id"), "text": "", "steps": [], "sources": [],
                       "model": m.get("_model"), "ts": m.get("_ts")}
                out.append(cur)
            for t in m.get("tool_calls") or []:
                name = (t.get("function") or {}).get("name") or ""
                try:
                    args = json.loads((t.get("function") or {}).get("arguments") or "{}")
                except Exception:
                    args = {}
                if not isinstance(args, dict):
                    args = {}
                res = tools_by_call.get(t.get("id"), "")
                step = {"name": name, "summary": _tools.summary(name, args),
                        "error": res.startswith("[") and "couldn't" in res[:80]}
                if name in ("create_artifact", "edit_artifact"):
                    aid = args.get("id") if name == "edit_artifact" else None
                    if not aid:
                        import re as _re
                        hit = _re.search(r"artifact (a[0-9a-f]{16})", res or "")
                        aid = hit.group(1) if hit else None
                    if aid and aid in arts:
                        step["artifact"] = arts[aid]
                cur["steps"].append(step)
                seen = {x["url"] for x in cur["sources"]}
                cur["sources"] += [x for x in _sources_from(name, res) if x["url"] not in seen]
            text = m.get("content") or ""
            if m.get("_note") == "empty":
                cur.setdefault("notices", []).append({"kind": "warn", "code": "empty", "text": text})
                text = ""
            if text:
                cur["text"] = (cur["text"] + "\n\n" + text) if cur["text"] else text
            cur["id"] = m.get("_id") or cur["id"]
            cur["model"] = m.get("_model") or cur["model"]
            cur["ts"] = m.get("_ts") or cur["ts"]
    finish()
    return out
