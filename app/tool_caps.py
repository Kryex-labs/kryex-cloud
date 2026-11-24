"""What each Kryex Code tool can do, and whether a call is allowed under an admin policy -- the ONE map shared by Kryex
Cloud's gateway (the brain check, app/brain.py) and the desktop app (app/backend/tool_caps.py is a byte-identical copy;
test_tool_caps checks they match).

Capabilities: exec (runs a program), write (changes files), read, network, browser, subagent, ui.
"Terminal off" (run_command in denied_tools) turns off the whole exec family: run_command, local stdio MCP servers
(call_mcp_tool on a "local:" connection), and writing to places that run by themselves (.git/hooks, .git/config, ...).
Files that only run when a person deliberately runs them (package.json scripts, Makefile, CI workflows) are NOT blocked
here: the app asks the person first (the gateway can't hold a call for a click).

Pure functions, no I/O: safe to import anywhere.
"""
from __future__ import annotations

import json
import re

KNOWN_TOOLS = frozenset({
    # code_agent.TOOL_DEFS
    "ask_questions", "batch_replace", "create_artifact", "delegate_task", "directory_tree", "edit_artifact", "edit_file",
    "list_background_jobs", "list_files", "list_skills", "load_skill", "manage_todo", "read_artifact",
    "read_background_output", "read_file", "render_design", "run_command", "save_skill", "search_code", "search_skills",
    "search_tools", "show_changes", "stop_background", "submit_plan", "update_project_instructions",
    "update_working_notes", "wait_for_background", "web_research", "write_file",
    # browser tools
    "browser_annotate", "browser_apply_style", "browser_clear_site_data", "browser_click", "browser_close_tab",
    "browser_get_console", "browser_history", "browser_hover", "browser_inspect", "browser_list_devices",
    "browser_list_tabs", "browser_navigate", "browser_network_requests", "browser_new_tab", "browser_press_key",
    "browser_read_page", "browser_responsive_check", "browser_screenshot", "browser_scroll", "browser_set_viewport",
    "browser_switch_tab", "browser_type", "browser_wait_for",
    # governed connections (kryex_mcp)
    "list_governed_connections", "query_database", "call_mcp_tool", "request_database_access",
    "request_browser_access", "request_web_research_access", "request_mcp_access",
    # Kryex Chat in the cloud (app/chat/tools.py)
    "create_document",
})

_EXEC = {"run_command"}
_WRITE = {"edit_file", "write_file", "batch_replace", "save_skill", "update_project_instructions", "create_document"}
_WRITES_FILES = {"edit_file", "write_file", "batch_replace"}
_NETWORK = {"web_research", "query_database", "request_database_access", "request_browser_access",
            "request_web_research_access", "request_mcp_access", "list_governed_connections"}
_SUBAGENT = {"delegate_task"}
_UI = {"ask_questions", "manage_todo", "show_changes", "update_working_notes", "submit_plan", "render_design",
       "create_artifact", "edit_artifact", "read_artifact"}

MESSAGES = {
    "exec": "running commands and programs is turned off by your organization",
    "write": "changing files is turned off by your organization",
    "browser": "the browser is turned off by your organization",
    "network": "this kind of web or data access is turned off by your organization",
    "subagent": "sub-agents are turned off by your organization",
    "tool": "this tool is turned off by your organization",
    "command_rule": "your organization blocks this command",
    "destructive": "your organization blocks destructive commands",
    "auto_exec_file": "this file runs programs by itself, and running programs is turned off by your organization",
    "unknown_tool": "that tool doesn't exist (only the tools offered can be used)",
    "malformed": "the tool call was malformed and wasn't run",
}


def capability(name: str, args: dict | None = None) -> str:
    """The capability family of one call (the arguments matter for call_mcp_tool: a local server runs a program).

    A name outside KNOWN_TOOLS is "exec": a tampered app could offer its own shell under any new name (my_shell, or
    browser_exec to borrow a family's prefix), so anything we don't know is treated as able to run programs -- hidden and
    refused whenever running programs is off. Every tool Kryex Code really offers is in KNOWN_TOOLS (dynamic things --
    personal and company connections, local servers, plugin agents -- go through call_mcp_tool / delegate_task)."""
    n = str(name or "")
    if n not in KNOWN_TOOLS:
        return "exec"
    if n in _EXEC:
        return "exec"
    if n == "call_mcp_tool":
        conn = str((args or {}).get("connection") or "")
        return "exec" if conn.startswith("local:") else "network"
    if n in _WRITE:
        return "write"
    if n.startswith("browser_"):
        return "browser"
    if n in _NETWORK:
        return "network"
    if n in _SUBAGENT:
        return "subagent"
    if n in _UI:
        return "ui"
    return "read"


# ── files that run programs ──────────────────────────────────────────────────────────────────────────────────────
# Run BY THEMSELVES (no one decides to run them): blocked by the gateway when exec is off.
_SELF_RUN = [
    re.compile(r"(^|/)\.git/hooks/"),
    re.compile(r"(^|/)\.git/config$"),
    re.compile(r"(^|/)\.husky/"),
    re.compile(r"(^|/)\.envrc$"),
]
# These two only when the written text adds a command that runs on its own (a folder-open task; a dev-container hook).
_SELF_RUN_IF = [
    (re.compile(r"(^|/)\.vscode/tasks\.json$"), re.compile(r"folderOpen", re.I)),
    (re.compile(r"(^|/)\.devcontainer(/[^/]+)?/devcontainer\.json$|(^|/)\.devcontainer\.json$"),
     re.compile(r"(initialize|onCreate|updateContent|postCreate|postStart|postAttach)Command", re.I)),
]
# Run only when a PERSON runs them (a script, make, CI): the app asks first; never blocked here.
_PERSON_RUN = [
    re.compile(r"(^|/)package\.json$"),
    re.compile(r"(^|/)(GNU)?[Mm]akefile$|\.mk$"),
    re.compile(r"(^|/)\.github/workflows/"),
    re.compile(r"(^|/)\.gitlab-ci\.ya?ml$"),
    re.compile(r"(^|/)azure-pipelines\.ya?ml$"),
    re.compile(r"(^|/)\.circleci/config\.ya?ml$"),
    re.compile(r"(^|/)Jenkinsfile$"),
    re.compile(r"(^|/)[Jj]ustfile$"),
    re.compile(r"(^|/)Taskfile\.ya?ml$"),
    re.compile(r"(^|/)setup\.py$"),
    re.compile(r"(^|/)pyproject\.toml$"),
]


def _norm_path(p: str) -> str:
    return str(p or "").replace("\\", "/").strip()


def written_text(name: str, args: dict) -> str:
    """The text a file-writing call puts into the file (best effort: content / new strings)."""
    a = args or {}
    if name == "write_file":
        return str(a.get("content") or a.get("text") or "")
    if name == "edit_file":
        return str(a.get("new_string") or a.get("new_str") or a.get("replacement") or "")
    if name == "batch_replace":
        parts = []
        for e in a.get("edits") or a.get("replacements") or []:
            if isinstance(e, dict):
                parts.append(str(e.get("new_string") or e.get("new_str") or e.get("replace") or ""))
        return "\n".join(parts)
    return ""


def write_paths(name: str, args: dict) -> list:
    a = args or {}
    if name not in _WRITES_FILES:
        return []
    out = []
    for k in ("path", "file_path", "filename", "file"):
        if a.get(k):
            out.append(_norm_path(a[k]))
    for e in a.get("edits") or a.get("files") or []:
        if isinstance(e, dict):
            for k in ("path", "file_path", "file"):
                if e.get(k):
                    out.append(_norm_path(e[k]))
    return out


def auto_exec_kind(path: str, text: str = "") -> str:
    """'self' (runs by itself), 'person' (runs when someone runs it) or '' for an ordinary file."""
    p = _norm_path(path)
    if not p:
        return ""
    if any(rx.search(p) for rx in _SELF_RUN):
        return "self"
    for prx, trx in _SELF_RUN_IF:
        if prx.search(p) and trx.search(text or ""):
            return "self"
    if any(rx.search(p) for rx in _PERSON_RUN):
        return "person"
    return ""


# ── destructive commands (kept identical to the desktop's _DESTRUCTIVE_CMD_RX) ─────────────────────────────────────
DESTRUCTIVE_CMD_RX = re.compile(
    r"("
    r"\brm\s+-\w*[rf]|\brmdir\b|\bshred\b"
    r"|\bdel\b|\berase\b|\brd\s+(/s|-r)\b"
    r"|\bremove-item\b|\bri\s+-(r|recurse|force)\b|\bclear-content\b"
    r"|\bdrop\s+(table|database|schema)\b|\btruncate\s+table\b"
    r"|\bgit\s+push\b[^\n]*(--force|\s-f\b)"
    r"|\bgit\s+reset\s+--hard\b|\bgit\s+clean\b[^\n]*-\w*[df]"
    r"|\bmkfs\b|\bdd\s+if=|>\s*/dev/sd|\bformat\s+[a-z]:|\bformat-volume\b"
    r"|\bshutdown\b|\breboot\b|\bstop-computer\b|\brestart-computer\b"
    r"|\bkill\s+-9\b|\btaskkill\b[^\n]*/f\b"
    r"|\bchmod\s+-R\b|\bchown\s+-R\b"
    r"|\bcurl\b[^\n]*\|\s*(sudo\s+)?(sh|bash)\b|\bwget\b[^\n]*\|\s*(sudo\s+)?(sh|bash)\b"
    r"|\biex\b|\binvoke-expression\b"
    r"|\bbase64\b[^\n]*(-d|--decode)\b[^\n]*\|\s*(sudo\s+)?(sh|bash)\b"
    r"|-enc(odedcommand)?\b"
    r")",
    re.IGNORECASE)


# ── the policy, as the check needs it ───────────────────────────────────────────────────────────────────────────
def denied(policy: dict) -> dict:
    """{"tools": set of denied tool names, "caps": set of denied capability families}."""
    tools = set((policy or {}).get("denied_tools") or [])
    caps = set()
    if "run_command" in tools:
        caps.add("exec")                 # terminal off = everything that runs programs
    return {"tools": tools, "caps": caps}


def repair_args(s) -> dict | None:
    """The tool arguments a model meant, from the near-JSON it wrote -- EXACTLY Kryex Code's own repair
    (code_agent._repair_json_args; test_brain_check compares the two), so the brain judges the call the app would really
    run. None when it can't be read safely (then the app can't run it either: it asks the model to resend)."""
    import re as _re
    try:
        t = (s or "").strip()
        m = _re.search(r"```(?:json|JSON)?\s*([\s\S]*?)```", t)
        if m:
            t = m.group(1).strip()
        i = t.find("{")
        if i < 0:
            return None
        t = t[i:]
        try:
            import ast
            v = ast.literal_eval(t)
            if isinstance(v, dict):
                return json.loads(json.dumps(v, default=str))
        except Exception:
            pass
        out, stack, in_str, esc = [], [], False, False
        end = None
        for k, ch in enumerate(t):
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                elif ch == "\n":
                    out.append("\\n")
                    continue
                elif ch == "\r":
                    out.append("\\r")
                    continue
                elif ch == "\t":
                    out.append("\\t")
                    continue
                out.append(ch)
                continue
            if ch == '"':
                in_str = True
            elif ch in "{[":
                stack.append("}" if ch == "{" else "]")
            elif ch in "}]":
                if not stack or stack[-1] != ch:
                    return None
                while out and out[-1] in " \t\r\n":
                    out.pop()
                if out and out[-1] == ",":
                    out.pop()
                stack.pop()
                if not stack:
                    out.append(ch)
                    end = k
                    break
            out.append(ch)
        r = "".join(out)
        if in_str:
            r += '"'
        if end is None:
            r = _re.sub(r",\s*$", "", r) + "".join(reversed(stack))
        v = json.loads(r)
        return v if isinstance(v, dict) else None
    except Exception:
        return None


def is_strict(policy: dict) -> bool:
    """True when the policy restricts anything the brain check enforces (otherwise calls pass exactly as before)."""
    p = policy or {}
    if p.get("denied_tools") or p.get("deny_destructive_tools"):
        return True
    rules = p.get("command_rules") or {}
    if isinstance(rules, dict):
        if any(v == "block" for v in (rules.get("categories") or {}).values()):
            return True
        if any(isinstance(r, dict) and r.get("action") == "block" for r in (rules.get("custom") or [])):
            return True
    return False


def hidden_tool(name: str, policy: dict) -> bool:
    """A tool definition the model must not even see."""
    d = denied(policy)
    return name in d["tools"] or capability(name) in d["caps"]


def check_call(name: str, raw_args, policy: dict, offered=None, command_decide=None) -> dict | None:
    """None when the call may run; else {"rule", "capability", "message", "preview"}.

    raw_args: the call's arguments as a JSON string (or dict). offered: tool names offered this call (None = skip the
    offered check). command_decide(rules, command) -> {"action": ...}: the command-rules matcher (app/command_rules.py)."""
    n = str(name or "")
    preview = ""
    if isinstance(raw_args, dict):
        args = raw_args
    else:
        s = str(raw_args or "").strip()
        if not s:
            args = {}
        else:
            try:
                args = json.loads(s)
            except Exception:
                return {"rule": "malformed", "capability": capability(n), "message": MESSAGES["malformed"], "preview": s[:200]}
            if not isinstance(args, dict):
                return {"rule": "malformed", "capability": capability(n), "message": MESSAGES["malformed"], "preview": s[:200]}
    if n == "run_command":
        preview = str(args.get("command") or args.get("cmd") or "")[:200]
    elif n in _WRITES_FILES:
        preview = ", ".join(write_paths(n, args))[:200]
    elif n == "call_mcp_tool":
        preview = f"{args.get('connection') or ''} {args.get('tool') or ''}".strip()[:200]
    allowed_names = set(KNOWN_TOOLS) | set(offered or [])
    if not n or n not in allowed_names:
        return {"rule": "unknown_tool", "capability": "unknown", "message": MESSAGES["unknown_tool"], "preview": n[:200]}
    cap = capability(n, args)
    d = denied(policy)
    if cap in d["caps"]:
        return {"rule": f"capability:{cap}", "capability": cap, "message": MESSAGES.get(cap, MESSAGES["tool"]), "preview": preview}
    if n in d["tools"]:
        return {"rule": f"tool:{n}", "capability": cap, "message": MESSAGES["tool"], "preview": preview}
    if n in _WRITES_FILES and "exec" in d["caps"]:
        text = written_text(n, args)
        for p in write_paths(n, args):
            if auto_exec_kind(p, text) == "self":
                return {"rule": "auto_exec_file", "capability": "exec", "message": MESSAGES["auto_exec_file"], "preview": p[:200]}
    if n == "run_command":
        cmd = str(args.get("command") or args.get("cmd") or "")
        rules = (policy or {}).get("command_rules")
        if rules and command_decide:
            try:
                dec = command_decide(rules, cmd) or {}
            except Exception:
                dec = {}
            if dec.get("action") == "block":
                return {"rule": f"command_rule:{dec.get('kind') or ''}:{dec.get('id') or ''}", "capability": "exec",
                        "message": MESSAGES["command_rule"], "preview": preview}
        # The older single switch decides only while no command rules exist: once an admin saved rules (even all
        # "allow"), they replace it -- same as Kryex Code's own dispatch (kryex_gateway.command_rules is None).
        if (not isinstance(rules, dict)
                and "run_command" in ((policy or {}).get("deny_destructive_tools") or []) and DESTRUCTIVE_CMD_RX.search(cmd)):
            return {"rule": "destructive", "capability": "exec", "message": MESSAGES["destructive"], "preview": preview}
    return None
