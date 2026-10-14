"""Command rules for the Kryex Code agent's shell tool (run_command).

ONE FILE, TWO COPIES: kryex-cloud/app/command_rules.py (admin console: the
"test a command" box, validation, merging org + per-person rules) and
kryex-desktop/app/backend/command_rules.py (enforcement on the engineer's
machine). They must stay byte-identical; a test compares them.

An admin sets each CATEGORY to allow / ask / block, and can add CUSTOM rules
(starts with / contains / command name -> ask or block).
  ask    the agent must get the engineer's OK for that call, in every
         permission mode, Bypass included.
  block  the call is refused, in every mode.
A person's own rules can only be stricter than the organization's: merge()
takes the stricter action per category and keeps every custom rule.

HONEST LIMIT: this matches command TEXT. It catches the common and the
obvious; it is not a shell parser or a sandbox. Blocking run_command entirely
is the only hard guarantee, and the console says so.
"""
from __future__ import annotations

import re

ACTIONS = ("allow", "ask", "block")
_RANK = {"allow": 0, "ask": 1, "block": 2}
MATCH_KINDS = ("prefix", "contains", "command")
MAX_CUSTOM_RULES = 100
MAX_PATTERN_LEN = 200

# Commands start at the beginning of a line or after ; & | ( or a privilege prefix.
_START = r"(?:^|[;&|(]\s*|\bsudo\s+|\bdoas\s+)"

CATEGORIES = (
    {"id": "delete", "label": "Destructive file deletes",
     "examples": ["rm -rf", "del /s", "Remove-Item -Recurse"],
     "rx": r"\brm\s+-\w*[rf]|\brmdir\b|\bshred\b|\bdel\b|\berase\b|\brd\s+(/s|-r)\b"
           r"|\bremove-item\b|\bri\s+-(r|recurse|force)\b|\bclear-content\b"},
    {"id": "git_rewrite", "label": "Git history rewrites",
     "examples": ["git push --force", "git reset --hard", "git clean -fdx"],
     "rx": r"\bgit\s+push\b[^\n;&|]*(--force\b|--force-with-lease\b|\s-f\b|\s\+\S|--delete\b)"
           r"|\bgit\s+reset\s+--hard\b|\bgit\s+clean\b[^\n;&|]*\s-\w*[fdx]"
           r"|\bgit\s+branch\s+(?-i:-D)\b|\bgit\s+filter-(branch|repo)\b"},
    {"id": "system", "label": "Disk and system",
     "examples": ["format", "mkfs", "dd", "diskpart", "shutdown"],
     "rx": r"\bmkfs\b|\bdd\s+if=|>\s*/dev/sd|\bformat\s+[a-z]:|\bformat-volume\b|\bdiskpart\b"
           r"|\bshutdown\b|\breboot\b|\bpoweroff\b|\bstop-computer\b|\brestart-computer\b"
           r"|\bkill\s+-9\b|\btaskkill\b[^\n]*/f\b|\bbcdedit\b|\bsc\s+(stop|delete)\b"},
    {"id": "admin_rights", "label": "Admin rights",
     "examples": ["sudo", "runas", "chmod 777"],
     "rx": r"\bsudo\b|\bdoas\b|\bsu\s+-|\brunas\b|-verb\s+runas\b|\bchmod\s+(-R\b|[0-7]*777\b)"
           r"|\bchown\s+-R\b|\bicacls\b[^\n]*/grant\b|\btakeown\b"},
    {"id": "secrets", "label": "Reading secrets",
     "examples": [".env", "~/.ssh", "~/.aws/credentials", "printenv"],
     "rx": r"(^|[\s'\"/\\=<>])\.env(?!\.(example|sample|template)\b)(\.[\w.-]+)?\b"
           r"|\bid_(rsa|ed25519|ecdsa)\b|[/\\~]\.ssh([/\\]|\b)|\.aws[/\\]credentials\b"
           r"|\.npmrc\b|\.pypirc\b|\.netrc\b|\.git-credentials\b|\bprintenv\b"
           r"|\b(gci|get-childitem|dir|ls)\s+env:"},
    {"id": "deploy", "label": "Publishing and deploys",
     "examples": ["npm publish", "docker push", "terraform apply", "kubectl delete"],
     "rx": r"\b(npm|yarn|pnpm)\s+publish\b|\btwine\s+upload\b|\bdocker\s+push\b|\bcargo\s+publish\b"
           r"|\bgem\s+push\b|\bterraform\s+(apply|destroy)\b|\bkubectl\s+(apply|delete|replace|scale|rollout)\b"
           r"|\bhelm\s+(install|upgrade|uninstall|delete|rollback)\b|\bvercel\b[^\n]*--prod\b"
           r"|\bfirebase\s+deploy\b|\bgcloud\b[^\n]*\b(deploy|delete)\b"
           r"|\baws\s+\S+\s+(delete|rm|terminate|remove)\S*|\bflyctl\s+deploy\b|\brailway\s+up\b"
           r"|\bnetlify\s+deploy\b[^\n]*--prod\b"},
    {"id": "database_cli", "label": "Direct database tools",
     "examples": ["psql", "mysql", "mongosh"],
     "rx": _START + r"(psql|mysql|mysqldump|mongosh|mongo|sqlcmd|sqlite3|redis-cli|cqlsh|clickhouse-client)(\.exe)?\b"
           r"|\bdrop\s+(table|database|schema)\b|\btruncate\s+table\b"},
    {"id": "exfiltration", "label": "Sending data off the machine",
     "examples": ["scp", "nc", "curl --upload-file"],
     "rx": r"\bscp\b|\bsftp\b|\bftp\b|\b(nc|ncat|netcat)\b"
           r"|\bcurl\b[^\n]*(\s-T\b|--upload-file\b|\s-F\b|--form\b|--data-binary\s+@|\s-d\s+@|--data\s+@)"
           r"|\bwget\b[^\n]*--post-(file|data)\b"
           r"|\binvoke-(webrequest|restmethod)\b[^\n]*(-infile\b|-method\s+(post|put)\b)"},
    {"id": "hidden_code", "label": "Hidden or downloaded code",
     "examples": ["curl … | sh", "iex", "-EncodedCommand"],
     "rx": r"\bcurl\b[^\n]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?)\b|\bwget\b[^\n]*\|\s*(sudo\s+)?(sh|bash|zsh)\b"
           r"|\biex\b|\binvoke-expression\b|\bbase64\b[^\n]*(-d|--decode)\b[^\n]*\|\s*(sudo\s+)?(sh|bash)\b"
           r"|-enc(odedcommand)?\b"},
)
CATEGORY_IDS = tuple(c["id"] for c in CATEGORIES)
_COMPILED = {c["id"]: re.compile(c["rx"], re.IGNORECASE | re.MULTILINE) for c in CATEGORIES}

# The categories the older single "destructive commands" switch covered. Older
# desktop versions only understand that switch, so the server still sends it
# whenever any of these is set to block (see legacy_destructive()).
LEGACY_DESTRUCTIVE = ("delete", "git_rewrite", "system", "hidden_code")


def public_categories() -> list:
    return [{"id": c["id"], "label": c["label"], "examples": list(c["examples"])} for c in CATEGORIES]


def _segments(cmd: str) -> list:
    return [s.strip() for s in re.split(r"&&|\|\||[;|\n]", cmd or "") if s.strip()]


def _command_name(segment: str) -> str:
    tok = re.split(r"\s+", segment.strip(), maxsplit=1)[0].strip("'\"")
    tok = re.split(r"[/\\]", tok)[-1].lower()
    return tok[:-4] if tok.endswith(".exe") else tok


def _custom_hit(rule: dict, cmd: str) -> bool:
    pat = (rule.get("pattern") or "").strip().lower()
    if not pat:
        return False
    kind = rule.get("match")
    if kind == "contains":
        return pat in cmd.lower()
    segs = _segments(cmd)
    if kind == "prefix":
        return any(s.lower().startswith(pat) for s in segs)
    if kind == "command":
        name = pat[:-4] if pat.endswith(".exe") else pat
        return any(_command_name(s) == name for s in segs)
    return False


def decide(rules: dict, command: str) -> dict:
    """The strictest rule this command hits: {"action": "block"|"ask"|"allow",
    "kind": "category"|"custom"|"", "id", "label"}. Never raises."""
    out = {"action": "allow", "kind": "", "id": "", "label": ""}
    try:
        rules = normalize(rules)
        cmd = str(command or "")
        if not cmd.strip():
            return out
        hits = []
        for c in CATEGORIES:
            act = rules["categories"].get(c["id"], "allow")
            if act != "allow" and _COMPILED[c["id"]].search(cmd):
                hits.append((act, "category", c["id"], c["label"]))
        for i, r in enumerate(rules["custom"]):
            if _custom_hit(r, cmd):
                hits.append((r["action"], "custom", str(i), r["pattern"]))
        for act, kind, rid, label in hits:
            if _RANK[act] > _RANK[out["action"]]:
                out = {"action": act, "kind": kind, "id": rid, "label": label}
        return out
    except Exception:
        return out


def matches_category(category_id: str, command: str) -> bool:
    rx = _COMPILED.get(category_id)
    return bool(rx and rx.search(str(command or "")))


def normalize(raw) -> dict:
    """Tolerant read: drops anything unknown or malformed (a stored policy
    must never crash enforcement). Only non-allow categories are kept."""
    out = {"categories": {}, "custom": []}
    if not isinstance(raw, dict):
        return out
    cats = raw.get("categories")
    if isinstance(cats, dict):
        for k, v in cats.items():
            if k in _COMPILED and v in ("ask", "block"):
                out["categories"][k] = v
    seen = set()
    for r in (raw.get("custom") or []) if isinstance(raw.get("custom"), list) else []:
        if not isinstance(r, dict):
            continue
        pat = str(r.get("pattern") or "").strip()
        kind, act = r.get("match"), r.get("action")
        if not pat or len(pat) > MAX_PATTERN_LEN or "\n" in pat or kind not in MATCH_KINDS or act not in ("ask", "block"):
            continue
        key = (kind, pat.lower())
        if key in seen:
            continue
        seen.add(key)
        out["custom"].append({"match": kind, "pattern": pat, "action": act})
        if len(out["custom"]) >= MAX_CUSTOM_RULES:
            break
    return out


def validate(raw) -> dict:
    """Strict check for admin writes. Raises ValueError with a readable message."""
    if raw is None:
        return {"categories": {}, "custom": []}
    if not isinstance(raw, dict):
        raise ValueError("command_rules must be an object")
    cats = raw.get("categories") or {}
    if not isinstance(cats, dict):
        raise ValueError("categories must be an object")
    for k, v in cats.items():
        if k not in _COMPILED:
            raise ValueError(f"unknown category '{k}'")
        if v not in ACTIONS:
            raise ValueError(f"category '{k}': action must be allow, ask or block")
    custom = raw.get("custom") or []
    if not isinstance(custom, list):
        raise ValueError("custom must be a list")
    if len(custom) > MAX_CUSTOM_RULES:
        raise ValueError(f"at most {MAX_CUSTOM_RULES} custom rules")
    for r in custom:
        if not isinstance(r, dict):
            raise ValueError("each custom rule must be an object")
        pat = str(r.get("pattern") or "").strip()
        if not pat:
            raise ValueError("a custom rule needs a pattern")
        if len(pat) > MAX_PATTERN_LEN or "\n" in pat:
            raise ValueError(f"pattern too long or multi-line: '{pat[:40]}'")
        if r.get("match") not in MATCH_KINDS:
            raise ValueError("match must be prefix, contains or command")
        if r.get("action") not in ("ask", "block"):
            raise ValueError("a custom rule's action must be ask or block")
    return normalize(raw)


def merge(*layers) -> dict:
    """Stricter wins: per category the strictest action; custom rules are all
    kept (same match+pattern twice keeps the stricter action)."""
    out = {"categories": {}, "custom": []}
    idx = {}
    for layer in layers:
        r = normalize(layer)
        for k, v in r["categories"].items():
            if _RANK[v] > _RANK[out["categories"].get(k, "allow")]:
                out["categories"][k] = v
        for c in r["custom"]:
            key = (c["match"], c["pattern"].lower())
            if key in idx:
                cur = out["custom"][idx[key]]
                if _RANK[c["action"]] > _RANK[cur["action"]]:
                    cur["action"] = c["action"]
            elif len(out["custom"]) < MAX_CUSTOM_RULES:
                idx[key] = len(out["custom"])
                out["custom"].append(dict(c))
    return out


def is_empty(rules) -> bool:
    r = normalize(rules)
    return not r["categories"] and not r["custom"]


def legacy_destructive(rules) -> bool:
    """True when the older single 'destructive commands' switch should be on
    for clients that predate command rules."""
    cats = normalize(rules)["categories"]
    return any(cats.get(k) == "block" for k in LEGACY_DESTRUCTIVE)


def from_legacy(deny_destructive: bool) -> dict:
    """What an org that only had the old switch looks like as command rules."""
    return {"categories": {k: "block" for k in LEGACY_DESTRUCTIVE}, "custom": []} if deny_destructive else \
        {"categories": {}, "custom": []}
