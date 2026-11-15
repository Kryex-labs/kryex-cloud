"""Minimal real MCP client — JSON-RPC 2.0 over Streamable HTTP (the current
MCP transport spec, 2025-06-18 protocol version), speaking to a genuine
third-party MCP server (the user's own example: a company's internal
Figma-integration MCP). Not a custom protocol — this must interoperate with
real MCP servers, so it follows the spec's actual framing:

  POST {endpoint}
    Content-Type: application/json
    Accept: application/json, text/event-stream
    Mcp-Session-Id: <id>            (every request AFTER initialize)
    body: {"jsonrpc":"2.0","id":N,"method":..., "params":...}

  Response is EITHER a plain JSON body (Content-Type: application/json)
  OR a single SSE frame (Content-Type: text/event-stream) carrying the
  same JSON-RPC response in a `data: ...` line — the spec allows a server
  to answer either way, so both are handled here.

Three public functions only: initialize, list_tools, call_tool. None of
them ever raise — every one returns {"ok": False, "error": ...} on any
transport/protocol failure, matching this codebase's existing
never-raise-across-a-governance-boundary convention (policy.db_execute,
kryex-desktop's kryex_mcp.call_tool both already follow this: a network
problem must be distinguishable from a real decision, never crash the
caller).

SSRF: every call here goes through policy.ssrf_check(endpoint) FIRST —
reused as-is (same function the web_research feature already uses), not
reimplemented, including the DNS-rebind-safe "check the resolved IP, not
the hostname string" behavior. This runs on EVERY call, not just once at
registration, since a DNS record can be rebound between registering a
connection and a later call against it (same reasoning web_research's own
comment already documents for its own SSRF check).

Plain-HTTP endpoints are refused unless the connection has explicitly set
allow_insecure_transport=True (for a legitimately internal-network-only
MCP server — ssrf_check only polices destination IP, not scheme, and an
air-gapped internal MCP may have no TLS at all)."""
from __future__ import annotations

import http.cookiejar
import json
import os

import requests

from . import policy

_PROTOCOL_VERSION = "2025-06-18"
_CLIENT_INFO = {"name": "kryex-cloud", "version": "1.0"}

# Test-only escape hatch, same pattern model_config.py's own
# ALLOW_PRIVATE_UPSTREAMS already uses for its fake-provider e2e tests —
# off in every real deployment; a test harness flips it to reach a fake
# MCP server on 127.0.0.1 without disabling the real SSRF guard for
# anything else.
ALLOW_PRIVATE_ENDPOINTS = False

# Real, deployment-level opt-in — NOT a test flag, read once from the
# process's own environment at import time, the same way this process
# reads every other deployment secret/config. OFF unless a deployment
# explicitly sets KRYEX_SELF_HOSTED_ALLOW_PRIVATE_MCP=1.
#
# WHY THIS EXISTS, and why it must stay off on the shared multi-tenant
# Railway deployment specifically: a real enterprise's MCP server often
# lives inside their own private network/VPN — a genuine, common case, not
# a hypothetical. But on the SHARED kryex-cloud SaaS every free/pro org's
# admin talks to today, letting any one of them point registration at a
# private address would be a real SSRF hole: it could probe Railway's own
# internal network, cloud metadata endpoints, or anything else reachable
# from this compute, none of which belongs to the admin asking for it.
#
# The case where this SHOULD be on: a genuinely self-hosted kryex-cloud
# deployment, run INSIDE an enterprise's own network (Kryex's own stated
# positioning — see for_ur_refrence/KRYEX-FULL-REPO-AND-RELEASE-
# ARCHITECTURE.md and the positioning memory). There, the admin registering
# a connection and the kryex-cloud process itself are already inside the
# SAME trust boundary — there's no cross-tenant SSRF risk left to protect
# against, because there are no other tenants sharing that process at all.
# This flag is how that future deployment turns the restriction off for
# ITSELF, without weakening anything for the shared SaaS, which simply
# never sets this variable.
ALLOW_PRIVATE_MCP_NETWORK = os.environ.get("KRYEX_SELF_HOSTED_ALLOW_PRIVATE_MCP", "") == "1"


def check_endpoint(endpoint: str, allow_insecure: bool) -> dict | None:
    """Returns an error dict to short-circuit with, or None if the
    endpoint is safe to call. Public (not just used internally by _rpc)
    so org_api.py's registration-time check is the SAME check a live call
    will make later, not a second, possibly-drifting copy of the same
    logic — a connection that passes registration is guaranteed to still
    pass this exact check at call time (modulo DNS rebinding, which is
    why this always re-resolves rather than caching the registration-time
    result)."""
    if not allow_insecure and not str(endpoint).lower().startswith("https://"):
        return {"ok": False, "error": "endpoint must be https:// (set allow_insecure_transport to allow plain http for a server on a real public address with no TLS — this does not unblock a private/internal address, which is always blocked regardless)"}
    if ALLOW_PRIVATE_ENDPOINTS or ALLOW_PRIVATE_MCP_NETWORK:
        return None
    guard = policy.ssrf_check(endpoint)
    if not guard["allowed"]:
        return {"ok": False, "error": f"blocked endpoint: {guard['reason']}"}
    return None


def _parse_rpc_response(resp: requests.Response) -> dict:
    """Returns the JSON-RPC response body as a dict, handling either a
    plain JSON reply or a single-event SSE reply — both are valid per the
    Streamable HTTP spec."""
    ctype = (resp.headers.get("Content-Type") or "").lower()
    if "text/event-stream" in ctype:
        for raw_line in resp.text.splitlines():
            line = raw_line.strip()
            if line.startswith("data:"):
                return json.loads(line[len("data:"):].strip())
        raise ValueError("SSE response carried no data: line")
    return resp.json()


# One shared Session = HTTP keep-alive + connection pooling. Without it every
# JSON-RPC call (initialize, notifications/initialized, each tools/list page,
# each tools/call) opened a brand-new TCP+TLS connection to the MCP server --
# several extra network round trips per call to a remote host like GitHub's.
# requests' connection pool is thread-safe for concurrent requests. The
# Session is shared across ORGS, so it must never carry state between calls:
# cookies are refused outright (a cookie set by one tenant's MCP session must
# never ride along on another tenant's call to the same host), and auth is
# passed per call in headers, never set on the Session.
_HTTP = requests.Session()
_HTTP.cookies.set_policy(http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))


# ── connect to the address that was checked (DNS-rebinding safe) ──────────────
# ssrf_check resolves the name; a plain requests.post resolves it AGAIN to connect, and a hostile DNS server can answer
# "public" the first time and "169.254.169.254" the second. So: resolve once, require every address to be public, then
# connect to exactly that address -- TLS still sends the real name (SNI) and checks the certificate against it.
from requests.adapters import HTTPAdapter as _HTTPAdapter


class _PinnedAdapter(_HTTPAdapter):
    def __init__(self, host: str, ip: str, tls: bool, **kw):
        self._host, self._ip, self._tls = host, ip, tls
        super().__init__(**kw)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        if self._tls:
            pool_kwargs["server_hostname"] = self._host     # SNI
            pool_kwargs["assert_hostname"] = self._host     # certificate checked against the real name
        super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)

    def send(self, request, **kwargs):
        from urllib.parse import urlsplit, urlunsplit
        p = urlsplit(request.url)
        port = f":{p.port}" if p.port else ""
        request.url = urlunsplit((p.scheme, (f"[{self._ip}]" if ":" in self._ip else self._ip) + port, p.path, p.query, p.fragment))
        request.headers["Host"] = f"{p.hostname}{port}"
        return super().send(request, **kwargs)


def _resolve_checked(url: str) -> tuple[str, str]:
    """(host, ip to connect to) for `url`, or raises ValueError with the reason. Every address the name resolves to
    must be public unless a test / self-hosted flag allows private networks."""
    import ipaddress, socket
    from urllib.parse import urlsplit
    host = urlsplit(url).hostname or ""
    if not host:
        raise ValueError("no host in URL")
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except Exception as e:
        raise ValueError(f"DNS resolution failed: {e}")
    ips = []
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%", 1)[0])
        if not (ALLOW_PRIVATE_ENDPOINTS or ALLOW_PRIVATE_MCP_NETWORK) and (
                not ip.is_global or ip.is_multicast or str(ip) == policy._SSRF_METADATA_IP):
            raise ValueError(f"'{host}' resolves to a blocked address ({ip})")
        ips.append(str(ip))
    if not ips:
        raise ValueError("DNS resolution returned no addresses")
    return host, ips[0]


def _post_pinned(url: str, headers: dict, body: dict, timeout: int):
    host, ip = _resolve_checked(url)
    s = requests.Session()
    s.cookies.set_policy(http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))
    from urllib.parse import urlsplit
    p = urlsplit(url)
    s.mount(f"{p.scheme}://", _PinnedAdapter(host, ip, tls=(p.scheme == "https")))
    try:
        return s.post(url, headers=headers, json=body, timeout=timeout, allow_redirects=False)
    finally:
        s.close()


def _rpc(endpoint: str, headers: dict, body: dict, session_id: str | None,
         timeout: int, allow_insecure: bool = False) -> dict:
    """One JSON-RPC round-trip. Returns {"ok": True, "result": ...,
    "session_id": <new or carried-forward session id or None>} or
    {"ok": False, "error": ...} — never raises."""
    err = check_endpoint(endpoint, allow_insecure)
    if err:
        return err

    req_headers = dict(headers or {})
    req_headers["Content-Type"] = "application/json"
    req_headers["Accept"] = "application/json, text/event-stream"
    if session_id:
        req_headers["Mcp-Session-Id"] = session_id

    # Redirects are never followed blindly: an MCP server could otherwise
    # bounce Kryex to an internal address (cloud metadata, a private
    # network) AFTER the SSRF check above passed. Only method-preserving
    # 307/308 redirects to the SAME origin are followed (a trailing-slash
    # move, say), each hop re-checked; anything else is reported so the
    # admin can fix the URL. Credentials therefore never leave the origin
    # the admin registered.
    url = endpoint
    try:
        for _hop in range(4):
            try:
                resp = _post_pinned(url, req_headers, body, timeout)
            except ValueError as ve:
                return {"ok": False, "error": f"blocked endpoint: {ve}"}
            if resp.status_code not in (301, 302, 303, 307, 308):
                break
            from urllib.parse import urljoin, urlparse
            target = urljoin(url, resp.headers.get("Location", ""))
            same_origin = urlparse(target)[:2] == urlparse(endpoint)[:2]
            if resp.status_code not in (307, 308) or not same_origin:
                return {"ok": False, "error": f"HTTP {resp.status_code}: the server redirected to {target[:200]} — "
                                              "update the endpoint URL to that address (Kryex doesn't follow redirects "
                                              "to other addresses)"}
            err = check_endpoint(target, allow_insecure)
            if err:
                return err
            url = target
        else:
            return {"ok": False, "error": "too many redirects"}
    except Exception as e:                      # never raises: a network or TLS problem is "unreachable"
        return {"ok": False, "error": f"unreachable: {e}"}

    new_session_id = resp.headers.get("Mcp-Session-Id") or session_id

    if resp.status_code >= 400:
        return {"ok": False, "error": f"HTTP {resp.status_code}: {resp.text[:300]}",
                "session_id": new_session_id}

    if "id" not in body:
        # A notification (no "id") gets no body to parse — 202 Accepted
        # with an empty response is the spec-correct reply.
        return {"ok": True, "result": None, "session_id": new_session_id}

    try:
        rpc = _parse_rpc_response(resp)
    except Exception as e:
        return {"ok": False, "error": f"could not parse MCP response: {e}",
                "session_id": new_session_id}

    if "error" in rpc:
        rpc_err = rpc["error"] or {}
        return {"ok": False, "error": rpc_err.get("message", "MCP server returned an error"),
                "session_id": new_session_id}

    return {"ok": True, "result": rpc.get("result"), "session_id": new_session_id}


def initialize(endpoint: str, headers: dict, timeout: int = 15,
               allow_insecure: bool = False) -> dict:
    """Handshake. Returns {"ok": True, "session_id": ..., "server_info": ...}
    or {"ok": False, "error": ...}. Sends the required
    notifications/initialized follow-up per spec (MCP clients must notify
    the server once initialization is accepted, before calling anything
    else) — failure of that follow-up notification is non-fatal (logged
    in the error field of the return value for visibility, but the
    session is still usable; servers that don't strictly require the
    notification will work fine either way)."""
    out = _rpc(endpoint, headers, {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": _PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": _CLIENT_INFO,
        },
    }, session_id=None, timeout=timeout, allow_insecure=allow_insecure)
    if not out["ok"]:
        return out

    session_id = out.get("session_id")
    notif = _rpc(endpoint, headers, {
        "jsonrpc": "2.0", "method": "notifications/initialized", "params": {},
    }, session_id=session_id, timeout=timeout, allow_insecure=allow_insecure)

    return {
        "ok": True,
        "session_id": session_id,
        "server_info": (out.get("result") or {}).get("serverInfo", {}),
        "protocol_version": (out.get("result") or {}).get("protocolVersion"),
        "initialized_notice_error": None if notif["ok"] else notif.get("error"),
    }


def list_tools(endpoint: str, headers: dict, session_id: str | None,
               timeout: int = 20, allow_insecure: bool = False) -> dict:
    """Returns {"ok": True, "tools": [{"name", "description", "inputSchema"}, ...]}
    or {"ok": False, "error": ...}. Follows params.cursor/result.nextCursor
    pagination in a loop, same as any real MCP client must (a server with
    many tools — the user's own '100s of MCP configs' scale target makes
    this a real, not hypothetical, case for a single connection too)."""
    tools: list[dict] = []
    cursor = None
    seen_cursors = set()  # guard against a misbehaving server looping forever
    while True:
        params = {"cursor": cursor} if cursor else {}
        out = _rpc(endpoint, headers, {
            "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": params,
        }, session_id=session_id, timeout=timeout, allow_insecure=allow_insecure)
        if not out["ok"]:
            return out
        result = out.get("result") or {}
        tools.extend(result.get("tools") or [])
        cursor = result.get("nextCursor")
        if not cursor or cursor in seen_cursors:
            break
        seen_cursors.add(cursor)
    return {"ok": True, "tools": tools}


def call_tool(endpoint: str, headers: dict, session_id: str | None, tool: str,
             arguments: dict, timeout: int = 30, allow_insecure: bool = False) -> dict:
    """Returns {"ok": True, "content": [...], "is_error": bool} (the MCP
    result envelope) or {"ok": False, "error": ...} on a transport/
    protocol-level failure (as opposed to is_error=True, which is the
    UPSTREAM TOOL's own reported failure — a real, different thing the
    caller must be able to tell apart, same "unreachable vs denied"
    distinction kryex_mcp.call_tool already draws on the desktop side)."""
    out = _rpc(endpoint, headers, {
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }, session_id=session_id, timeout=timeout, allow_insecure=allow_insecure)
    if not out["ok"]:
        return out
    result = out.get("result") or {}
    return {"ok": True, "content": result.get("content") or [],
            "is_error": bool(result.get("isError"))}
