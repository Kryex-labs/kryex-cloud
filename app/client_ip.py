"""The real client IP of a request, the ONE way every guard reads it.

Cloud Run puts the connecting client's address in X-Forwarded-For. If the request already carries that header, Cloud
Run APPENDS the real client to it -- so the trustworthy address is the LAST entry, never the first. Reading the first
entry let anyone pick their own IP by sending `X-Forwarded-For: 8.8.8.8`, and on 2026-11-01 an attacker did exactly
that to walk past the network block, the per-IP pace limits and the free-plan network rules while Cloud Run's own logs
showed his blocked address the whole time.

KRYEX_PROXY_HOPS (default 0) is how many trusted proxies sit between the client and Cloud Run and append their own
address after the client's (0 = a Cloud Run domain mapping, as deployed). Behind a load balancer that adds one hop,
set it to 1. Anything that isn't an IP literal is ignored.
"""
import ipaddress
import os

_HOPS = int(os.environ.get("KRYEX_PROXY_HOPS", "0") or 0)


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def all_hops(request) -> list:
    """Every IP literal in X-Forwarded-For (all lines) plus the socket peer -- for a BLOCK decision, where any hop
    being a fully blocked network is enough (a chain that passes through a blocked machine is that machine's traffic)."""
    if request is None:
        return []
    try:
        getlist = getattr(request.headers, "getlist", None)
        lines = getlist("x-forwarded-for") if getlist else [request.headers.get("x-forwarded-for") or ""]
        hops = [h.strip() for v in lines if v for h in v.split(",") if h.strip() and _is_ip(h.strip())]
        host = request.client.host if request.client else ""
        if host and _is_ip(host):
            hops.append(host)
        return hops
    except Exception:
        return []


def client_ip(request) -> str:
    """"" when there is no request or no usable address."""
    if request is None:
        return ""
    try:
        # A proxy may append its value as a SECOND X-Forwarded-For header line instead of joining with a comma, and
        # headers.get() returns only the first line -- which would be the client's own, spoofed one. Take every line.
        getlist = getattr(request.headers, "getlist", None)
        lines = getlist("x-forwarded-for") if getlist else [request.headers.get("x-forwarded-for") or ""]
        xff = ",".join(v for v in lines if v)
        hops = [h.strip() for h in xff.split(",") if h.strip()]
        if hops:
            idx = len(hops) - 1 - _HOPS
            cand = hops[idx] if idx >= 0 else hops[0]
            if _is_ip(cand):
                return cand
        host = request.client.host if request.client else ""
        return host if _is_ip(host or "") else (host or "")
    except Exception:
        return ""
