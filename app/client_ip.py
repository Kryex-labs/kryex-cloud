"""The real client IP of a request, the ONE way every guard reads it.

X-Forwarded-For is a list the client can start ("8.8.8.8, ...") and each proxy on the way appends to. The trustworthy
client address is therefore found by walking from the RIGHT and skipping our own infrastructure -- the Google load
balancer in front of auth.kryexlabs.com (it appends its own address, 34.107.225.42) and Google's front-end ranges. The
first address that is NOT ours is the client.

Two live incidents on 2026-11-01 shaped this:
  * reading the FIRST entry let an attacker pick his own IP by sending `X-Forwarded-For: 8.8.8.8` and walk past the
    network block and the per-IP limits;
  * reading the LAST entry returned the load balancer's address for EVERY user of the custom domain, so the attacker's
    refused requests were counted against it, the auto-blocker blocked it, and every real user was locked out.

KRYEX_TRUSTED_PROXIES (comma-separated IPs or CIDRs) replaces the default list below.
"""
import ipaddress
import os

_DEFAULT_TRUSTED = "34.107.225.42,35.191.0.0/16,130.211.0.0/22"
_TRUSTED = []
for _t in (os.environ.get("KRYEX_TRUSTED_PROXIES") or _DEFAULT_TRUSTED).split(","):
    _t = _t.strip()
    if _t:
        try:
            _TRUSTED.append(ipaddress.ip_network(_t, strict=False))
        except ValueError:
            pass


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def is_trusted_proxy(ip: str) -> bool:
    """Our own infrastructure (load balancer, Google front ends): never a client, never to be blocked."""
    try:
        a = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return False
    return any(a in n for n in _TRUSTED)


def _xff_hops(request) -> list:
    # A proxy may append as a SECOND header line instead of joining with a comma; headers.get() returns only the first
    # line, so read every line.
    getlist = getattr(request.headers, "getlist", None)
    lines = getlist("x-forwarded-for") if getlist else [request.headers.get("x-forwarded-for") or ""]
    return [h.strip() for v in lines if v for h in v.split(",") if h.strip()]


def all_hops(request) -> list:
    """Every client-side IP literal in X-Forwarded-For plus the socket peer, minus our own infrastructure -- for a BLOCK
    decision, where any of them being a fully blocked network is enough."""
    if request is None:
        return []
    try:
        hops = [h for h in _xff_hops(request) if _is_ip(h) and not is_trusted_proxy(h)]
        host = request.client.host if request.client else ""
        if host and _is_ip(host) and not is_trusted_proxy(host):
            hops.append(host)
        return hops
    except Exception:
        return []


def client_ip(request) -> str:
    """The client's address: the right-most X-Forwarded-For entry that isn't our own infrastructure ("" if none)."""
    if request is None:
        return ""
    try:
        for h in reversed(_xff_hops(request)):
            if _is_ip(h) and not is_trusted_proxy(h):
                return h
        host = request.client.host if request.client else ""
        if host and _is_ip(host) and not is_trusted_proxy(host):
            return host
        return ""
    except Exception:
        return ""
