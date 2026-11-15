"""Cloud servers and hosting networks: where Kryex's free models are not given out (app/free_access.py).

A person runs Kryex Code on their own computer. Accounts farmed for Kryex's free models, and the proxy servers that
pool them, run on rented cloud servers (2026-11-01 and 2026-11-15: Amazon Hong Kong). So the free models are withheld
at a first sign-in from a hosting network, and refused per call from one (free_guard setting `block_hosting_calls`).

Sources, refreshed once a day in the background (never on the request path):
  Amazon EC2 (ip-ranges.json), Google Cloud (cloud.json), Oracle Cloud, DigitalOcean, Linode
  + staff-added ranges: Free plan safety > hosting_extra_networks (e.g. a VPN provider's ranges)
Lookups are in memory (sorted ranges + bisect). Until the first download finishes only the staff-added ranges count
(fail-open: an outage at a cloud provider must not take free models away from everyone). Never raises.
"""
import bisect
import ipaddress
import logging
import threading
import time

import requests

log = logging.getLogger("kryex.hosting_networks")

REFRESH_S = 24 * 3600
RETRY_S = 15 * 60
_SOURCES = {
    "Amazon": "https://ip-ranges.amazonaws.com/ip-ranges.json",
    "Google Cloud": "https://www.gstatic.com/ipranges/cloud.json",
    "Oracle Cloud": "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json",
    "DigitalOcean": "https://digitalocean.com/geo/google.csv",
    "Linode": "https://geoip.linode.com/",
}
_LOCK = threading.Lock()
_STATE = {"v4": ([], []), "v6": ([], []), "loaded_at": 0.0, "count": 0, "loading": False, "errors": {}}


def _parse(name: str, text: str) -> list:
    """CIDR strings out of one provider's file."""
    out = []
    if name == "Amazon":
        import json
        j = json.loads(text)
        out += [p["ip_prefix"] for p in j.get("prefixes", []) if p.get("service") == "EC2"]
        out += [p["ipv6_prefix"] for p in j.get("ipv6_prefixes", []) if p.get("service") == "EC2"]
    elif name == "Google Cloud":
        import json
        for p in json.loads(text).get("prefixes", []):
            out.append(p.get("ipv4Prefix") or p.get("ipv6Prefix") or "")
    elif name == "Oracle Cloud":
        import json
        for reg in json.loads(text).get("regions", []):
            out += [c.get("cidr", "") for c in reg.get("cidrs", [])]
    else:                                              # CSV: first column is the range
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                out.append(line.split(",", 1)[0].strip())
    return [c for c in out if c]


def _build(entries: list) -> dict:
    """{v4: (starts, rows), v6: (starts, rows)} with rows (start, end, provider), sorted by start."""
    rows = {4: [], 6: []}
    for cidr, provider in entries:
        try:
            n = ipaddress.ip_network(str(cidr).strip(), strict=False)
        except ValueError:
            continue
        rows[n.version].append((int(n.network_address), int(n.broadcast_address), provider))
    out = {}
    for v, rs in rows.items():
        rs.sort()
        merged = []                                   # overlapping / nested ranges merged: one check per lookup
        for s, e, p in rs:
            if merged and s <= merged[-1][1] + 1:
                if e > merged[-1][1]:
                    merged[-1] = (merged[-1][0], e, merged[-1][2])
            else:
                merged.append((s, e, p))
        out[f"v{v}"] = ([r[0] for r in merged], merged)
    return out


def load(fetch=None) -> int:
    """Download every source and swap the table in. Returns how many ranges are loaded. `fetch` is for tests."""
    fetch = fetch or (lambda url: requests.get(url, timeout=30, headers={"User-Agent": "kryex-cloud"}).text)
    entries, errors = [], {}
    for name, url in _SOURCES.items():
        try:
            entries += [(c, name) for c in _parse(name, fetch(url))]
        except Exception as e:
            errors[name] = str(e)[:200]
    if not entries:
        with _LOCK:
            _STATE["errors"] = errors
        return 0
    table = _build(entries)
    with _LOCK:
        _STATE.update(v4=table["v4"], v6=table["v6"], loaded_at=time.time(), count=len(entries), errors=errors)
    log.info("hosting networks: %s ranges loaded (%s)", len(entries), ", ".join(sorted({n for _, n in entries})))
    return len(entries)


def _refresh_in_background() -> None:
    with _LOCK:
        if _STATE["loading"]:
            return
        _STATE["loading"] = True

    def run():
        try:
            load()
        finally:
            with _LOCK:
                _STATE["loading"] = False

    threading.Thread(target=run, daemon=True, name="kryex-hosting-networks").start()


def provider(ip: str, extra=()) -> str:
    """The hosting provider `ip` belongs to ('' for none, or for anything that isn't an address). `extra`: staff-added
    CIDRs (Free plan safety > hosting_extra_networks), reported as "a hosting network"."""
    try:
        a = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return ""
    if a.is_private or a.is_loopback or a.is_link_local:
        return ""
    age = time.time() - _STATE["loaded_at"]
    if age > REFRESH_S or (not _STATE["count"] and age > RETRY_S):
        _refresh_in_background()
    for e in extra or ():
        try:
            if a in ipaddress.ip_network(str(e).strip(), strict=False):
                return "a hosting network"
        except ValueError:
            continue
    with _LOCK:
        starts, rows = _STATE[f"v{a.version}"]
    i = bisect.bisect_right(starts, int(a)) - 1
    return rows[i][2] if i >= 0 and rows[i][1] >= int(a) else ""


def status() -> dict:
    return {"ranges": _STATE["count"], "loaded_at": _STATE["loaded_at"], "errors": dict(_STATE["errors"])}


def warm() -> None:
    """Start the first download at instance startup (background; requests never wait for it)."""
    _refresh_in_background()
