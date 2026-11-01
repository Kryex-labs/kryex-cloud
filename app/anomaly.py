"""
Anomaly detection over kryex.audit_events + kryex.devices.

WHAT THIS IS
------------
Six heuristics that surface access patterns worth a human looking at. Every
one of them is a QUESTION, not a VERDICT — "does this look like one person,"
answered from timing and device/IP shape, never a definitive "this is an
attacker." Framed and labelled that way throughout, because the device
binding this leans on is identity by IDENTIFIER, not cryptographic proof of
possession (see kryex_gateway.py's own docstring on the client side): someone
who copies both a token and its device.json can still present them together
and would not be caught by any of this. What these detectors catch is the
much more common case — a shared token/config being used carelessly, not a
sophisticated attacker who bothered to clone both files deliberately.

WHY ON-DEMAND, NOT A BACKGROUND JOB
------------------------------------
This service has no worker/queue infrastructure — every existing feature in
this codebase is request-driven, computed fresh from SQL when asked (the
manifest, the usage dashboard, user-overview). Anomaly detection follows the
same shape: cheap, indexed, time-windowed queries run when an admin opens the
page. At real scale a periodic job would be the better shape; nothing here
blocks adding one later, since `run_all()` is already the single entry point
a scheduled task would call instead of a route handler.

WHY THESE FIVE, AND WHY NOTHING ELSE (YET)
--------------------------------------------
Deliberately limited to signals the SCHEMA CAN ACTUALLY SUPPORT TODAY, after
this file's own migration (`auth.token_issued` / `auth.token_issued.blocked`,
added at /license/exchange — see main.py). Before that change there was no
sign-in HISTORY at all: kryex.devices only ever held the CURRENT snapshot,
overwritten on every sign-in, so nothing could be detected FROM it. Anything
requiring data this deployment does not yet capture (geo-IP distance/velocity,
prompt content analysis, cross-org correlation) is out of scope until that
data exists — adding a detector for a signal you can't observe is worse than
not having the detector, because it would either always fire or never fire
and either way teach the admin to ignore this page.
"""
import hashlib
import json
import logging
from datetime import timedelta

log = logging.getLogger("kryex.anomaly")

DEFAULT_WINDOW_HOURS = 24

# Rolling windows per detector. Documented individually below at each
# detector, not just here, because the reasoning differs per signal.
_CONCURRENT_DEVICE_WINDOW_MIN = 30
_IP_CHURN_WINDOW_MIN = 60
_NEW_DEVICE_BURST_HOURS = 24
_NEW_DEVICE_BURST_COUNT = 3
_DENIAL_SPIKE_WINDOW_MIN = 60
_DENIAL_SPIKE_COUNT = 8

SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"


def _fingerprint(kind, user_id, evidence):
    """Stable identity for a finding, derived from its own content rather
    than a database row — findings aren't stored anywhere, they're computed
    fresh from SQL on every call (see module docstring). This is what lets
    an admin "acknowledge" one: kryex.anomaly_acks keys on this value, so
    the same underlying event always resolves to the same ack regardless of
    which page load or window size produced it."""
    payload = json.dumps({"kind": kind, "user_id": user_id, "evidence": evidence},
                          sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]


def _finding(kind, severity, user_id, email, summary, detail, evidence, key=None):
    """key: what identifies the finding when the evidence keeps changing (a growing count) -- defaults to the
    evidence itself."""
    return {
        "kind": kind, "severity": severity,
        "user_id": user_id, "email": email,
        "summary": summary, "detail": detail,
        "evidence": evidence,
        "fingerprint": _fingerprint(kind, user_id or email, evidence if key is None else key),
    }


# ── Detector 1 — concurrent devices ─────────────────────────────────────────
def concurrent_devices(con, org_id: str, hours: int) -> list:
    """Two or more DISTINCT devices signing in for the same person within a
    short window of each other.

    One person owns one laptop most of the time. Two device_ids producing
    `auth.token_issued` within 30 minutes of each other is not proof of
    anything on its own — a phone + a laptop, or someone starting a second
    machine, both look identical to this query — but it is exactly the shape
    a shared token produces: the real owner signs in, and whoever else has the
    token signs in soon after from their own install. Escalated to HIGH only
    when the two sign-ins also came from different IPs, which a single
    person's normal multi-device use is less likely to produce in the same
    half hour.
    """
    rows = con.run(
        """select actor_id, payload->>'device_id' as device_id,
                  payload->>'ip' as ip, ts
             from kryex.audit_events
            where org_id = cast(:org as uuid)
              and kind = 'auth.token_issued'
              and ts > now() - make_interval(hours => :hrs)
              and payload->>'device_id' is not null
              and payload->>'device_id' != ''
            order by actor_id, ts""",
        org=org_id, hrs=hours)

    by_user = {}
    for actor_id, device_id, ip, ts in rows:
        by_user.setdefault(actor_id, []).append((device_id, ip, ts))

    out = []
    window = timedelta(minutes=_CONCURRENT_DEVICE_WINDOW_MIN)
    for actor_id, events in by_user.items():
        events.sort(key=lambda e: e[2])
        for i in range(len(events)):
            for j in range(i + 1, len(events)):
                d1, ip1, t1 = events[i]
                d2, ip2, t2 = events[j]
                if t2 - t1 > window:
                    break
                if d1 == d2:
                    continue
                sev = SEVERITY_HIGH if ip1 != ip2 and ip1 and ip2 else SEVERITY_MEDIUM
                out.append(_finding(
                    "concurrent_devices", sev, None, actor_id,
                    f"Two devices signed in {int((t2 - t1).total_seconds() // 60)} min apart",
                    f"Device {d1[:12]}… ({ip1 or 'unknown IP'}) and "
                    f"{d2[:12]}… ({ip2 or 'unknown IP'}) both issued a "
                    f"license within {_CONCURRENT_DEVICE_WINDOW_MIN} minutes.",
                    {"device_a": d1, "ip_a": ip1, "ts_a": str(t1),
                     "device_b": d2, "ip_b": ip2, "ts_b": str(t2)}))
    return out


# ── Detector 2 — IP churn on one device ─────────────────────────────────────
def ip_churn(con, org_id: str, hours: int) -> list:
    """The SAME device_id signing in from two different IPs within an hour.

    A device_id is generated once and stored locally (kryex_gateway.py's
    device_identity()) -- it does not move between machines on its own. Seeing
    it paired with two different IPs in quick succession means either the
    machine changed networks unusually fast (a VPN reconnect, a laptop moving
    between wifi and a phone hotspot -- both ordinary) or the device_id and
    token were copied somewhere else along with the config file. This
    detector cannot tell those apart; it only says the pairing is worth a
    second look. Medium severity always -- there is no version of this signal
    that is unambiguous enough to call HIGH on its own.
    """
    rows = con.run(
        """select actor_id, payload->>'device_id' as device_id,
                  payload->>'ip' as ip, ts
             from kryex.audit_events
            where org_id = cast(:org as uuid)
              and kind = 'auth.token_issued'
              and ts > now() - make_interval(hours => :hrs)
              and payload->>'device_id' is not null
              and payload->>'device_id' != ''
              and payload->>'ip' is not null
              and payload->>'ip' != ''
            order by payload->>'device_id', ts""",
        org=org_id, hrs=hours)

    by_device = {}
    for actor_id, device_id, ip, ts in rows:
        by_device.setdefault(device_id, []).append((actor_id, ip, ts))

    out = []
    window = timedelta(minutes=_IP_CHURN_WINDOW_MIN)
    for device_id, events in by_device.items():
        events.sort(key=lambda e: e[2])
        for i in range(len(events)):
            for j in range(i + 1, len(events)):
                a1, ip1, t1 = events[i]
                a2, ip2, t2 = events[j]
                if t2 - t1 > window:
                    break
                if ip1 == ip2:
                    continue
                out.append(_finding(
                    "ip_churn", SEVERITY_MEDIUM, None, a1,
                    f"Same device, two IPs within {_IP_CHURN_WINDOW_MIN} min",
                    f"Device {device_id[:12]}… signed in from {ip1} then "
                    f"{ip2} {int((t2 - t1).total_seconds() // 60)} min later.",
                    {"device_id": device_id, "ip_a": ip1, "ts_a": str(t1),
                     "ip_b": ip2, "ts_b": str(t2)}))
                break   # one flag per device pair is enough signal
    return out


# ── Detector 3 — new-device burst ───────────────────────────────────────────
def new_device_burst(con, org_id: str, hours: int) -> list:
    """One person registering an unusually high number of NEW devices in a
    short period.

    Reinstalling, wiping a machine, or trying a fresh VM are all ordinary
    reasons this fires once. Three or more brand-new device_ids for one
    person inside 24 hours is a different shape -- consistent with a token
    and its config being redistributed to several people, each of whom looks
    like "a new device" the first time they sign in. Phrased as worth a look,
    not an accusation, for exactly that reason.
    """
    rows = con.run(
        """select d.user_id::text, p.email, count(*) as n,
                  min(d.first_seen_at) as first_ts, max(d.first_seen_at) as last_ts
             from kryex.devices d
             join kryex.profiles p on p.user_id = d.user_id
            where p.org_id = cast(:org as uuid)
              and d.first_seen_at > now() - make_interval(hours => :hrs)
            group by d.user_id, p.email
           having count(*) >= :n""",
        org=org_id, hrs=max(hours, _NEW_DEVICE_BURST_HOURS), n=_NEW_DEVICE_BURST_COUNT)

    return [
        _finding(
            "new_device_burst", SEVERITY_MEDIUM, uid, email,
            f"{n} new devices in {_NEW_DEVICE_BURST_HOURS}h",
            f"{email} registered {n} previously-unseen devices between "
            f"{first_ts} and {last_ts}.",
            {"count": n, "first_seen": str(first_ts), "last_seen": str(last_ts)})
        for uid, email, n, first_ts, last_ts in rows
    ]


# ── Detector 4 — revoked-device retry ───────────────────────────────────────
def revoked_device_retry(con, org_id: str, hours: int) -> list:
    """An attempt to sign in on a device an admin already revoked.

    The only detector in this file with no ambiguity: license_user() and
    /license/exchange both already refuse this at the API level (see
    main.py), so this is not reporting a security gap -- it is reporting that
    someone TRIED, which the block itself does not surface anywhere an admin
    would see it without this. Always HIGH: there is no benign explanation for
    retrying a device an admin explicitly cut off, only a stale client that
    has not been told to stop trying, or someone actively working around the
    revocation.
    """
    # ONE finding per person and device, however many times it retried: a client that keeps retrying used to put a
    # new HIGH card on the page for every single attempt (hundreds a day). The fingerprint (what an acknowledgement
    # keys on) is the person + device + the day it started, so a growing count doesn't resurface an acknowledged one.
    # Refusals by the free plan's one-account-per-computer rule share the audit kind but carry a `reason` -- nobody
    # revoked anything there; free_device_rule() below reports those.
    rows = _blocked_groups(con, org_id, hours, rule=False)
    return [
        _finding(
            "revoked_device_retry", SEVERITY_HIGH, None, actor_id,
            "Retried a revoked device" + (f" ({n}×)" if n > 1 else ""),
            f"{n} sign-in attempt{'s' if n != 1 else ''} on device {(device_id or '')[:12]}… "
            f"({', '.join(ips) or 'unknown IP'}), which an admin has revoked, between {first_ts} and {last_ts}.",
            {"device_id": device_id, "count": n, "ips": ips, "first_ts": str(first_ts), "last_ts": str(last_ts)},
            key={"device_id": device_id, "since": str(first_ts)[:10]})
        for actor_id, device_id, n, ips, first_ts, last_ts, _reason in rows
    ]


def _blocked_groups(con, org_id: str, hours: int, rule: bool) -> list:
    """Grouped by person + device (+ reason): real revocations (auth.token_issued.blocked, no reason) when rule is
    False; when True, the free plan withholding Kryex's free models (auth.free_models_withheld) plus the sign-ins the
    old device rule refused (auth.token_issued.blocked with a reason, before 2026-11-01)."""
    rows = con.run(
        f"""select actor_id, payload->>'device_id', count(*),
                   array_remove(array_agg(distinct payload->>'ip'), null), min(ts), max(ts),
                   coalesce(payload->>'reason', '')
              from kryex.audit_events
             where org_id = cast(:org as uuid)
               and kind {"in ('auth.token_issued.blocked', 'auth.free_models_withheld')" if rule else "= 'auth.token_issued.blocked'"}
               and ts > now() - make_interval(hours => :hrs)
               and payload->>'reason' is {'not ' if rule else ''}null
             group by actor_id, payload->>'device_id', coalesce(payload->>'reason', '')
             order by max(ts) desc""",
        org=org_id, hrs=hours)
    return [(a, d, int(n), sorted(ips or [])[:5], f, l, r) for a, d, n, ips, f, l, r in rows]


_RULE_TEXT = {"second_account": "the computer already had a free account",
              "device_suspended": "an account that used the computer is suspended",
              "network_blocked": "the network is on the block list",
              "network_limit": "several new free accounts came from the same network today",
              "unofficial_client": "it was created from a client that isn't Kryex Code",
              "not_kryex_code": "the client isn't Kryex Code (a proxy or script)",
              "rate_abuse": "it kept flooding the free models after being asked to slow down (paused for a few hours)",
              "rate_abuse_repeat": "it flooded the free models again after two pauses this week (off until staff look)"}


def free_device_rule(con, org_id: str, hours: int) -> list:
    """The free plan withheld Kryex's free models from a new account (app/free_access.py; the account itself works
    with the person's own model or key). Not necessarily abuse (a family computer, an office network): MEDIUM, one
    finding per person + device + reason."""
    rows = _blocked_groups(con, org_id, hours, rule=True)
    return [
        _finding(
            "free_device_rule", SEVERITY_MEDIUM, None, actor_id,
            ("Sign-in refused: not Kryex Code" if reason == "not_kryex_code"
             else "Free plan: free models withheld from a new account") + (f" ({n}×)" if n > 1 else ""),
            (f"{actor_id} was refused a licence because {_RULE_TEXT[reason]} ({n} time{'s' if n != 1 else ''}, "
             f"{', '.join(ips) or 'unknown IP'}, {first_ts} – {last_ts})." if reason == "not_kryex_code" else
             f"{actor_id} didn't get Kryex's free models (device {(device_id or '')[:12]}…) because "
             f"{_RULE_TEXT.get(reason, reason)} ({n} time{'s' if n != 1 else ''}, {', '.join(ips) or 'unknown IP'}, "
             f"{first_ts} – {last_ts}). The account works with its own model or key."),
            {"device_id": device_id, "reason": reason, "count": n, "ips": ips,
             "first_ts": str(first_ts), "last_ts": str(last_ts)},
            key={"device_id": device_id, "reason": reason, "since": str(first_ts)[:10]})
        for actor_id, device_id, n, ips, first_ts, last_ts, reason in rows
    ]


def license_tamper(con, org_id: str, hours: int) -> list:
    """A desktop reported that its license failed the local signature check
    (POST /license/tamper). Always HIGH: an edited or forged license only
    happens on purpose, or because something on that machine rewrote it.
    """
    rows = con.run(
        """select actor_id, payload->>'device_id', payload->>'summary',
                  payload->>'reason', ts
             from kryex.audit_events
            where org_id = cast(:org as uuid)
              and kind = 'license.tamper_detected'
              and ts > now() - make_interval(hours => :hrs)
            order by ts desc""",
        org=org_id, hrs=hours)
    return [
        _finding(
            "license_tamper", SEVERITY_HIGH, None, actor_id,
            "License tampering detected",
            f"{summary or 'The license failed its signature check'} "
            f"(device {(device_id or 'unknown')[:12]}…).",
            {"device_id": device_id, "reason": reason, "ts": str(ts)})
        for actor_id, device_id, summary, reason, ts in rows
    ]


# ── Detector 5 — denial spike ────────────────────────────────────────────────
def denial_spike(con, org_id: str, hours: int) -> list:
    """One person accumulating an unusually high number of policy DENIALS in
    a short window.

    Uses data that already existed before this file -- every governed call
    the Gateway refuses lands as a `tool.decision` / deny event (see
    gateway.py). A handful of denials over a day is normal (someone probing
    what they have access to, or a stale grant). A burst of 8+ within an hour
    looks more like systematic probing for whatever IS reachable, whether by
    a curious user or an agent doing it on someone's behalf.
    """
    rows = con.run(
        """select actor_id, count(*) as n, min(ts) as first_ts, max(ts) as last_ts
             from kryex.audit_events
            where org_id = cast(:org as uuid)
              and kind = 'tool.decision'
              and payload->>'decision' in ('deny', 'denied')
              and ts > now() - make_interval(hours => :hrs)
            group by actor_id
           having count(*) >= :n
            order by n desc""",
        org=org_id, hrs=hours, n=_DENIAL_SPIKE_COUNT)

    out = []
    window = timedelta(minutes=_DENIAL_SPIKE_WINDOW_MIN)
    for actor_id, n, first_ts, last_ts in rows:
        # The aggregate query above spans the whole lookback window, which can
        # be much wider than the window that actually matters -- 8 denials
        # spread evenly across 24h is unremarkable; 8 in one hour is not. This
        # keeps the SQL simple (one group-by, no window functions) and does
        # the tighter check in Python against the already-small result set.
        if last_ts - first_ts <= window:
            out.append(_finding(
                "denial_spike", SEVERITY_MEDIUM if n < _DENIAL_SPIKE_COUNT * 2 else SEVERITY_HIGH,
                None, actor_id,
                f"{n} access denials in under {_DENIAL_SPIKE_WINDOW_MIN} min",
                f"{actor_id} hit {n} policy denials between {first_ts} and {last_ts}.",
                {"count": n, "first_ts": str(first_ts), "last_ts": str(last_ts)}))
    return out


_DETECTORS = [
    concurrent_devices, ip_churn, new_device_burst,
    revoked_device_retry, free_device_rule, denial_spike, license_tamper,
]


def run_all(con, org_id: str, hours: int = DEFAULT_WINDOW_HOURS) -> list:
    """Run every detector and return findings sorted worst-first.

    A single detector's failure must not take the whole page down -- each is
    wrapped individually, and a failure is reported as its own finding rather
    than silently reducing coverage. Silently returning fewer findings than
    were actually there is exactly the kind of quiet-wrong-answer this whole
    project has spent effort eliminating elsewhere; it does not get a pass
    here just because it is a "nice to have" feature.
    """
    findings = []
    for fn in _DETECTORS:
        try:
            findings.extend(fn(con, org_id, hours))
        except Exception as exc:
            findings.append(_finding(
                "detector_error", SEVERITY_MEDIUM, None, "system",
                f"{fn.__name__} could not run",
                f"{type(exc).__name__}: {exc}", {}))

    findings = _drop_handled(con, findings)
    order = {SEVERITY_HIGH: 0, SEVERITY_MEDIUM: 1}
    findings.sort(key=lambda f: order.get(f["severity"], 9))
    return findings


def _drop_handled(con, findings: list) -> list:
    """Findings about an account that is already blocked or suspended are done: staff acted, and keeping them on the
    page only buries what still needs a look. An attacker's 100+ blocked throwaway accounts put 2,500 such findings in
    the inbox on 2026-11-01. Findings with no actor (detector errors, system) are always kept. Never raises."""
    actors = {str(f.get("email") or "").lower() for f in findings if f.get("email")}
    actors.discard("system")
    if not actors:
        return findings
    try:
        handled = {r[0] for r in con.run(
            """select lower(value) from kryex.blocked_identities where kind = 'email' and lower(value) = any(:a)
               union
               select lower(p.email) from kryex.profiles p where p.status <> 'active' and lower(p.email) = any(:a)""",
            a=sorted(actors))}
    except Exception as exc:
        log.warning("anomaly: could not check handled actors: %s", exc)
        return findings
    if not handled:
        return findings
    return [f for f in findings if str(f.get("email") or "").lower() not in handled]
