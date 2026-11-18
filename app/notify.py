"""Notification emails: welcome, new-device sign-in, request decisions, plan / account changes, admin alerts.

How mail leaves: kryex-cloud runs where outbound SMTP is blocked, so it makes one HTTPS call to kryex-admin's
/api/admin/send-notification (which sends through the same Hostinger account as invites and sign-up codes). The words live
in kryex-admin's lib/notify-mail.js; this module decides WHO gets WHAT and WHEN, and it is built so that it can never get
in the way of the thing that triggered it:

  * never raises, and never blocks a request: sends run on a background thread -- or, on Cloud Run with request-based
    billing, as Cloud Tasks pushed back to this service (app/background.py), retried with backoff if a send fails;
  * never sends the same thing twice: a (recipient, kind, ref) row in kryex.email_log is claimed first, and a failed send
    releases the claim so the next natural moment can retry;
  * never floods: every kind has a hard per-recipient cap per 24 hours;
  * never mails test / reserved addresses (`.invalid`, `.test`, `example.*` ...), so fixtures and demos stay silent;
  * one switch turns it all off: NOTIFICATIONS_DISABLED=1.

Emails carry model NAMES and facts. The one exception is a request for more usage: the admin deciding it needs to
see where the person stands (used / limit / reset), and the person is told what they were given ("+500k tokens until
18:00 UTC", "a new limit of 2M") -- that IS the answer to their request.
"""
import logging
import os
import threading
from datetime import datetime, timezone

import requests

from .main import db

log = logging.getLogger("kryex.notify")

INTERNAL_EMAIL_SECRET = os.environ.get("INTERNAL_EMAIL_SECRET", "")
KRYEX_ADMIN_URL = os.environ.get("KRYEX_ADMIN_URL", "https://kryex-admin.vercel.app")
DISABLED = os.environ.get("NOTIFICATIONS_DISABLED", "") == "1"
INLINE = False                # tests run sends synchronously so they can assert on them
ALLOW_TEST_DOMAINS = False    # tests deliver to `.invalid` addresses through a fake transport

_TEST_SUFFIXES = (".invalid", ".test", ".example", ".localhost", ".local")
_TEST_DOMAINS = {"example.com", "example.org", "example.net", "localhost"}

# Hard cap per recipient per 24 hours, by kind. Dedupe by `ref` handles "the same event twice"; this handles floods.
CAPS = {"status_confirm": 3, "status_update": 40, "welcome": 1, "new_device": 5, "request_approved": 30, "request_declined": 30, "model_access": 30, "limit_raised": 30, "plan_changed": 10,
        "account_status": 10, "device_revoked": 10, "admin_request": 60, "feedback": 200,
        "feedback_reply": 30, "connector_incident": 50, "license_tamper": 20, "new_signup": 300, "signup_digest": 48, "model_incident": 50,
        "limit_reached": 6, "budget_alert": 4, "device_blocked": 3, "device_rule_block": 100,
        "artifact_shared": 40, "session_shared": 40, "free_models_off": 3, "free_models_on": 3, "staff_message": 5, "free_circuit": 10, "network_blocked": 100,
        "connector_linked": 20, "connector_linked_elsewhere": 5,
        "policy_repeated_blocks": 20, "policy_tamper": 20}

SENT, SKIPPED, FAILED = "sent", "skipped", "failed"


def suppressed(addr: str) -> bool:
    a = (addr or "").strip().lower()
    if "@" not in a:
        return True
    dom = a.rsplit("@", 1)[1]
    if ALLOW_TEST_DOMAINS:
        return False
    return dom in _TEST_DOMAINS or dom.endswith(_TEST_SUFFIXES)


def _post(kind: str, to: str, data: dict) -> bool:
    """The one network call. Kept tiny so tests can replace it."""
    r = requests.post(f"{KRYEX_ADMIN_URL}/api/admin/send-notification",
                      headers={"X-Internal-Secret": INTERNAL_EMAIL_SECRET},
                      json={"to": to, "kind": kind, "data": data}, timeout=12)
    if r.status_code != 200:
        log.warning("notification %s -> mail route answered %s: %s", kind, r.status_code, r.text[:200])
    return r.status_code == 200


def send(kind: str, to: str, data: dict, ref: str = "") -> str:
    """Send one notification now. Returns 'sent', 'skipped' (suppressed, capped, duplicate, disabled) or 'failed'.
    Never raises."""
    try:
        to = (to or "").strip().lower()
        if DISABLED or not INTERNAL_EMAIL_SECRET and not INLINE:
            return SKIPPED
        if suppressed(to):
            return SKIPPED
        cap = CAPS.get(kind, 20)
        with db() as con:
            n = con.run("""select count(*) from kryex.email_log
                            where to_email = :e and kind = :k and created_at > now() - interval '24 hours'""",
                        e=to, k=kind)[0][0]
            if n >= cap:
                log.info("notification %s to %s skipped: daily cap %s reached", kind, to, cap)
                return SKIPPED
            row = con.run("""insert into kryex.email_log (to_email, kind, ref) values (:e, :k, :r)
                             on conflict (to_email, kind, ref) where ref <> '' do nothing returning id""",
                          e=to, k=kind, r=ref or "")
            if not row:
                return SKIPPED                       # this exact event was already sent (or is being sent)
            claim = row[0][0]
        try:
            ok = bool(_post(kind, to, data))
        except Exception as e:                       # network down, admin app unreachable, ...
            log.warning("notification %s to %s failed: %s", kind, to, e)
            ok = False
        with db() as con:
            if ok:
                con.run("update kryex.email_log set status = 'sent' where id = :i", i=claim)
            else:
                con.run("delete from kryex.email_log where id = :i", i=claim)   # release: the next moment can retry
        return SENT if ok else FAILED
    except Exception as e:
        log.warning("notification %s could not be attempted: %s", kind, e)
        return FAILED


def _run(fn, *a, **kw):
    if INLINE:
        return fn(*a, **kw)
    from . import background as _bg
    name = next((k for k, v in TASKS.items() if v is fn), None)
    if name and _bg.tasks_enabled() and _bg.enqueue(name, list(a), dict(kw)):
        return None
    threading.Thread(target=lambda: _safe(fn, *a, **kw), daemon=True, name="kryex-notify").start()
    return None


def _safe(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except Exception as e:
        log.warning("notification worker failed: %s", e)
        return None


def send_async(kind: str, to: str, data: dict, ref: str = ""):
    """Fire and forget: the caller is never slowed down by mail."""
    return _run(send, kind, to, data, ref)


# ── Who, and what to tell them ────────────────────────────────────────────────
def _welcome_worker(user_id: str, email: str, free_state: dict | None = None):
    """The first-ever sign-in of a new account. profiles.welcome_sent_at was already set by the caller (the claim);
    if the send really fails it is cleared again so the next sign-in tries once more."""
    from . import quota as _quota
    try:
        with db() as con:
            snap = _quota.limits_snapshot(con, user_id)
        names = [m["display_name"] for m in (snap or {}).get("models", [])]
    except Exception as e:
        log.warning("welcome: could not read the user's models: %s", e)
        names = []
    # Created without Kryex's free models (app/free_access.py): a welcome to Kryex Code with their own model or key, and
    # one line on why, instead of a list of models they can't use.
    fs = free_state or {}
    if fs.get("off"):
        from . import free_access as _free_access
        data = {"models": [], "free_models_off": _free_access.message(fs), "free_models_reason": fs.get("reason") or "staff",
                "free_models_other": fs.get("other") or ""}
    else:
        data = {"models": [{"name": n} for n in names]}
    res = send("welcome", email, data, ref="welcome")
    if res == FAILED:
        try:
            with db() as con:
                con.run("update kryex.profiles set welcome_sent_at = null where user_id = cast(:u as uuid)", u=user_id)
        except Exception:
            pass


def on_sign_in(con, user_id: str, email: str, device_id: str, meta: dict, ip: str, is_new_device: bool):
    """Called from /license/exchange after the licence is decided. Schedules at most a welcome and a new-device alert.
    Never raises; nothing here can change what the sign-in returns."""
    try:
        if DISABLED:
            return
        claimed = con.run("""update kryex.profiles set welcome_sent_at = now()
                              where user_id = cast(:u as uuid) and welcome_sent_at is null returning user_id""", u=user_id)
        if claimed:
            free_state = {}
            try:
                from . import free_access as _free_access
                free_state = _free_access.get(con, user_id)      # read here: same transaction as the decision
            except Exception:
                pass
            _run(_welcome_worker, user_id, email, free_state)
            return          # their first device is covered by the welcome; no "new device" email on top of it
        if is_new_device and device_id:
            prior = con.run("select count(*) from kryex.devices where user_id = cast(:u as uuid) and device_id <> :d",
                            u=user_id, d=device_id)[0][0]
            if prior >= 1:
                send_async("new_device", email, {
                    "device_label": meta.get("label") or "", "platform": meta.get("platform") or "",
                    "app_version": meta.get("app_version") or "", "ip": ip or "",
                    "time_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}, ref=device_id)
    except Exception as e:
        log.warning("on_sign_in notifications skipped: %s", e)


def user_email(con, user_id: str) -> str:
    r = con.run("select email from kryex.profiles where user_id = cast(:u as uuid)", u=user_id)
    return (r[0][0] if r else "") or ""


def model_name(con, key: str) -> str:
    r = con.run("select display_name from kryex.gateway_models where key = :k", k=key)
    return (r[0][0] if r else "") or key


def request_answered(con, user_id: str, model_key: str, request_id, approved: bool, detail: str = "",
                     reason: str = "", kind: str = "access"):
    """A model request (access, or more usage) was answered by an admin. `detail` says what they were given,
    `reason` why it was declined (both shown as written)."""
    try:
        email = user_email(con, user_id)
        name = model_name(con, model_key)
        sk = "usage" if kind == "more_usage" else "model"
        if approved:
            send_async("request_approved", email, {"subject_kind": sk, "name": name, "detail": detail}, ref=f"modelreq-{request_id}")
        else:
            send_async("request_declined", email, {"subject_kind": sk, "name": name, "reason": reason or ""},
                       ref=f"modelreq-{request_id}")
    except Exception as e:
        log.warning("request_answered skipped: %s", e)


def model_access(con, user_id: str, model_key: str):
    """An admin added a model to this account and no request of theirs was waiting for it."""
    try:
        send_async("model_access", user_email(con, user_id), {"name": model_name(con, model_key)})
    except Exception as e:
        log.warning("model_access skipped: %s", e)


def limit_raised(con, user_id: str, model_key: str):
    """An admin raised this user's limit on a model, unasked (a raise that answers a request is 'request approved')."""
    try:
        send_async("limit_raised", user_email(con, user_id), {"name": model_name(con, model_key)})
    except Exception as e:
        log.warning("limit_raised skipped: %s", e)


def approval_answered(con, approval_id: int, requested_by: str, kind: str, subject: dict, approved: bool, capability: str = ""):
    """An MCP / database / browser access request, or a held agent action, was decided."""
    try:
        email = user_email(con, requested_by)
        name = (subject or {}).get("connection") or (subject or {}).get("tool") or "the requested access"
        sk = "action" if kind == "action_approval" else "access"
        if approved:
            detail = "" if sk == "action" else (f"You now have {capability} access." if capability else "")
            send_async("request_approved", email, {"subject_kind": sk, "name": name, "detail": detail}, ref=f"approval-{approval_id}")
        else:
            send_async("request_declined", email, {"subject_kind": sk, "name": name}, ref=f"approval-{approval_id}")
    except Exception as e:
        log.warning("approval_answered skipped: %s", e)


def admins_of(con, org_id: str) -> list:
    rows = con.run("select distinct lower(email) from kryex.admins where org_id = cast(:o as uuid) and status = 'active'", o=org_id)
    return [r[0] for r in rows if r[0]]


def tell_admins(con, org_id: str, data: dict, ref: str):
    """A user asked for something. Every active admin of the org that can decide it gets one email."""
    try:
        for addr in admins_of(con, org_id):
            send_async("admin_request", addr, data, ref=ref)
    except Exception as e:
        log.warning("tell_admins skipped: %s", e)


def usage_line(usage) -> str:
    """'Used 480k of 500k tokens (96%) · resets 2026-10-19 18:00 UTC' -- or '' when not known."""
    try:
        from . import quota as _q
        used, limit = int(usage.get("used") or 0), int(usage.get("limit") or 0)
        when = usage.get("reset_at")
        when = when.strftime("%Y-%m-%d %H:%M UTC") if hasattr(when, "strftime") else str(when or "")
        if not limit:
            return f"Used {_q.fmt_tokens(used)} tokens (no limit)"
        pct = min(100, round(used * 100 / limit))
        return f"Used {_q.fmt_tokens(used)} of {_q.fmt_tokens(limit)} tokens ({pct}%)" + (f" · resets {when}" if when else "")
    except Exception:
        return ""


def new_model_request(con, user_id: str, email: str, org_id: str, model_key: str, request_id,
                      kind: str | None = None, note: str = "", usage: dict | None = None):
    """kind None = a database without migration 054 (the email reads as before)."""
    data = {"request_type": "model" if kind is None else ("more_usage" if kind == "more_usage" else "model_access"),
            "user_email": email, "name": model_name(con, model_key), "request_id": request_id}
    if note:
        data["reason"] = note
    if usage:
        data["detail"] = usage_line(usage)
    tell_admins(con, org_id, data, ref=f"modelreq-{request_id}")


def new_approval(con, approval_id, user):
    """Called right after an approvals row is inserted (a held agent action, or a request for connection access)."""
    try:
        row = con.run("select kind, subject, org_id::text, requested_by::text from kryex.approvals where id = :i", i=approval_id)
        if not row:
            return
        kind, subject, org_id, uid = row[0]
        subject = subject if isinstance(subject, dict) else {}
        email = (user or {}).get("email") or user_email(con, uid)
        what = subject.get("sql") or subject.get("url") or subject.get("query") or ""
        if kind == "action_approval":
            data = {"request_type": "action", "user_email": email, "name": subject.get("tool") or "an agent action",
                    "detail": f"On {subject.get('connection') or 'a connection'} ({subject.get('op_class') or 'write'}).",
                    "what": str(what)[:300]}
        else:
            data = {"request_type": "access", "user_email": email, "name": subject.get("connection") or "a connection",
                    "detail": subject.get("capability") or "read", "reason": subject.get("reason") or ""}
        # The console opens straight on this request (Connections > that connection > Access).
        data["approval_id"] = approval_id
        data["connection_id"] = subject.get("connection_id") or ""
        tell_admins(con, org_id, data, ref=f"approval-{approval_id}")
    except Exception as e:
        log.warning("new_approval skipped: %s", e)


def limit_reached(email: str, data: dict, ref: str = ""):
    """A Kryex model's limit is used up for now: what they can still use right away, top-ups, when it restores, and a short
    guide to which model to use for what (kryex-admin notify-mail.js "limit_reached"). One per model per window (ref)."""
    if email:
        send_async("limit_reached", email, data, ref=ref)


def plan_changed(email: str, plan: str, until: str = "", source: str = "admin"):
    send_async("plan_changed", email, {"plan": plan, "until": until, "source": source})


def account_status(email: str, status: str, ref: str = "", reason: str = ""):
    """Suspended / active again. `reason` (optional, staff's words) is said in the email, with how to reach support."""
    send_async("account_status", email, {"status": status, "reason": (reason or "")[:500],
                                         "support": os.environ.get("KRYEX_SUPPORT_EMAIL", "support@kryexlabs.com")}, ref=ref)


def device_revoked(email: str, label: str):
    send_async("device_revoked", email, {"device_label": label})      # no ref: a device can be revoked, restored and revoked again


# Jobs that may run as a queued Cloud Task (background.enqueue / POST /internal/tasks/notify), by name.
# Only these, and only with JSON arguments: a task names one of them, never arbitrary code.
TASKS = {"send": send, "welcome": _welcome_worker}
