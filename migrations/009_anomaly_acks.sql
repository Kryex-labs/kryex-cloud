-- 009: Anomaly review state — let an admin mark a finding reviewed instead
-- of it sitting on the Security page forever.
--
-- PROBLEM
-- anomaly.py's five detectors are computed fresh from kryex.audit_events on
-- every page load (see anomaly.py's own docstring on why: no worker
-- infrastructure exists, every feature here is request-driven). That means
-- there is no "finding" ROW anywhere to update — a finding is a value
-- returned from a SQL query, not a record. Once an admin has looked at one
-- and either handled it (revoked the device, confirmed it was a false
-- alarm) there was no way to say so; the exact same finding recomputes and
-- reappears on every refresh until the underlying event ages out of the
-- lookback window on its own, which can be days.
--
-- WHAT THIS ADDS
-- A small table keyed by a content-derived FINGERPRINT of the finding
-- (kind + user_id + evidence, hashed — see anomaly.py's _fingerprint()),
-- not a foreign key to anything, because there is nothing to key against.
-- Recording a row here says "an admin looked at the finding with this exact
-- fingerprint and made a call" — resolved (handled) or dismissed (false
-- positive / benign). The admin API filters these out of the active list
-- and offers them back under a "Reviewed" toggle for audit purposes.
--
-- WHY THIS DOESN'T NEED CLEANUP/TTL LOGIC
-- The fingerprint is derived from the finding's own evidence (timestamps,
-- device ids, counts). Once the underlying audit_events rows age past the
-- detector's lookback window, that exact finding simply stops being
-- produced by run_all() at all — active or reviewed, it drops out of both
-- lists on its own. The ack row is left in place as a permanent, small
-- audit record of the decision itself, which is exactly what you want for
-- "who signed off on this and when," not something to be garbage collected.
--
-- STRICTLY ADDITIVE AND IDEMPOTENT. No existing table or endpoint changes;
-- an org with no acks behaves exactly as before this migration.

create table if not exists kryex.anomaly_acks (
    id          bigint generated always as identity primary key,
    org_id      uuid not null,
    fingerprint text not null,
    kind        text not null,
    status      text not null default 'resolved',   -- 'resolved' | 'dismissed'
    note        text not null default '',
    acted_by    text not null default 'admin',
    acted_at    timestamptz not null default now(),
    unique (org_id, fingerprint)
);

create index if not exists anomaly_acks_org_idx
    on kryex.anomaly_acks(org_id);

comment on table kryex.anomaly_acks is
    'One row per anomaly finding an admin has reviewed, keyed by a content '
    'hash of the finding rather than a foreign key (findings are computed '
    'on demand, not stored). Rows are never auto-deleted, they age out of '
    'visibility naturally once the underlying finding stops recomputing.';
