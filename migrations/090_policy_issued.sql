-- Signed Kryex Code policy (app/policy.py signed_policy / check_in, docs/POLICY-ENFORCEMENT.md).
-- Every policy hash handed to a person's app is remembered for a day, so the check-in can tell "still on the policy
-- from a few minutes ago" (accepted for a short grace after an admin changes it) from "a policy we never issued" or
-- "one long replaced" (refused: the app is stale or changed).
create table if not exists kryex.policy_issued (
    user_id    uuid        not null,
    hash       text        not null,
    issued_at  timestamptz not null default now(),
    first_at   timestamptz not null default now(),
    primary key (user_id, hash)
);
create index if not exists policy_issued_recent on kryex.policy_issued (user_id, first_at desc);
