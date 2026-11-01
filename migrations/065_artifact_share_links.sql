-- 065: Kryex Artifacts — link expiry and the Artifacts list.
--
--   expires_at  the link stops opening after this (null = never). The organization can also cap how long any link
--               lives (orgs.settings.artifacts.max_link_days, app/artifacts.py); that cap is applied on every view,
--               so tightening it in Kryex Admin also shortens links that already exist.
--   listed      the share shows in the Artifacts list on kryexlabs.com/artifacts for the people who may open it
--               (organization and public shares; "specific people" shares always show for the people invited).
--
-- "Reset link" swaps the token on the same row, so the old link stops working at once and the history stays.
--
-- Additive: two nullable / defaulted columns and an index.

alter table kryex.artifact_shares add column if not exists expires_at timestamptz;
alter table kryex.artifact_shares add column if not exists listed boolean not null default false;
alter table kryex.artifact_shares add column if not exists token_reset_at timestamptz;

create index if not exists artifact_shares_listed_idx
    on kryex.artifact_shares (org_id, updated_at desc) where revoked_at is null and listed;
