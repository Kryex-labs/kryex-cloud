-- 024: idempotent report sending.
--
-- The desktop app now queues a report on the user's machine and keeps retrying in the background until it gets through.
-- A retry after a timeout may repeat a report the server already stored, so each report carries a client-made id and a
-- repeat is recognised instead of stored (and e-mailed) twice. NULL for reports sent by older app versions.
-- Additive: one nullable column and a partial unique index on a small table.

alter table kryex.feedback
    add column if not exists client_id text;

create unique index if not exists feedback_client_id_idx
    on kryex.feedback (user_id, client_id) where client_id is not null;
