-- 064: full network blocks on kryex.blocked_identities.
--
--   kind 'ip'      (unchanged) no Kryex free models from that IP; people's own models and keys keep working
--   kind 'ip_all'  (new) every request from that IP is refused -- for a network that attacked or flooded Kryex's
--                  servers. Set by Kryex staff, or automatically for an hour by app/free_guard.py.
--   expires_at     (new) when a block ends by itself; null = until removed.
--
-- Additive: the kind check gains one value, one nullable column.

alter table kryex.blocked_identities drop constraint if exists blocked_identities_kind_check;
alter table kryex.blocked_identities add constraint blocked_identities_kind_check check (kind in ('email', 'ip', 'ip_all'));
alter table kryex.blocked_identities add column if not exists expires_at timestamptz;
