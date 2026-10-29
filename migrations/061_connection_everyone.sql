-- 061: "Everyone in the organization" access on a connection.
--
-- everyone_capability: when set, every member of the connection's org has this capability on it (read / write / admin),
--                      current members and anyone who joins later, with no per-person grant rows. It resolves exactly
--                      like a connection-level grant (app/policy.py), so a person's own explicit "none" grant, or a more
--                      specific tool grant, still wins. null = only the people and groups granted it (as before).
--
-- Additive: one nullable column, nothing existing changes meaning.

alter table kryex.connections add column if not exists everyone_capability text;
alter table kryex.connections drop constraint if exists connections_everyone_capability_check;
alter table kryex.connections add constraint connections_everyone_capability_check
    check (everyone_capability is null or everyone_capability in ('read', 'write', 'admin'));
