-- Kryex Code > Settings > Account: your profile, and the devices you're signed
-- in on (sign any of them out yourself, the way Claude lists its sessions).
-- Additive only.

-- ── Devices: sessions you can end ───────────────────────────────────────────
--   session_id         the sign-in session (Supabase auth.sessions.id) the device
--                      last used to get its license
--   signed_out_at      set when the person signs this device out (from another
--                      device, or by signing out on it); licenses issued before
--                      this stop working on the device's next request
--   signed_out_session the session that was ended; a license request still
--                      carrying it is refused, so the device can't quietly renew
-- Signing in again on the device starts a new session and clears both.
-- Not the same as revoked_at: that one is an admin's block and survives sign-in.
alter table kryex.devices add column if not exists session_id         text;
alter table kryex.devices add column if not exists signed_out_at      timestamptz;
alter table kryex.devices add column if not exists signed_out_session text;

-- ── Profile ─────────────────────────────────────────────────────────────────
-- full_name NULL = never set (filled once from the Google/GitHub/Microsoft
-- account on first read); '' = the person cleared it.
alter table kryex.profiles add column if not exists full_name          text;
alter table kryex.profiles add column if not exists display_name       text not null default '';
alter table kryex.profiles add column if not exists work_role          text not null default '';
alter table kryex.profiles add column if not exists instructions       text not null default '';
alter table kryex.profiles add column if not exists avatar_seeded      boolean not null default false;
alter table kryex.profiles add column if not exists profile_updated_at timestamptz;

-- The photo, kept apart from profiles so every profile read stays small.
-- Resized to 256 px by the app before upload; PNG / JPEG / WebP only.
create table if not exists kryex.profile_avatars (
    user_id    uuid primary key references kryex.profiles(user_id) on delete cascade,
    mime       text not null check (mime in ('image/png', 'image/jpeg', 'image/webp')),
    data       bytea not null,
    updated_at timestamptz not null default now()
);
revoke all on kryex.profile_avatars from anon, authenticated;
