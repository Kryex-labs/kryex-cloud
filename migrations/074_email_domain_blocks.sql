-- 074: block a whole email domain (kind 'email_domain'), e.g. one an attacker owns and mints addresses on.
-- A blocked domain covers its subdomains too (x.fldubai.com is covered by fldubai.com); app/user_admin.is_blocked.
-- 2026-11-15: luna-ai.shop -- 23 scripted sign-ups from Hong Kong cloud servers, same actor as 2026-11-01 (fldubai.com).
alter table kryex.blocked_identities drop constraint if exists blocked_identities_kind_check;
alter table kryex.blocked_identities add constraint blocked_identities_kind_check
    check (kind in ('email', 'ip', 'ip_all', 'email_domain'));
