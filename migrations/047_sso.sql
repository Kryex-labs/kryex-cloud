-- 047: per-organization enterprise single sign-on (OpenID Connect).
-- Microsoft Entra ID, Okta, Google Workspace, or any standard OIDC provider.
-- See app/sso.py. Additive only: new tables, nothing existing changes.

-- One SSO setup per organization. client_secret is sealed with the org's own
-- data key (crypto_vault.seal_value) -- never stored in plain text.
create table if not exists kryex.sso_configs (
    org_id              uuid primary key references kryex.orgs(id) on delete cascade,
    provider            text not null check (provider in ('entra', 'okta', 'google', 'oidc')),
    issuer              text not null default '',
    tenant_id           text not null default '',
    client_id           text not null default '',
    client_secret       text not null default '',
    enabled             boolean not null default false,
    require_sso         boolean not null default false,
    jit_provisioning    boolean not null default true,
    auto_create_groups  boolean not null default false,
    groups_claim        text not null default 'groups',
    roles_claim         text not null default 'roles',
    title_claim         text not null default '',
    updated_at          timestamptz not null default now(),
    updated_by          text not null default ''
);

-- Email domains an organization has PROVEN it owns (DNS TXT record). A domain
-- belongs to at most one organization; SSO can't be switched on without one.
create table if not exists kryex.sso_domains (
    domain        text primary key,
    org_id        uuid not null references kryex.orgs(id) on delete cascade,
    verify_token  text not null,
    verified_at   timestamptz,
    created_at    timestamptz not null default now()
);
create index if not exists sso_domains_org_idx on kryex.sso_domains(org_id);

-- Identity-provider groups / app roles / job-title rules -> Kryex groups.
-- Applied on every SSO sign-in.
create table if not exists kryex.sso_group_mappings (
    id           bigserial primary key,
    org_id       uuid not null references kryex.orgs(id) on delete cascade,
    kind         text not null check (kind in ('group', 'role', 'title')),
    match_value  text not null,
    group_id     uuid not null references kryex.groups(id) on delete cascade,
    created_at   timestamptz not null default now(),
    unique (org_id, kind, match_value, group_id)
);
create index if not exists sso_group_mappings_org_idx on kryex.sso_group_mappings(org_id);

-- The provider's own stable user id (issuer + subject) bound to one Kryex
-- user, so a renamed or recycled email address can't take over an account.
create table if not exists kryex.sso_identities (
    issuer         text not null,
    subject        text not null,
    org_id         uuid not null references kryex.orgs(id) on delete cascade,
    user_id        uuid not null,
    email          text not null,
    created_at     timestamptz not null default now(),
    last_login_at  timestamptz not null default now(),
    primary key (issuer, subject)
);
create index if not exists sso_identities_user_idx on kryex.sso_identities(user_id);

-- One in-flight sign-in (nonce + PKCE verifier), single use, 15-minute life.
create table if not exists kryex.sso_login_attempts (
    id             text primary key,
    desktop_state  text not null,
    org_id         uuid not null references kryex.orgs(id) on delete cascade,
    nonce          text not null,
    code_verifier  text not null,
    email_hint     text not null default '',
    created_at     timestamptz not null default now()
);

-- Sessions that were created through SSO. "Require SSO" admits only these
-- (a refreshed token keeps its session id, so they stay valid).
create table if not exists kryex.sso_sessions (
    session_id  text primary key,
    user_id     uuid not null,
    org_id      uuid not null references kryex.orgs(id) on delete cascade,
    created_at  timestamptz not null default now()
);
create index if not exists sso_sessions_user_idx on kryex.sso_sessions(user_id);

revoke all on kryex.sso_configs, kryex.sso_domains, kryex.sso_group_mappings,
              kryex.sso_identities, kryex.sso_login_attempts, kryex.sso_sessions
    from anon, authenticated;
revoke all on sequence kryex.sso_group_mappings_id_seq from anon, authenticated;
