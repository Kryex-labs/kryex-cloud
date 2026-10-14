-- Own-login sign-ins (Connections, auth_method per_person): wrong logins
-- allowed per one-time link before it is discarded. Additive.
alter table kryex.connection_signin_states add column if not exists attempts int not null default 0;
