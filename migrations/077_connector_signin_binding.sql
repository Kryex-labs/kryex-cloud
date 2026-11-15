-- 077: a personal connector's sign-in (connector_oauth_states) is tied to the network that started it
-- (app/connectors.py). 2026-11-15 audit: someone could start connecting a connector to THEIR Kryex account, send the
-- provider's authorize link to a victim, and the victim's GitHub / Google / ... would land on the attacker's account.
-- A callback from another network first shows "Connect <X> to the Kryex account j***@...?" before anything is stored.
-- Rows from before this (empty) keep the old behaviour until they expire (minutes).
alter table kryex.connector_oauth_states add column if not exists creator_net text not null default '';
