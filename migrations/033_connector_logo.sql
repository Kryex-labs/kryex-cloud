-- Connector logos, uploaded by a platform admin in the Connector catalog and
-- shown by Kryex Code (Settings > Connectors) and the admin console. Stored
-- inline as a data: URL (PNG / JPEG / WebP / SVG, size-capped server-side)
-- so adding a connector needs no file hosting and no desktop release.
-- Rendered only through <img>, which never runs script inside an SVG.
alter table kryex.connector_catalog add column if not exists logo text not null default '';
