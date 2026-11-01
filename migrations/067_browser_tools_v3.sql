-- 067: browser tools v3 -- the page-tool actions the person has in the Browser pane, for the agent as well.
--   list_devices (read)     the shared device catalogue
--   annotate (read)         arrows / boxes / labels drawn on a screenshot, never on the site
--   apply_style (write)     a visual preview of CSS / text changes on the live page
--   clear_site_data (write) this browser's cookies and storage for the current site
-- Same shape as 066: added to every existing browser connection, idempotent, an admin's existing row is left alone.

insert into kryex.connection_tools (connection_id, tool_name, description, schema_json, op_class, status)
select c.id, t.tool_name, t.description, '{"type": "object", "properties": {}}'::jsonb, t.op_class, 'active'
  from kryex.connections c
 cross join (values
   ('list_devices',    'List the device catalogue (phones, tablets, desktops with exact sizes).', 'read'),
   ('annotate',        'Draw arrows, boxes and labels on a screenshot of the current page (never on the site).', 'read'),
   ('apply_style',     'Preview CSS or text changes on the live page (a reload drops them).', 'write'),
   ('clear_site_data', 'Clear this browser''s cookies and storage for the current site, then reload.', 'write')
 ) as t(tool_name, description, op_class)
 where c.type = 'browser_mcp'
on conflict (connection_id, tool_name) do nothing;
