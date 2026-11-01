-- 066: browser tools v2 -- every governed browser connection gets the new browser actions as tools.
--
-- Kryex Code's browser can now press keys, hover, scroll, emulate devices (phone / tablet / desktop), check a page
-- across devices, go back / forward / reload, wait for text and inspect elements. A browser connection's tools are
-- rows in kryex.connection_tools, written when the connection was created (app/org_api.py BROWSER_TOOL_DEFS), so
-- connections made before this would answer "unknown tool" for the new actions -- and press_key / scroll were never
-- added at all. This adds the missing rows to every existing browser connection, active, with the same op class the
-- policy classifier uses (app/policy.py: press_key / hover = write, the rest = read).
--
-- Additive and idempotent: an existing row (same connection + tool) is left exactly as the admin set it.

insert into kryex.connection_tools (connection_id, tool_name, description, schema_json, op_class, status)
select c.id, t.tool_name, t.description, '{"type": "object", "properties": {}}'::jsonb, t.op_class, 'active'
  from kryex.connections c
 cross join (values
   ('press_key',        'Press a key (Enter, Escape, arrows...) on the current page.', 'write'),
   ('hover',            'Move the mouse over an element (hover menus, tooltips).', 'write'),
   ('scroll',           'Scroll the current page or a scrollable area.', 'read'),
   ('set_viewport',     'Make a tab behave like a phone, tablet or desktop (size, pixel density, touch, user agent).', 'read'),
   ('responsive_check', 'Check the current page across device sizes: layout report plus a screenshot per device.', 'read'),
   ('history',          'Go back, go forward or reload the current page.', 'read'),
   ('wait_for',         'Wait until text appears on, or disappears from, the current page.', 'read'),
   ('inspect',          'Inspect one element''s size, position, attributes and computed styles.', 'read')
 ) as t(tool_name, description, op_class)
 where c.type = 'browser_mcp'
on conflict (connection_id, tool_name) do nothing;
