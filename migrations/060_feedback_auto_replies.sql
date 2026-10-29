-- 060: automatic replies to reports from the app.
--
-- fixed_in: the Kryex Code version a report was fixed in, set by staff when they mark it Fixed ('' / null = fixed on
--           Kryex's servers, nothing to install). Shown to the person and used in the automatic "it's fixed" email.
--
-- The automatic emails themselves are rows in kryex.feedback_replies (sent_by 'auto:ack' / 'auto:resolved'), so they
-- appear in the person's "My reports" thread and in the staff drawer exactly like a reply written by hand.
--
-- Additive: one nullable column on a small table, nothing existing changes meaning.

alter table kryex.feedback add column if not exists fixed_in text;
