# Stoop

Group chat on GitHub Pages with a Supabase backend. Plain HTML, CSS and JavaScript: no build step.

- `setup.sql` is the security boundary. Every write goes through `doc_write` or `doc_delete`, which check who is asking; reads go through row level security. A new field or action needs a rule there, not only in the page.
- `setup.sql` must stay safe to run again on a live database. If it changes, tell the owner to paste it into Supabase again.
- Never commit a secret or service_role key, a password, or the invite code. This repo is public.
- `lib/supabase.js` is an unmodified copy of `@supabase/supabase-js` 2.121.0 (`dist/umd/supabase.js`).
