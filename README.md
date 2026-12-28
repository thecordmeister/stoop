# Stoop

A cozy group chat that runs in your browser, on a phone or a computer. It has chat rooms, forum rooms, threads, polls, photos, custom emoji, events and direct messages.

People join with an invite link, a username and a password. No email address, Google account or Claude account is needed.

## How it works

- `index.html` is the whole app. GitHub Pages serves it as is, with no build step.
- `backend.js` connects it to [Supabase](https://supabase.com), which handles logins, messages and photos.
- `config.js` holds the project address and its public key. Neither is a secret.
- `setup.sql` creates the database and its rules. The rules are enforced by the database, not by the page.

## Run your own

1. Create a Supabase project. Under **Authentication > Sign In / Providers > Email**, turn off **Confirm email**.
2. Paste `setup.sql` into the **SQL Editor** and run it. It prints your invite code.
3. Put your project's URL, its publishable key and your own domain in `config.js`.
4. Host the files anywhere static, open the page and sign up. **The first account becomes the owner**, so do this before you share the code.

## Good to know

- Direct messages can only be opened by the two people in them, but they are not encrypted. Whoever runs the database could read them.
- Anyone who has a photo's direct link can open the photo.
- There is no email reset. The owner can give someone a temporary password from their profile.
