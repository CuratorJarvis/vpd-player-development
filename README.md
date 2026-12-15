# VPD — Virtual Player Development

A mobile-first coach/student portal for session logs, activities, player progress and payments.

## Login: username + password only

VPD does not ask users for a real email address or phone number. Users create a unique username (3–24 characters: lowercase letters, numbers, dots, underscores or hyphens) and a password.

Supabase Auth's password API currently requires an email or phone identifier. VPD privately maps each username to a non-deliverable internal alias under `users.vpd.invalid`. This alias is not a mailbox, is never shown in the app and is not a contact address.

**Required Supabase setting:** Authentication → Sign In / Providers → Email → turn OFF **Confirm email**. The internal alias cannot receive confirmation or reset messages. VPD therefore does not offer email password resets; forgotten passwords require administrator-assisted account recovery.

## Invitations

The coach creates a private one-time invitation link for a player and sends it directly to them (for example, by message). A player profile can be linked to exactly one VPD account, and a VPD account can be linked to only one player. Only one active invite exists per player: generating a replacement revokes any earlier unused link. Links expire after seven days and can be claimed once. If a claimed link is opened again, VPD shows an explanatory popup and removes the used token before returning to the normal sign-in flow. Invitations are not automatically emailed.

## Calendar

VPD includes a shared in-app calendar. Coaches can schedule, reschedule and cancel sessions for any player, and mark sessions completed. Students see only their own sessions and activity due dates. The calendar reads directly from the same Supabase `sessions` and `activities` records used elsewhere in VPD; no separate Google account or duplicate event store is required.

## Deploy

1. GitHub Pages: Settings → Pages → Deploy from a branch → `main` → `/(root)`.
2. Supabase → Authentication → Sign In / Providers → Email → disable **Confirm email**.
3. Supabase → Authentication → URL Configuration → set Site URL and Redirect URL to `https://curatorjarvis.github.io/vpd-player-development/`.
4. Open VPD and create the coach account using a username, full name and strong password.
5. On the pending-access screen choose **I'm the coach · first-time setup**. Copy the SQL and run it in Supabase SQL Editor, then sign out and sign in again.
6. Add players and send their private invitation links.

## Database setup

For a fresh Supabase project, run `schema.sql`, then `username-auth-migration.sql`, then `coach-session-privacy-migration.sql`, then `calendar-migration.sql`. The configured VPD project has already had all four applied. Do not rerun the privacy migration on the live project: it moves existing session observations before removing the old shared column.

The migration adds unique usernames, removes mandatory email fields from player/invite records, makes account creation require a username, and switches invitation claims to token-only verification.

## Security

- All VPD application tables use Row Level Security (RLS); anonymous users cannot access player data.
- Coaches can manage only their own roster.
- Students can access only the player profile linked to their account. The database enforces a one-to-one account/player link.
- Only one active invitation can exist per player; a replacement invite revokes earlier unclaimed links. Claiming is serialized on the player record, so two accounts cannot race to claim different invite links.
- Player-level private notes and session-specific coach observations are stored separately from student-visible records; students cannot read either private-notes table.
- Student activity updates are limited to progress status and their own reflection.
- The browser uses only the public Supabase publishable key. Never put a service-role/secret key in website code.
- VPD is online-first for shared records. The app shell may be cached, but synchronisation needs connectivity.
