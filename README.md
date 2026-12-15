# VPD — Virtual Player Development

A mobile-first coach/student portal for session logs, activities, player progress and payments.

## Login: username + password only

VPD does not ask users for a real email address or phone number. Users create a unique username (3–24 characters: lowercase letters, numbers, dots, underscores or hyphens) and a password.

Supabase Auth's password API currently requires an email or phone identifier. VPD privately maps each username to a non-deliverable internal alias under `users.vpd.invalid`. This alias is not a mailbox, is never shown in the app and is not a contact address.

**Required Supabase setting:** Authentication → Sign In / Providers → Email → turn OFF **Confirm email**. The internal alias cannot receive confirmation or reset messages. VPD uses one-time recovery codes instead of email-based password resets.

## Invitations

The coach creates a private one-time invitation link for a player and sends it directly to them (for example, by message). A player profile can be linked to exactly one VPD account, and a VPD account can be linked to only one player. Only one active invite exists per player: generating a replacement revokes any earlier unused link. Links expire after seven days and can be claimed once. If a claimed link is opened again, VPD shows an explanatory popup and removes the used token before returning to the normal sign-in flow. Invitations are not automatically emailed.

## Calendar

VPD includes a shared in-app calendar. Coaches can schedule, reschedule and cancel sessions for any player, and mark sessions completed. Students see only their own sessions and activity due dates. The calendar reads directly from the same Supabase `sessions` and `activities` records used elsewhere in VPD; no separate Google account or duplicate event store is required.

## Administrator account recovery

One trusted profile can be promoted to `admin` by the project owner after the administrator username is confirmed. The admin dashboard lists coach and student usernames and linked player profiles. The administrator can issue a server-generated temporary password; users must choose a new password on their next sign-in. The admin Edge Function verifies the signed-in user's `profiles.role = 'admin'` on every request. Only usernames and account labels are listed; passwords are never retrievable.

The `vpd-admin-account-management` Edge Function requires a valid user JWT and is deployed with JWT verification enabled. Its privileged Auth Admin client remains server-side.

## Account recovery

On first sign-in, each user is prompted to generate a 64-character one-time recovery code. The raw code is shown once; only its SHA-256 hash is stored. Users should save it in a password manager or another secure place. The **Forgot password?** link on the sign-in page accepts the username, recovery code and a new password. A successful reset consumes that code; after signing in, the user should generate a fresh one from Profile.

If a student loses their code, the coach can open that player's profile and choose **Reset student login** to issue a replacement. This invalidates any previous code. Coaches must keep their own recovery code safe; a forgotten coach password with a lost recovery code requires an account-owner-assisted reset in Supabase Auth.

Password changes are carried out by the `vpd-account-recovery` Edge Function using the server-side Auth Admin API. Its secret key is never included in the GitHub Pages app. The function validates the public app origin, validates and reserves the one-time code, updates the password, and marks the code as used.

## Deploy

1. GitHub Pages: Settings → Pages → Deploy from a branch → `main` → `/(root)`.
2. Supabase → Authentication → Sign In / Providers → Email → disable **Confirm email**.
3. Supabase → Authentication → URL Configuration → set Site URL and Redirect URL to `https://curatorjarvis.github.io/vpd-player-development/`.
4. Open VPD and create the coach account using a username, full name and strong password.
5. On the pending-access screen choose **I'm the coach · first-time setup**. Copy the SQL and run it in Supabase SQL Editor, then sign out and sign in again.
6. Deploy `supabase/functions/vpd-account-recovery/index.ts` as the `vpd-account-recovery` Edge Function with JWT verification disabled (the function validates the publishable key and recovery code itself). Supabase supplies the server-side secret key to the function environment automatically.
7. Deploy `supabase/functions/vpd-admin-account-management/index.ts` as `vpd-admin-account-management` with JWT verification enabled.
8. After confirming the administrator username, the project owner promotes that profile once with `update public.profiles set role = 'admin' where username = lower('ADMIN_USERNAME');`.
9. Add players and send their private invitation links.

## Database setup

For a fresh Supabase project, run `schema.sql`, then `username-auth-migration.sql`, then `coach-session-privacy-migration.sql`, then `calendar-migration.sql`, then `account-recovery-migration.sql`, then `administrator-account-recovery-migration.sql`. The configured VPD project has had these migrations applied. Do not rerun the privacy migration on the live project: it moves existing session observations before removing the old shared column.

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
