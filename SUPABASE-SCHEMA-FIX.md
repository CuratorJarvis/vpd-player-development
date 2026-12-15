# VPD database and username-only authentication

The Supabase project has seven VPD tables provisioned, with RLS enabled, no anonymous table access, coach/student row policies, private coach notes and Realtime on shared records.

## Username-only login

The deployed VPD interface now asks for username and password, not email or phone. Supabase Auth's password endpoint accepts email or phone as its native identifier, so VPD maps the normalized username to an internal, non-deliverable alias under `users.vpd.invalid`. Users never type, see, or receive this alias.

Supabase **Confirm email must be disabled** for this to work, because the reserved alias is not a mailbox. The app does not send account emails or support email password resets. Password recovery must be handled by the VPD administrator.

## Invitations

Invitations now use SHA-256 hashes of random, one-time tokens. The raw token is shown only in the invite link copied by the coach. Tokens expire after seven days, and the database only allows a student-role account to claim an unused player record. Email matching is no longer used.

## Migration

The configured Supabase project already has the username migration applied. For a fresh project, run `schema.sql` first and then `username-auth-migration.sql`. The latter adds unique usernames, adjusts the user-creation trigger and changes invite claiming to token-only validation.


## Coach player creation

Player records are created through `public.vpd_create_student(...)`, an authenticated RPC. Its private `SECURITY DEFINER` implementation derives the coach ID from `auth.uid()` and verifies `profiles.role = 'coach'`. The public wrapper is `SECURITY INVOKER`. Direct `INSERT` on `public.students` is revoked from `authenticated`, so callers cannot select or spoof a coach ID.


## One-account-per-player linking

The `students.user_id` field is a single UUID and has a unique constraint, so a student row stores at most one linked account and an account can link to at most one player. Invitations are also limited to one active, unclaimed link per player by a partial unique index on `student_invites(student_id) WHERE claimed_at IS NULL AND revoked_at IS NULL`. The coach-only invite RPC revokes previous pending links before creating a replacement. Claiming locks the player row, re-checks the invite, and rejects an already-linked player. These rules are enforced by Postgres, not just the browser.


## Used-invitation landing behavior

The login page calls `public.vpd_check_student_invite(token)` before offering a claim button. It returns only a generic status (`available`, `claimed`, `claimed_by_you`, `inactive`, `invalid`, or `account_already_linked`) and never returns a player name or account identity. If another account has claimed the link, the app displays an explanatory modal, removes the invite query parameter, and leaves the visitor on their normal sign-in/post-login screen. The claim handler repeats this status check if a race occurs between page load and the click.
