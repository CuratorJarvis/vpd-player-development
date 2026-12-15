# VPD Supabase schema fix

## What failed
The database logs recorded PostgreSQL SQLSTATE `42P01` (`undefined_table`) while executing the policy section beginning with `DROP POLICY ... ON public.students`. At that time the VPD tables did not exist. The logged query began in the middle of the SQL file, which indicates that the policy section was executed without the preceding `CREATE TABLE` statements (for example, only a selected portion was run in the SQL editor).

## What is now installed in the connected Supabase project
- `profiles`
- `students`
- `coach_private_notes`
- `sessions`
- `activities`
- `payments`
- `student_invites`

All seven tables have Row Level Security enabled and row-specific policies. Anonymous table access is revoked. The `students`, `sessions`, `activities`, and `payments` tables are in the `supabase_realtime` publication.

Internal `SECURITY DEFINER` helpers and invite-claim logic live in a non-exposed `private` schema. The `public.vpd_claim_student_invite(text)` function is a `SECURITY INVOKER` RPC wrapper granted only to authenticated users. Students can only access their linked player record and cannot edit coach-created session/payment/activity instructions. Coach-only notes are held in a separate table.

## Current database state
The schema has been installed directly into the connected project and verified. At the time of verification there were zero Auth users and zero VPD records, so no existing player data was overwritten.

The full idempotent `schema.sql` is included in this package for reference or a fresh project. **Do not rerun it just to fix the already-installed project; the current project is already provisioned.**

## Next application setup
The website's `config.js` still needs the Supabase project URL and public publishable key before sign-in and shared records can work. Never put the service-role/secret key in browser code.
