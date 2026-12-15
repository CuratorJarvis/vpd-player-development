# VPD — Virtual Player Development

A mobile-first coaching log and student portal. Coaches manage player profiles, session logs, activities and payment records. Linked students see their own profile, sessions, activities, coach feedback and payment history. Student activity progress updates are shared back to the coach.

## Architecture

- Static website / PWA, designed for mobile Safari and Android browsers.
- Supabase Auth for coach and student sign-in.
- Supabase Postgres for shared player, session, activity and payment records.
- Row Level Security (RLS) policies ensure each student can only read their own record; coaches can manage only their own roster.
- Supabase Realtime refreshes student and coach views when shared data changes.
- Coach-only private player notes are stored in a separate table which students cannot read.
- No Supabase service-role key is used in the browser.

**Unlike Paisa, VPD needs an online connection to load and sync shared records.** The app shell can be cached by the service worker, but shared data requires Supabase connectivity.

## Deployment for the configured project

This project has already been provisioned in Supabase project `dsckufwfvdscszyeatum`. The root `config.js` is filled with that project URL and its **public publishable key**. Do not replace it with a secret/service-role key.

1. Publish the repository through **GitHub Settings → Pages → Deploy from a branch → `main` → `/(root)` → Save**.
2. In Supabase, open **Authentication → URL Configuration**. Set **Site URL** to `https://curatorjarvis.github.io/vpd-player-development/`. Add the same exact URL to **Redirect URLs**.
3. Open the live site, create your coach account, and confirm the email if requested.
4. Sign in, choose **I'm the coach · first-time setup**, copy the SQL shown, and run it in the Supabase SQL Editor. Sign out and sign in again.
5. Add a player and send the invite link privately.

Supabase Auth uses the Site URL as the fallback for email confirmation and password-reset links; the URL must be allowed in the Redirect URLs list. See [Supabase redirect URL guidance](https://supabase.com/docs/guides/auth/redirect-urls).

## Setup — one-time for a fresh Supabase project

### 1. Create a Supabase project

Create a project at https://supabase.com/dashboard. Choose a strong database password and keep it private. For a small pilot, the free plan includes a Postgres database, Auth and Realtime quotas; free projects can pause after one week of inactivity. Check current limits at https://supabase.com/pricing.

### 2. Create the database tables and security rules

1. Open your new Supabase project.
2. Go to **SQL Editor → New query**.
3. Paste the complete contents of `schema.sql`.
4. Run it and check that it completes without errors. The current VPD project already has this schema installed; do not rerun it there just because you are publishing the site.

The SQL creates tables, authentication profile triggers, invite claiming, RLS policies, coach-private notes, and Realtime publication entries.

### 3. Configure the website

1. In Supabase, open **Project Settings → API** (or the project's API/Connect panel).
2. Copy the **Project URL**.
3. Copy the **publishable key** (or legacy `anon` public key).
4. Open `config.js` and replace the two placeholders:

```js
window.VPD_CONFIG = {
  supabaseUrl: "https://YOUR-PROJECT.supabase.co",
  supabaseAnonKey: "YOUR_PUBLIC_PUBLISHABLE_OR_ANON_KEY"
};
```

The publishable/anon key is intended for client use. **Never put a `service_role` or secret key in `config.js`, HTML, JavaScript, or GitHub.** VPD relies on RLS for data security.

### 4. Publish the website

Upload the files in this folder to a new public GitHub repository, then enable **Settings → Pages → Deploy from a branch → main → /(root)**. After deployment, open the GitHub Pages URL over HTTPS. The website source is public; the Supabase database remains protected by Auth and RLS policies.

### 5. Create the first coach account

1. Open VPD's live HTTPS URL.
2. Create an account using the coach's email and a strong password.
3. Confirm the email if Supabase asks you to.
4. Sign in. The first account is created with the default `student` role so nobody can self-select coach privileges.
5. On the pending-access screen, choose **I'm the coach · first-time setup** and copy the one-time SQL.
6. Run that SQL in Supabase **SQL Editor**. It changes only the matching account to `coach`.
7. Sign out and sign back in. The Coach Workspace should appear.

Only the Supabase project owner / trusted administrator should run the coach-role SQL. Do not give students access to the Supabase dashboard or SQL Editor.

### 6. Add a player and invite them

1. In Coach Workspace, choose **Add player**.
2. Enter the player's name, age, email, optional phone, player level, focus areas and default fee/currency.
3. Open the player profile and choose **Invite student**.
4. Copy the invite link and send it privately to that student.
5. The student opens the link, creates an account (or signs in) using the **same email address** the coach invited, confirms their email if required, then reopens the original invite link and presses **Join player profile**.

Invite links expire after seven days and can only be claimed once by the matching email address.

## Main features

### Coach workspace
- Add, edit and deactivate player profiles.
- Track player name, age, email, optional contact number, level, focus areas, default fee and private coach notes.
- Log online and in-person sessions, date/time, duration, platform or location, fee charged, discussion notes and coach observations.
- Assign activities with instructions, due dates, priority and optional session links.
- Review student progress updates and coach feedback.
- Record payments with amount, currency, date, method, optional linked session and notes.
- View session counts, fees charged and payments received.

### Student portal
- View only the linked player's profile and session history.
- Read discussion notes, coach observations and assigned activities.
- Update activity status (not started / in progress / completed) and add a reflection for the coach.
- View their payment history.
- Receive realtime refreshes as the coach updates records.

## Security notes

- Every application table is protected by RLS.
- Student access is linked by a one-time invite that checks the authenticated user's email.
- Students cannot create or edit session logs, charges, payments, assigned activity instructions, or coach-private notes.
- Students can update only the progress fields and student note on their own activities; a database trigger blocks changes to coach-controlled activity fields.
- Coach-private notes are stored separately from student-readable player details.
- The browser only contains the public Supabase publishable/anon key. Never expose the service-role/secret key.
- The coach should protect their account with a strong unique password and enable MFA where available.
- This is an MVP; test with dummy accounts and sample data before storing sensitive player or payment information.

## Local testing

Serve the folder through a local web server or HTTPS. Service workers do not work from `file://` URLs. The Supabase project URL/key must be configured for sign-in and shared data to work.
