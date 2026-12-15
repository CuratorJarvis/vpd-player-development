-- VPD database schema for Supabase.
-- Run this entire file in Supabase Dashboard -> SQL Editor -> New query.
-- Uses public tables protected by Row Level Security (RLS).

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null default '',
  role text not null default 'student' check (role in ('coach','student')),
  created_at timestamptz not null default now()
);

create table if not exists public.students (
  id uuid primary key default gen_random_uuid(),
  coach_id uuid not null references public.profiles(id) on delete cascade,
  user_id uuid unique references public.profiles(id) on delete set null,
  name text not null,
  age integer check (age is null or age between 1 and 120),
  email text not null,
  phone text,
  player_level text,
  focus_areas text,
  default_fee numeric(12,2) not null default 0 check (default_fee >= 0),
  currency char(3) not null default 'INR',
  status text not null default 'active' check (status in ('active','inactive')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists students_coach_idx on public.students(coach_id);
create index if not exists students_user_idx on public.students(user_id);

-- Private coach-only notes are kept separate from the student-readable player profile.
create table if not exists public.coach_private_notes (
  student_id uuid primary key references public.students(id) on delete cascade,
  coach_id uuid not null references public.profiles(id) on delete cascade,
  notes text not null default '',
  updated_at timestamptz not null default now()
);
create index if not exists coach_private_notes_coach_id_idx on public.coach_private_notes(coach_id);

create table if not exists public.sessions (
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null references public.students(id) on delete cascade,
  session_date timestamptz not null default now(),
  mode text not null check (mode in ('online','in_person')),
  duration_minutes integer check (duration_minutes is null or duration_minutes between 1 and 1440),
  title text not null,
  discussion_notes text,
  coach_observations text,
  platform_or_location text,
  fee_charged numeric(12,2) not null default 0 check (fee_charged >= 0),
  currency char(3) not null default 'INR',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists sessions_student_date_idx on public.sessions(student_id, session_date desc);

create table if not exists public.activities (
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null references public.students(id) on delete cascade,
  session_id uuid references public.sessions(id) on delete set null,
  title text not null,
  instructions text,
  due_date date,
  priority text not null default 'normal' check (priority in ('low','normal','high')),
  progress_status text not null default 'assigned' check (progress_status in ('assigned','in_progress','completed')),
  student_note text,
  coach_feedback text,
  completed_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists activities_student_created_idx on public.activities(student_id, created_at desc);
create index if not exists activities_session_id_idx on public.activities(session_id) where session_id is not null;

create table if not exists public.payments (
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null references public.students(id) on delete cascade,
  session_id uuid references public.sessions(id) on delete set null,
  amount numeric(12,2) not null check (amount > 0),
  currency char(3) not null default 'INR',
  paid_on date not null default current_date,
  method text not null default 'UPI',
  note text,
  created_at timestamptz not null default now()
);
create index if not exists payments_student_date_idx on public.payments(student_id, paid_on desc);
create index if not exists payments_session_id_idx on public.payments(session_id) where session_id is not null;

create table if not exists public.student_invites (
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null references public.students(id) on delete cascade,
  coach_id uuid not null references public.profiles(id) on delete cascade,
  email text not null,
  token_hash text not null unique,
  expires_at timestamptz not null default (now() + interval '7 days'),
  claimed_at timestamptz,
  revoked_at timestamptz,
  claimed_by uuid references public.profiles(id) on delete set null,
  created_at timestamptz not null default now()
);
create index if not exists invites_student_idx on public.student_invites(student_id);
create unique index if not exists student_invites_one_active_per_student_uidx
  on public.student_invites(student_id)
  where claimed_at is null and revoked_at is null;
create index if not exists student_invites_coach_id_idx on public.student_invites(coach_id);
create index if not exists student_invites_claimed_by_idx on public.student_invites(claimed_by) where claimed_by is not null;

-- Keep SECURITY DEFINER helpers in a non-exposed schema.
create schema if not exists private;
revoke all on schema private from public, anon;
grant usage on schema private to authenticated;

-- Create a profile automatically for every auth user; users are students by default.
create or replace function private.vpd_handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles(id, full_name, role)
  values (new.id, coalesce(new.raw_user_meta_data->>'full_name',''), 'student')
  on conflict (id) do nothing;
  return new;
end;
$$;
drop trigger if exists vpd_on_auth_user_created on auth.users;
create trigger vpd_on_auth_user_created
after insert on auth.users for each row execute function private.vpd_handle_new_user();

-- Backfill an auth user created before this schema was installed.
insert into public.profiles(id, full_name, role)
select id, coalesce(raw_user_meta_data->>'full_name',''), 'student' from auth.users
on conflict (id) do nothing;

-- Security-definer helpers avoid recursive RLS policy lookups.
create or replace function private.vpd_is_coach()
returns boolean language sql stable security definer set search_path = ''
as $$
  select auth.uid() is not null and exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role = 'coach'
  );
$$;

create or replace function private.vpd_owns_student(p_student_id uuid)
returns boolean language sql stable security definer set search_path = ''
as $$
  select auth.uid() is not null and exists (
    select 1 from public.students s
    where s.id = p_student_id and s.coach_id = auth.uid()
  );
$$;

create or replace function private.vpd_is_linked_student(p_student_id uuid)
returns boolean language sql stable security definer set search_path = ''
as $$
  select auth.uid() is not null and exists (
    select 1 from public.students s
    where s.id = p_student_id and s.user_id = auth.uid()
  );
$$;

-- Protect profile role from being self-edited by a normal signed-in user.
create or replace function private.vpd_protect_profile_role()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  if auth.uid() is not null
     and new.role is distinct from old.role
     and auth.uid() = old.id then
    raise exception 'Profile role cannot be changed from the client';
  end if;
  return new;
end;
$$;
drop trigger if exists vpd_profile_role_guard on public.profiles;
create trigger vpd_profile_role_guard before update on public.profiles
for each row execute function private.vpd_protect_profile_role();

-- Students can update only their activity status and reflection; completion time is server-controlled.
create or replace function private.vpd_guard_activity_update()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  new.updated_at := now();
  if not private.vpd_is_coach() then
    if not private.vpd_is_linked_student(old.student_id) then
      raise exception 'Not allowed';
    end if;
    if (to_jsonb(new) - 'progress_status' - 'student_note' - 'completed_at' - 'updated_at')
       is distinct from
       (to_jsonb(old) - 'progress_status' - 'student_note' - 'completed_at' - 'updated_at') then
      raise exception 'Students can only update activity progress and their note';
    end if;
    if new.progress_status not in ('assigned','in_progress','completed') then
      raise exception 'Invalid progress status';
    end if;
    if new.progress_status = 'completed' then
      if old.progress_status <> 'completed' then
        new.completed_at := now();
      else
        new.completed_at := old.completed_at;
      end if;
    else
      new.completed_at := null;
    end if;
  end if;
  return new;
end;
$$;
drop trigger if exists vpd_activity_update_guard on public.activities;
create trigger vpd_activity_update_guard before update on public.activities
for each row execute function private.vpd_guard_activity_update();

-- Privileged invite claiming stays in the non-exposed private schema.
create or replace function private.vpd_claim_student_invite(p_token text)
returns boolean language plpgsql security definer set search_path = ''
as $$
declare
  v_invite public.student_invites%rowtype;
  v_email text;
  v_updated integer;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  if p_token is null or length(p_token) < 32 or length(p_token) > 256 then
    raise exception 'Invite is invalid, expired, or already used';
  end if;
  select lower(u.email) into v_email from auth.users u where u.id = auth.uid();
  select * into v_invite
  from public.student_invites
  where token_hash = encode(extensions.digest(p_token, 'sha256'), 'hex')
    and claimed_at is null and expires_at > now()
  for update;
  if not found then raise exception 'Invite is invalid, expired, or already used'; end if;
  if lower(v_invite.email) <> coalesce(v_email,'') then
    raise exception 'Sign in using the email address the coach invited';
  end if;
  update public.students
  set user_id = auth.uid(), updated_at = now()
  where id = v_invite.student_id and user_id is null;
  get diagnostics v_updated = row_count;
  if v_updated <> 1 then raise exception 'This player profile is already linked to an account'; end if;
  update public.student_invites
  set claimed_at = now(), claimed_by = auth.uid()
  where id = v_invite.id;
  update public.profiles set role = 'student' where id = auth.uid();
  return true;
end;
$$;

-- Public API wrapper runs as invoker; privileged work executes only in the private helper.
create or replace function public.vpd_claim_student_invite(p_token text)
returns boolean language sql security invoker set search_path = ''
as $$ select private.vpd_claim_student_invite(p_token); $$;

-- Explicit function privileges. Internal trigger functions are not callable from the Data API.
revoke all on all functions in schema private from public, anon, authenticated;
grant execute on function private.vpd_is_coach() to authenticated;
grant execute on function private.vpd_owns_student(uuid) to authenticated;
grant execute on function private.vpd_is_linked_student(uuid) to authenticated;
grant execute on function private.vpd_claim_student_invite(text) to authenticated;
revoke all on function public.vpd_claim_student_invite(text) from public, anon;
grant execute on function public.vpd_claim_student_invite(text) to authenticated;

-- Enable RLS on every exposed table.
alter table public.profiles enable row level security;
alter table public.students enable row level security;
alter table public.coach_private_notes enable row level security;
alter table public.sessions enable row level security;
alter table public.activities enable row level security;
alter table public.payments enable row level security;
alter table public.student_invites enable row level security;

-- Profiles: each account can read its own role/name. Role changes are protected by trigger.
drop policy if exists vpd_profiles_read_self on public.profiles;
create policy vpd_profiles_read_self on public.profiles for select to authenticated using (id = auth.uid());
drop policy if exists vpd_profiles_update_self on public.profiles;
create policy vpd_profiles_update_self on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid());

-- Students: coach manages their roster; linked student sees only their own record.
drop policy if exists vpd_students_select on public.students;
create policy vpd_students_select on public.students for select to authenticated
using (private.vpd_owns_student(id) or private.vpd_is_linked_student(id));
drop policy if exists vpd_students_insert on public.students;
create policy vpd_students_insert on public.students for insert to authenticated
with check (private.vpd_is_coach() and coach_id = auth.uid() and user_id is null);
drop policy if exists vpd_students_update on public.students;
create policy vpd_students_update on public.students for update to authenticated
using (private.vpd_is_coach() and private.vpd_owns_student(id))
with check (private.vpd_is_coach() and private.vpd_owns_student(id));
drop policy if exists vpd_students_delete on public.students;
create policy vpd_students_delete on public.students for delete to authenticated
using (private.vpd_is_coach() and private.vpd_owns_student(id));

-- Private coach notes: never readable by students.
drop policy if exists vpd_private_notes_select on public.coach_private_notes;
create policy vpd_private_notes_select on public.coach_private_notes for select to authenticated
using (private.vpd_is_coach() and private.vpd_owns_student(student_id));
drop policy if exists vpd_private_notes_insert on public.coach_private_notes;
create policy vpd_private_notes_insert on public.coach_private_notes for insert to authenticated
with check (private.vpd_is_coach() and coach_id = auth.uid() and private.vpd_owns_student(student_id));
drop policy if exists vpd_private_notes_update on public.coach_private_notes;
create policy vpd_private_notes_update on public.coach_private_notes for update to authenticated
using (private.vpd_is_coach() and private.vpd_owns_student(student_id))
with check (private.vpd_is_coach() and coach_id = auth.uid() and private.vpd_owns_student(student_id));
drop policy if exists vpd_private_notes_delete on public.coach_private_notes;
create policy vpd_private_notes_delete on public.coach_private_notes for delete to authenticated
using (private.vpd_is_coach() and private.vpd_owns_student(student_id));

-- Sessions: readable by the student's coach and linked student; coach-only writes.
drop policy if exists vpd_sessions_select on public.sessions;
create policy vpd_sessions_select on public.sessions for select to authenticated
using (private.vpd_owns_student(student_id) or private.vpd_is_linked_student(student_id));
drop policy if exists vpd_sessions_insert on public.sessions;
create policy vpd_sessions_insert on public.sessions for insert to authenticated
with check (private.vpd_is_coach() and private.vpd_owns_student(student_id));
drop policy if exists vpd_sessions_update on public.sessions;
create policy vpd_sessions_update on public.sessions for update to authenticated
using (private.vpd_is_coach() and private.vpd_owns_student(student_id))
with check (private.vpd_is_coach() and private.vpd_owns_student(student_id));
drop policy if exists vpd_sessions_delete on public.sessions;
create policy vpd_sessions_delete on public.sessions for delete to authenticated
using (private.vpd_is_coach() and private.vpd_owns_student(student_id));

-- Activities: students may update only progress_status/student_note; trigger guards other columns.
drop policy if exists vpd_activities_select on public.activities;
create policy vpd_activities_select on public.activities for select to authenticated
using (private.vpd_owns_student(student_id) or private.vpd_is_linked_student(student_id));
drop policy if exists vpd_activities_insert on public.activities;
create policy vpd_activities_insert on public.activities for insert to authenticated
with check (private.vpd_is_coach() and private.vpd_owns_student(student_id));
drop policy if exists vpd_activities_update on public.activities;
create policy vpd_activities_update on public.activities for update to authenticated
using (private.vpd_owns_student(student_id) or private.vpd_is_linked_student(student_id))
with check (private.vpd_owns_student(student_id) or private.vpd_is_linked_student(student_id));
drop policy if exists vpd_activities_delete on public.activities;
create policy vpd_activities_delete on public.activities for delete to authenticated
using (private.vpd_is_coach() and private.vpd_owns_student(student_id));

-- Payments: coach records payments; student can see their own payment history.
drop policy if exists vpd_payments_select on public.payments;
create policy vpd_payments_select on public.payments for select to authenticated
using (private.vpd_owns_student(student_id) or private.vpd_is_linked_student(student_id));
drop policy if exists vpd_payments_insert on public.payments;
create policy vpd_payments_insert on public.payments for insert to authenticated
with check (private.vpd_is_coach() and private.vpd_owns_student(student_id));
drop policy if exists vpd_payments_update on public.payments;
create policy vpd_payments_update on public.payments for update to authenticated
using (private.vpd_is_coach() and private.vpd_owns_student(student_id))
with check (private.vpd_is_coach() and private.vpd_owns_student(student_id));
drop policy if exists vpd_payments_delete on public.payments;
create policy vpd_payments_delete on public.payments for delete to authenticated
using (private.vpd_is_coach() and private.vpd_owns_student(student_id));

-- Invites: coach can create/list only invites for their own students.
drop policy if exists vpd_invites_select on public.student_invites;
create policy vpd_invites_select on public.student_invites for select to authenticated
using (private.vpd_is_coach() and private.vpd_owns_student(student_id));
drop policy if exists vpd_invites_insert on public.student_invites;
create policy vpd_invites_insert on public.student_invites for insert to authenticated
with check (private.vpd_is_coach() and coach_id = auth.uid() and private.vpd_owns_student(student_id));

-- Grant authenticated users table access; RLS decides which rows/actions they can use.
revoke all on public.profiles, public.students, public.coach_private_notes, public.sessions, public.activities, public.payments, public.student_invites from anon;
grant usage on schema public to authenticated;
grant select on public.profiles to authenticated;
grant update (full_name) on public.profiles to authenticated;
grant select, insert, delete on public.students to authenticated;
grant update (name, age, email, phone, player_level, focus_areas, default_fee, currency, status, updated_at) on public.students to authenticated;
grant select, insert, update, delete on public.coach_private_notes to authenticated;
grant select, insert, update, delete on public.sessions to authenticated;
grant select, insert, update, delete on public.activities to authenticated;
grant select, insert, update, delete on public.payments to authenticated;
grant select, insert on public.student_invites to authenticated;

-- Realtime: add tables to Supabase's realtime publication if not already present.
do $$
declare t text;
begin
  foreach t in array array['students','sessions','activities','payments'] loop
    if not exists (
      select 1 from pg_publication_tables
      where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = t
    ) then
      execute format('alter publication supabase_realtime add table public.%I', t);
    end if;
  end loop;
end;
$$;
