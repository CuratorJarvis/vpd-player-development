-- VPD coach/student information separation
-- Run after schema.sql and username-auth-migration.sql on a fresh project.
-- Existing session observations are preserved in a coach-only table.

alter table public.students add column if not exists origin_city text;

create table if not exists public.coach_session_private_notes (
  id uuid primary key default gen_random_uuid(),
  session_id uuid not null unique references public.sessions(id) on delete cascade,
  student_id uuid not null references public.students(id) on delete cascade,
  coach_id uuid not null references auth.users(id) on delete cascade,
  notes text not null default '',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.coach_session_private_notes enable row level security;
grant select, insert, update, delete on public.coach_session_private_notes to authenticated;
revoke all on public.coach_session_private_notes from anon;

drop policy if exists vpd_coach_session_private_notes_select on public.coach_session_private_notes;
create policy vpd_coach_session_private_notes_select on public.coach_session_private_notes
for select to authenticated using (private.vpd_is_coach() and private.vpd_owns_student(student_id));

drop policy if exists vpd_coach_session_private_notes_insert on public.coach_session_private_notes;
create policy vpd_coach_session_private_notes_insert on public.coach_session_private_notes
for insert to authenticated with check (
  private.vpd_is_coach() and coach_id = auth.uid()
  and private.vpd_owns_student(student_id)
  and exists (select 1 from public.sessions s where s.id = session_id and s.student_id = student_id)
);

drop policy if exists vpd_coach_session_private_notes_update on public.coach_session_private_notes;
create policy vpd_coach_session_private_notes_update on public.coach_session_private_notes
for update to authenticated
using (private.vpd_is_coach() and private.vpd_owns_student(student_id))
with check (
  private.vpd_is_coach() and coach_id = auth.uid()
  and private.vpd_owns_student(student_id)
  and exists (select 1 from public.sessions s where s.id = session_id and s.student_id = student_id)
);

drop policy if exists vpd_coach_session_private_notes_delete on public.coach_session_private_notes;
create policy vpd_coach_session_private_notes_delete on public.coach_session_private_notes
for delete to authenticated using (private.vpd_is_coach() and private.vpd_owns_student(student_id));

do $$
begin
  if exists (
    select 1 from information_schema.columns
    where table_schema='public' and table_name='sessions' and column_name='coach_observations'
  ) then
    insert into public.coach_session_private_notes(session_id, student_id, coach_id, notes)
    select s.id, s.student_id, st.coach_id, s.coach_observations
    from public.sessions s
    join public.students st on st.id=s.student_id
    where nullif(btrim(coalesce(s.coach_observations,'')), '') is not null
    on conflict (session_id) do nothing;
    alter table public.sessions drop column coach_observations;
  end if;
end $$;

create or replace function private.vpd_create_student(
  p_name text, p_age integer default null, p_phone text default null,
  p_player_level text default null, p_focus_areas text default null,
  p_default_fee numeric default 0, p_currency character(3) default 'INR',
  p_status text default 'active', p_origin_city text default null
)
returns jsonb language plpgsql security definer set search_path = ''
as $$
declare
  v_uid uuid := auth.uid();
  v_student public.students;
begin
  if v_uid is null then raise exception 'Sign in before creating a player profile' using errcode='42501'; end if;
  if not exists (select 1 from public.profiles p where p.id=v_uid and p.role='coach') then
    raise exception 'Only a coach account can create player profiles' using errcode='42501';
  end if;
  if p_name is null or btrim(p_name)='' then raise exception 'Player name is required' using errcode='22023'; end if;
  if p_age is not null and p_age not between 1 and 120 then raise exception 'Player age must be between 1 and 120' using errcode='22023'; end if;
  if p_default_fee is null or p_default_fee < 0 then raise exception 'Default session fee cannot be negative' using errcode='22023'; end if;
  if p_currency is null or length(btrim(p_currency::text)) <> 3 then raise exception 'Currency must be a three-letter code' using errcode='22023'; end if;
  if coalesce(p_status,'active') not in ('active','inactive') then raise exception 'Invalid player status' using errcode='22023'; end if;
  insert into public.students (
    coach_id,user_id,name,age,email,phone,player_level,focus_areas,
    default_fee,currency,status,origin_city
  ) values (
    v_uid,null,btrim(p_name),p_age,null,nullif(btrim(coalesce(p_phone,'')),''),
    nullif(btrim(coalesce(p_player_level,'')),''),
    nullif(btrim(coalesce(p_focus_areas,'')),''),
    coalesce(p_default_fee,0),upper(p_currency::text)::character(3),
    coalesce(p_status,'active'),nullif(btrim(coalesce(p_origin_city,'')),'')
  ) returning * into v_student;
  return to_jsonb(v_student);
end $$;

revoke all on function private.vpd_create_student(text,integer,text,text,text,numeric,character,text,text) from public,anon,authenticated;
grant execute on function private.vpd_create_student(text,integer,text,text,text,numeric,character,text,text) to authenticated;

create or replace function public.vpd_create_student(
  p_name text, p_age integer default null, p_phone text default null,
  p_player_level text default null, p_focus_areas text default null,
  p_default_fee numeric default 0, p_currency character(3) default 'INR',
  p_status text default 'active', p_origin_city text default null
)
returns jsonb language sql security invoker set search_path = ''
as $$ select private.vpd_create_student(
  p_name,p_age,p_phone,p_player_level,p_focus_areas,p_default_fee,p_currency,p_status,p_origin_city
); $$;

revoke all on function public.vpd_create_student(text,integer,text,text,text,numeric,character,text,text) from public,anon;
grant execute on function public.vpd_create_student(text,integer,text,text,text,numeric,character,text,text) to authenticated;
