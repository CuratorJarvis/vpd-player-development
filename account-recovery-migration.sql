-- VPD username-only account recovery
-- Recovery codes are 256-bit random values. Only their SHA-256 hashes are stored.
-- Auth Admin password updates are performed by the vpd-account-recovery Edge Function.

create table if not exists private.vpd_account_recovery_codes (
  user_id uuid primary key references auth.users(id) on delete cascade,
  code_hash text not null,
  created_at timestamptz not null default now(),
  used_at timestamptz,
  reserved_at timestamptz,
  reservation_id uuid
);
alter table private.vpd_account_recovery_codes enable row level security;
revoke all on private.vpd_account_recovery_codes from public, anon, authenticated;
grant usage on schema private to service_role;

create or replace function private.vpd_has_recovery_code()
returns boolean language sql security definer set search_path = ''
as $$
  select exists (
    select 1 from private.vpd_account_recovery_codes c
    where c.user_id = auth.uid() and c.used_at is null
  );
$$;
revoke all on function private.vpd_has_recovery_code() from public, anon;
grant execute on function private.vpd_has_recovery_code() to authenticated;

create or replace function public.vpd_has_recovery_code()
returns boolean language sql security invoker set search_path = ''
as $$ select private.vpd_has_recovery_code(); $$;
revoke all on function public.vpd_has_recovery_code() from public, anon;
grant execute on function public.vpd_has_recovery_code() to authenticated;

create or replace function private.vpd_create_recovery_code()
returns text language plpgsql security definer set search_path = ''
as $$
declare
  v_uid uuid := auth.uid();
  v_code text;
begin
  if v_uid is null then raise exception 'Sign in to create a recovery code' using errcode = '42501'; end if;
  if not exists (select 1 from public.profiles p where p.id = v_uid) then
    raise exception 'VPD account not found' using errcode = '42501';
  end if;
  v_code := encode(extensions.gen_random_bytes(32), 'hex');
  insert into private.vpd_account_recovery_codes(user_id,code_hash,created_at,used_at,reserved_at,reservation_id)
  values(v_uid,encode(extensions.digest(convert_to(v_code,'UTF8'),'sha256'),'hex'),now(),null,null,null)
  on conflict(user_id) do update
    set code_hash=excluded.code_hash,created_at=now(),used_at=null,reserved_at=null,reservation_id=null;
  return v_code;
end $$;
revoke all on function private.vpd_create_recovery_code() from public, anon;
grant execute on function private.vpd_create_recovery_code() to authenticated;

create or replace function public.vpd_create_recovery_code()
returns text language sql security invoker set search_path = ''
as $$ select private.vpd_create_recovery_code(); $$;
revoke all on function public.vpd_create_recovery_code() from public, anon;
grant execute on function public.vpd_create_recovery_code() to authenticated;

create or replace function private.vpd_create_student_recovery_code(p_student_id uuid)
returns text language plpgsql security definer set search_path = ''
as $$
declare
  v_uid uuid := auth.uid();
  v_student public.students%rowtype;
  v_code text;
begin
  if v_uid is null or not exists (
    select 1 from public.profiles p where p.id=v_uid and p.role='coach'
  ) then
    raise exception 'Only a coach can create a student recovery code' using errcode='42501';
  end if;
  select * into v_student from public.students s
  where s.id=p_student_id and s.coach_id=v_uid for update;
  if not found then raise exception 'Player not found in this coach roster'; end if;
  if v_student.user_id is null then raise exception 'This player does not have a linked VPD account'; end if;

  v_code := encode(extensions.gen_random_bytes(32),'hex');
  insert into private.vpd_account_recovery_codes(user_id,code_hash,created_at,used_at,reserved_at,reservation_id)
  values(v_student.user_id,encode(extensions.digest(convert_to(v_code,'UTF8'),'sha256'),'hex'),now(),null,null,null)
  on conflict(user_id) do update
    set code_hash=excluded.code_hash,created_at=now(),used_at=null,reserved_at=null,reservation_id=null;
  return v_code;
end $$;
revoke all on function private.vpd_create_student_recovery_code(uuid) from public, anon;
grant execute on function private.vpd_create_student_recovery_code(uuid) to authenticated;

create or replace function public.vpd_create_student_recovery_code(p_student_id uuid)
returns text language sql security invoker set search_path = ''
as $$ select private.vpd_create_student_recovery_code(p_student_id); $$;
revoke all on function public.vpd_create_student_recovery_code(uuid) from public, anon;
grant execute on function public.vpd_create_student_recovery_code(uuid) to authenticated;

create or replace function private.vpd_reserve_password_recovery(
  p_username text, p_code_hash text, p_reservation_id uuid
)
returns uuid language plpgsql security definer set search_path = ''
as $$
declare
  v_uid uuid;
  v_code private.vpd_account_recovery_codes%rowtype;
begin
  if p_username is null or p_code_hash is null or p_reservation_id is null then return null; end if;
  select p.id into v_uid from public.profiles p
  where lower(p.username)=lower(btrim(p_username)) limit 1;
  if v_uid is null then return null; end if;

  select * into v_code from private.vpd_account_recovery_codes c
  where c.user_id=v_uid for update;

  if not found or v_code.code_hash<>p_code_hash or v_code.used_at is not null
     or (v_code.reserved_at is not null and v_code.reserved_at>now()-interval '10 minutes') then
    return null;
  end if;

  update private.vpd_account_recovery_codes
  set reserved_at=now(),reservation_id=p_reservation_id
  where user_id=v_uid;
  return v_uid;
end $$;
revoke all on function private.vpd_reserve_password_recovery(text,text,uuid) from public, anon, authenticated;
grant execute on function private.vpd_reserve_password_recovery(text,text,uuid) to service_role;

create or replace function public.vpd_reserve_password_recovery(
  p_username text, p_code_hash text, p_reservation_id uuid
)
returns uuid language sql security invoker set search_path = ''
as $$ select private.vpd_reserve_password_recovery(p_username,p_code_hash,p_reservation_id); $$;
revoke all on function public.vpd_reserve_password_recovery(text,text,uuid) from public, anon, authenticated;
grant execute on function public.vpd_reserve_password_recovery(text,text,uuid) to service_role;

create or replace function private.vpd_complete_password_recovery(p_user_id uuid,p_reservation_id uuid)
returns boolean language plpgsql security definer set search_path = ''
as $$
declare v_count integer;
begin
  update private.vpd_account_recovery_codes
  set used_at=now(),reserved_at=null,reservation_id=null
  where user_id=p_user_id and reservation_id=p_reservation_id and used_at is null;
  get diagnostics v_count=row_count;
  return v_count=1;
end $$;
revoke all on function private.vpd_complete_password_recovery(uuid,uuid) from public, anon, authenticated;
grant execute on function private.vpd_complete_password_recovery(uuid,uuid) to service_role;

create or replace function public.vpd_complete_password_recovery(p_user_id uuid,p_reservation_id uuid)
returns boolean language sql security invoker set search_path = ''
as $$ select private.vpd_complete_password_recovery(p_user_id,p_reservation_id); $$;
revoke all on function public.vpd_complete_password_recovery(uuid,uuid) from public, anon, authenticated;
grant execute on function public.vpd_complete_password_recovery(uuid,uuid) to service_role;

create or replace function private.vpd_release_password_recovery(p_user_id uuid,p_reservation_id uuid)
returns boolean language plpgsql security definer set search_path = ''
as $$
declare v_count integer;
begin
  update private.vpd_account_recovery_codes
  set reserved_at=null,reservation_id=null
  where user_id=p_user_id and reservation_id=p_reservation_id and used_at is null;
  get diagnostics v_count=row_count;
  return v_count=1;
end $$;
revoke all on function private.vpd_release_password_recovery(uuid,uuid) from public, anon, authenticated;
grant execute on function private.vpd_release_password_recovery(uuid,uuid) to service_role;

create or replace function public.vpd_release_password_recovery(p_user_id uuid,p_reservation_id uuid)
returns boolean language sql security invoker set search_path = ''
as $$ select private.vpd_release_password_recovery(p_user_id,p_reservation_id); $$;
revoke all on function public.vpd_release_password_recovery(uuid,uuid) from public, anon, authenticated;
grant execute on function public.vpd_release_password_recovery(uuid,uuid) to service_role;
