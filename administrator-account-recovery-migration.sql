-- VPD administrator-only account recovery
-- Promotes no account automatically. After identifying the administrator's
-- existing username, an owner runs:
-- update public.profiles set role='admin' where username=lower('ADMIN_USERNAME');
--
-- The only supported authenticated profile edit is full_name. Users cannot
-- promote themselves by changing profiles.role or profiles.username.

alter table public.profiles drop constraint if exists profiles_role_check;
alter table public.profiles add constraint profiles_role_check
  check (role in ('coach','student','admin'));

revoke update on public.profiles from authenticated;
revoke update(id, full_name, role, created_at, username) on public.profiles from authenticated;
grant update(full_name) on public.profiles to authenticated;

create or replace function private.vpd_is_admin()
returns boolean language sql stable security definer set search_path = ''
as $$
  select exists (select 1 from public.profiles p where p.id=auth.uid() and p.role='admin');
$$;
revoke all on function private.vpd_is_admin() from public,anon;
grant execute on function private.vpd_is_admin() to authenticated;

create table if not exists private.vpd_pending_admin_password_changes (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);
alter table private.vpd_pending_admin_password_changes enable row level security;
revoke all on private.vpd_pending_admin_password_changes from public,anon,authenticated;
grant usage on schema private to service_role;

create or replace function private.vpd_has_pending_admin_password_change()
returns boolean language sql security definer set search_path = ''
as $$
  select exists (
    select 1 from private.vpd_pending_admin_password_changes p where p.user_id=auth.uid()
  );
$$;
revoke all on function private.vpd_has_pending_admin_password_change() from public,anon;
grant execute on function private.vpd_has_pending_admin_password_change() to authenticated;

create or replace function public.vpd_has_pending_admin_password_change()
returns boolean language sql security invoker set search_path = ''
as $$ select private.vpd_has_pending_admin_password_change(); $$;
revoke all on function public.vpd_has_pending_admin_password_change() from public,anon;
grant execute on function public.vpd_has_pending_admin_password_change() to authenticated;

create or replace function private.vpd_complete_pending_admin_password_change()
returns boolean language plpgsql security definer set search_path = ''
as $$
declare v_count integer;
begin
  delete from private.vpd_pending_admin_password_changes where user_id=auth.uid();
  get diagnostics v_count=row_count;
  return v_count=1;
end;
$$;
revoke all on function private.vpd_complete_pending_admin_password_change() from public,anon;
grant execute on function private.vpd_complete_pending_admin_password_change() to authenticated;

create or replace function public.vpd_complete_pending_admin_password_change()
returns boolean language sql security invoker set search_path = ''
as $$ select private.vpd_complete_pending_admin_password_change(); $$;
revoke all on function public.vpd_complete_pending_admin_password_change() from public,anon;
grant execute on function public.vpd_complete_pending_admin_password_change() to authenticated;

create or replace function private.vpd_mark_admin_password_change(p_user_id uuid)
returns boolean language plpgsql security definer set search_path = ''
as $$
begin
  insert into private.vpd_pending_admin_password_changes(user_id,created_at)
  values(p_user_id,now())
  on conflict(user_id) do update set created_at=excluded.created_at;
  return true;
end;
$$;
revoke all on function private.vpd_mark_admin_password_change(uuid) from public,anon,authenticated;
grant execute on function private.vpd_mark_admin_password_change(uuid) to service_role;

create or replace function public.vpd_mark_admin_password_change(p_user_id uuid)
returns boolean language sql security invoker set search_path = ''
as $$ select private.vpd_mark_admin_password_change(p_user_id); $$;
revoke all on function public.vpd_mark_admin_password_change(uuid) from public,anon,authenticated;
grant execute on function public.vpd_mark_admin_password_change(uuid) to service_role;

create or replace function private.vpd_clear_admin_password_change(p_user_id uuid)
returns boolean language plpgsql security definer set search_path = ''
as $$
begin
  delete from private.vpd_pending_admin_password_changes where user_id=p_user_id;
  return true;
end;
$$;
revoke all on function private.vpd_clear_admin_password_change(uuid) from public,anon,authenticated;
grant execute on function private.vpd_clear_admin_password_change(uuid) to service_role;

create or replace function public.vpd_clear_admin_password_change(p_user_id uuid)
returns boolean language sql security invoker set search_path = ''
as $$ select private.vpd_clear_admin_password_change(p_user_id); $$;
revoke all on function public.vpd_clear_admin_password_change(uuid) from public,anon,authenticated;
grant execute on function public.vpd_clear_admin_password_change(uuid) to service_role;

-- The administrator console is the only route for restoring another
-- account's password. Users may still generate their own recovery codes.
revoke all on function public.vpd_create_student_recovery_code(uuid) from public, anon, authenticated;
revoke all on function private.vpd_create_student_recovery_code(uuid) from public, anon, authenticated;
