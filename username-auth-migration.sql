-- VPD username-only authentication migration.
-- Applied to the configured project. Supabase Auth password login still requires
-- an email-or-phone identifier; VPD uses a non-deliverable internal @users.vpd.invalid alias.
-- No real email or phone is collected. Disable Supabase Email Confirmations.

alter table public.profiles add column if not exists username text;
update public.profiles
set username = 'user_' || left(replace(id::text, '-', ''), 12)
where username is null or btrim(username) = '';
alter table public.profiles alter column username set not null;

do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conrelid = 'public.profiles'::regclass
      and conname = 'profiles_username_format_check'
  ) then
    alter table public.profiles
      add constraint profiles_username_format_check
      check (username ~ '^[a-z0-9][a-z0-9._-]{2,23}$');
  end if;
end $$;
create unique index if not exists profiles_username_lower_uidx
  on public.profiles (lower(username));

alter table public.students alter column email drop not null;
alter table public.student_invites alter column email drop not null;

create or replace function private.vpd_handle_new_user()
returns trigger language plpgsql security definer set search_path = ''
as $$
declare
  v_username text := lower(btrim(coalesce(new.raw_user_meta_data->>'username', '')));
  v_full_name text := btrim(coalesce(new.raw_user_meta_data->>'full_name', ''));
begin
  if v_username !~ '^[a-z0-9][a-z0-9._-]{2,23}$' then
    raise exception 'Username must be 3–24 characters and use letters, numbers, dot, underscore or hyphen';
  end if;
  insert into public.profiles(id, full_name, role, username)
  values (new.id, v_full_name, 'student', v_username)
  on conflict (id) do nothing;
  return new;
end;
$$;

create or replace function private.vpd_claim_student_invite(p_token text)
returns boolean language plpgsql security definer set search_path = ''
as $$
declare
  v_invite public.student_invites%rowtype;
  v_updated integer;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  if not exists (select 1 from public.profiles p where p.id = auth.uid() and p.role = 'student') then
    raise exception 'Only a student account can claim a player invitation';
  end if;
  if p_token is null or length(p_token) < 32 or length(p_token) > 256 then
    raise exception 'Invite is invalid, expired, or already used';
  end if;
  select * into v_invite from public.student_invites
  where token_hash = encode(extensions.digest(p_token, 'sha256'), 'hex')
    and claimed_at is null and expires_at > now()
  for update;
  if not found then raise exception 'Invite is invalid, expired, or already used'; end if;
  update public.students set user_id = auth.uid(), updated_at = now()
  where id = v_invite.student_id and user_id is null;
  get diagnostics v_updated = row_count;
  if v_updated <> 1 then raise exception 'This player profile is already linked to an account'; end if;
  update public.student_invites set claimed_at = now(), claimed_by = auth.uid()
  where id = v_invite.id;
  return true;
end;
$$;
revoke all on function private.vpd_claim_student_invite(text) from public, anon;
grant execute on function private.vpd_claim_student_invite(text) to authenticated;

create or replace function public.vpd_claim_student_invite(p_token text)
returns boolean language sql security invoker set search_path = ''
as $$ select private.vpd_claim_student_invite(p_token); $$;
revoke all on function public.vpd_claim_student_invite(text) from public, anon;
grant execute on function public.vpd_claim_student_invite(text) to authenticated;
