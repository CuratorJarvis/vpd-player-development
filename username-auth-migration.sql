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


-- Player creation is performed through a narrow authenticated RPC.
-- The function derives coach_id from auth.uid(); the client cannot choose it.
create or replace function private.vpd_create_student(
  p_name text,
  p_age integer default null,
  p_phone text default null,
  p_player_level text default null,
  p_focus_areas text default null,
  p_default_fee numeric default 0,
  p_currency character(3) default 'INR',
  p_status text default 'active'
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_uid uuid := auth.uid();
  v_student public.students;
begin
  if v_uid is null then
    raise exception 'Sign in before creating a player profile'
      using errcode = '42501';
  end if;

  if not exists (
    select 1 from public.profiles p
    where p.id = v_uid and p.role = 'coach'
  ) then
    raise exception 'Only a coach account can create player profiles'
      using errcode = '42501';
  end if;

  if p_name is null or btrim(p_name) = '' then
    raise exception 'Player name is required' using errcode = '22023';
  end if;
  if p_age is not null and p_age not between 1 and 120 then
    raise exception 'Player age must be between 1 and 120' using errcode = '22023';
  end if;
  if p_default_fee is null or p_default_fee < 0 then
    raise exception 'Default session fee cannot be negative' using errcode = '22023';
  end if;
  if p_currency is null or length(btrim(p_currency::text)) <> 3 then
    raise exception 'Currency must be a three-letter code' using errcode = '22023';
  end if;
  if coalesce(p_status, 'active') not in ('active','inactive') then
    raise exception 'Invalid player status' using errcode = '22023';
  end if;

  insert into public.students (
    coach_id, user_id, name, age, email, phone,
    player_level, focus_areas, default_fee, currency, status
  )
  values (
    v_uid, null, btrim(p_name), p_age, null,
    nullif(btrim(coalesce(p_phone,'')), ''),
    nullif(btrim(coalesce(p_player_level,'')), ''),
    nullif(btrim(coalesce(p_focus_areas,'')), ''),
    coalesce(p_default_fee,0),
    upper(p_currency::text)::character(3),
    coalesce(p_status,'active')
  )
  returning * into v_student;

  return to_jsonb(v_student);
end;
$$;

revoke all on function private.vpd_create_student(
  text, integer, text, text, text, numeric, character, text
) from public, anon, authenticated;
grant execute on function private.vpd_create_student(
  text, integer, text, text, text, numeric, character, text
) to authenticated;

create or replace function public.vpd_create_student(
  p_name text,
  p_age integer default null,
  p_phone text default null,
  p_player_level text default null,
  p_focus_areas text default null,
  p_default_fee numeric default 0,
  p_currency character(3) default 'INR',
  p_status text default 'active'
)
returns jsonb
language sql
security invoker
set search_path = ''
as $$
  select private.vpd_create_student(
    p_name, p_age, p_phone, p_player_level, p_focus_areas,
    p_default_fee, p_currency, p_status
  );
$$;

revoke all on function public.vpd_create_student(
  text, integer, text, text, text, numeric, character, text
) from public, anon;
grant execute on function public.vpd_create_student(
  text, integer, text, text, text, numeric, character, text
) to authenticated;

-- Client inserts must go through the role-checking function above.
revoke insert on public.students from authenticated;


-- One account per player: maintain a single current, unclaimed invitation.
alter table public.student_invites
  add column if not exists revoked_at timestamptz;

-- Existing linked players cannot retain pending invites.
update public.student_invites i
set revoked_at = now()
from public.students s
where s.id = i.student_id
  and s.user_id is not null
  and i.claimed_at is null
  and i.revoked_at is null;

-- If legacy data has multiple pending invites, keep only the newest.
with ranked as (
  select id,
         row_number() over (partition by student_id order by created_at desc, id desc) as rn
  from public.student_invites
  where claimed_at is null and revoked_at is null
)
update public.student_invites i
set revoked_at = now()
from ranked r
where r.id = i.id and r.rn > 1;

create unique index if not exists student_invites_one_active_per_student_uidx
  on public.student_invites(student_id)
  where claimed_at is null and revoked_at is null;

create or replace function private.vpd_create_student_invite(p_student_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_uid uuid := auth.uid();
  v_student public.students%rowtype;
  v_token text;
  v_invite_id uuid;
  v_expires_at timestamptz;
begin
  if v_uid is null then raise exception 'Sign in first' using errcode = '42501'; end if;
  if not exists (
    select 1 from public.profiles p where p.id = v_uid and p.role = 'coach'
  ) then
    raise exception 'Only the coach can create player invitations' using errcode = '42501';
  end if;

  -- Lock player first; claim logic takes locks in the same order.
  select * into v_student
  from public.students s
  where s.id = p_student_id and s.coach_id = v_uid
  for update;

  if not found then raise exception 'Player not found in your roster'; end if;
  if v_student.user_id is not null then
    raise exception 'This player already has a linked VPD account. Only one account is allowed per player.';
  end if;

  -- Revoke all earlier unclaimed invitations (including expired ones).
  update public.student_invites
  set revoked_at = now()
  where student_id = p_student_id
    and claimed_at is null
    and revoked_at is null;

  v_token := encode(extensions.gen_random_bytes(32), 'hex');

  insert into public.student_invites(student_id, coach_id, email, token_hash, expires_at)
  values (
    p_student_id, v_uid, null,
    encode(extensions.digest(v_token, 'sha256'), 'hex'),
    now() + interval '7 days'
  )
  returning id, expires_at into v_invite_id, v_expires_at;

  return jsonb_build_object(
    'token', v_token,
    'invite_id', v_invite_id,
    'student_id', p_student_id,
    'expires_at', v_expires_at
  );
end;
$$;

revoke all on function private.vpd_create_student_invite(uuid) from public, anon, authenticated;
grant execute on function private.vpd_create_student_invite(uuid) to authenticated;

create or replace function public.vpd_create_student_invite(p_student_id uuid)
returns jsonb
language sql
security invoker
set search_path = ''
as $$
  select private.vpd_create_student_invite(p_student_id);
$$;

revoke all on function public.vpd_create_student_invite(uuid) from public, anon;
grant execute on function public.vpd_create_student_invite(uuid) to authenticated;

create or replace function private.vpd_claim_student_invite(p_token text)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_invite public.student_invites%rowtype;
  v_student public.students%rowtype;
  v_updated integer;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  if not exists (
    select 1 from public.profiles p where p.id = auth.uid() and p.role = 'student'
  ) then
    raise exception 'Only a student account can claim a player invitation';
  end if;
  if p_token is null or length(p_token) < 32 or length(p_token) > 256 then
    raise exception 'Invite is invalid, expired, revoked, or already used';
  end if;

  -- Locate player, then lock player before locking invitation to serialize
  -- claims made through separate invite tokens for the same player.
  select * into v_invite
  from public.student_invites
  where token_hash = encode(extensions.digest(p_token, 'sha256'), 'hex')
    and claimed_at is null and revoked_at is null and expires_at > now();
  if not found then raise exception 'Invite is invalid, expired, revoked, or already used'; end if;

  select * into v_student
  from public.students s where s.id = v_invite.student_id
  for update;
  if not found then raise exception 'Player profile no longer exists'; end if;
  if v_student.user_id is not null then
    raise exception 'This player profile is already linked to a VPD account. Only one account is allowed per player.';
  end if;

  select * into v_invite
  from public.student_invites
  where id = v_invite.id
    and token_hash = encode(extensions.digest(p_token, 'sha256'), 'hex')
    and claimed_at is null and revoked_at is null and expires_at > now()
  for update;
  if not found then
    raise exception 'This invitation is no longer active. Ask your coach for a new link.';
  end if;

  update public.students set user_id = auth.uid(), updated_at = now()
  where id = v_student.id and user_id is null;
  get diagnostics v_updated = row_count;
  if v_updated <> 1 then
    raise exception 'This player profile is already linked to a VPD account. Only one account is allowed per player.';
  end if;

  update public.student_invites
  set claimed_at = now(), claimed_by = auth.uid()
  where id = v_invite.id and claimed_at is null and revoked_at is null;
  get diagnostics v_updated = row_count;
  if v_updated <> 1 then raise exception 'This invitation was already used or revoked.'; end if;
  return true;
exception
  when unique_violation then
    raise exception 'This VPD account is already linked to a different player profile.';
end;
$$;

revoke all on function private.vpd_claim_student_invite(text) from public, anon, authenticated;
grant execute on function private.vpd_claim_student_invite(text) to authenticated;

create or replace function public.vpd_claim_student_invite(p_token text)
returns boolean
language sql
security invoker
set search_path = ''
as $$
  select private.vpd_claim_student_invite(p_token);
$$;

revoke all on function public.vpd_claim_student_invite(text) from public, anon;
grant execute on function public.vpd_claim_student_invite(text) to authenticated;


-- Token status lookup used by the login page. It returns no player/account details.
-- An unauthenticated visitor can only learn whether a random, high-entropy link
-- is usable, already claimed, or inactive.
grant usage on schema private to anon;

create or replace function private.vpd_check_student_invite(p_token text)
returns text
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_invite public.student_invites%rowtype;
  v_student public.students%rowtype;
  v_uid uuid := auth.uid();
begin
  if p_token is null or length(p_token) < 32 or length(p_token) > 256 then
    return 'invalid';
  end if;

  select * into v_invite
  from public.student_invites i
  where i.token_hash = encode(extensions.digest(p_token, 'sha256'), 'hex')
  limit 1;

  if not found then return 'invalid'; end if;

  select * into v_student
  from public.students s
  where s.id = v_invite.student_id;

  if not found then return 'invalid'; end if;

  if v_invite.claimed_at is not null or v_student.user_id is not null then
    if v_uid is not null and (
      v_student.user_id = v_uid
      or (v_student.user_id is null and v_invite.claimed_by = v_uid)
    ) then
      return 'claimed_by_you';
    end if;
    return 'claimed';
  end if;

  if v_invite.revoked_at is not null or v_invite.expires_at <= now() then
    return 'inactive';
  end if;

  if v_uid is not null and exists (
    select 1 from public.students s where s.user_id = v_uid
  ) then
    return 'account_already_linked';
  end if;

  return 'available';
end;
$$;

revoke all on function private.vpd_check_student_invite(text) from public, anon, authenticated;
grant execute on function private.vpd_check_student_invite(text) to anon, authenticated;

create or replace function public.vpd_check_student_invite(p_token text)
returns text
language sql
security invoker
set search_path = ''
as $$
  select private.vpd_check_student_invite(p_token);
$$;

revoke all on function public.vpd_check_student_invite(text) from public;
grant execute on function public.vpd_check_student_invite(text) to anon, authenticated;
