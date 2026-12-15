-- VPD calendar support
-- Run after coach-session-privacy-migration.sql on a fresh project.
-- Existing session rows are marked completed when they are in the past and
-- scheduled when they are in the future. New session rows default to scheduled.

alter table public.sessions
  add column if not exists session_status text;

update public.sessions
set session_status = case
  when session_date <= now() then 'completed'
  else 'scheduled'
end
where session_status is null
   or session_status not in ('scheduled','completed','cancelled');

alter table public.sessions
  alter column session_status set default 'scheduled',
  alter column session_status set not null;

alter table public.sessions
  drop constraint if exists sessions_session_status_check;

alter table public.sessions
  add constraint sessions_session_status_check
  check (session_status in ('scheduled','completed','cancelled'));
