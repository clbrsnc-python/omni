-- OmniScholar Neon Postgres Schema (Replaces Supabase schema.sql — Zero 7-day pause)
-- Run in Neon SQL Editor after enabling Neon Auth and Neon Data API on your branch.

create extension if not exists pgcrypto;

-- 1. User profiles (synced on sign-in from Neon Auth JWT / user object)
create table if not exists public.profiles (
  id text primary key,
  email text,
  full_name text,
  is_admin boolean not null default false,
  created_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now()
);

-- 2. Usage & authentication activity logs
create table if not exists public.activity_logs (
  id bigint generated always as identity primary key,
  user_id text not null,
  activity text not null,
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists activity_logs_user_created_idx
  on public.activity_logs(user_id, created_at desc);

create index if not exists activity_logs_created_idx
  on public.activity_logs(created_at desc);

-- 3. Authorized Gmail allowlist (managed by admins in admin.html, checked on sign-in in index.html)
create table if not exists public.allowed_emails (
  email text primary key,
  note text not null default '',
  added_at timestamptz not null default now()
);

-- 4. Private encrypted Scopus API keys (accessed ONLY by the Cloudflare Worker using DB owner connection)
create table if not exists public.user_scopus_keys (
  user_id text primary key,
  ciphertext text not null,
  iv text not null,
  updated_at timestamptz not null default now()
);

-- 5. Enable Row-Level Security (RLS) on all tables
alter table public.profiles enable row level security;
alter table public.activity_logs enable row level security;
alter table public.allowed_emails enable row level security;
alter table public.user_scopus_keys enable row level security;

-- Helper: check if the current Neon Auth user is an administrator
create or replace function public.is_omnischolar_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.user_id() and is_admin = true
  );
$$;

-- Helper: prevent non-admin clients from escalating is_admin on profile upsert
create or replace function public.protect_profile_admin_flag()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  if tg_op = 'INSERT' then
    new.is_admin := false;
  elsif tg_op = 'UPDATE' and new.is_admin is distinct from old.is_admin then
    if current_user = 'authenticated' then
      new.is_admin := old.is_admin;
    end if;
  end if;
  return new;
end;
$$;

drop trigger if exists trg_protect_profile_admin_flag on public.profiles;
create trigger trg_protect_profile_admin_flag
before insert or update on public.profiles
for each row execute function public.protect_profile_admin_flag();

-- 5. RLS Policies using Neon's auth.user_id() (provided by pg_session_jwt)
drop policy if exists "Users read own profile" on public.profiles;
create policy "Users read own profile"
  on public.profiles for select to authenticated
  using (id = auth.user_id());

drop policy if exists "Users upsert own profile" on public.profiles;
create policy "Users upsert own profile"
  on public.profiles for insert to authenticated
  with check (id = auth.user_id() and is_admin = false);

drop policy if exists "Users update own profile" on public.profiles;
create policy "Users update own profile"
  on public.profiles for update to authenticated
  using (id = auth.user_id())
  with check (id = auth.user_id());

drop policy if exists "Admins read all profiles" on public.profiles;
create policy "Admins read all profiles"
  on public.profiles for select to authenticated
  using (public.is_omnischolar_admin());

drop policy if exists "Users insert own activity" on public.activity_logs;
create policy "Users insert own activity"
  on public.activity_logs for insert to authenticated
  with check (user_id = auth.user_id());

drop policy if exists "Admins read activity logs" on public.activity_logs;
create policy "Admins read activity logs"
  on public.activity_logs for select to authenticated
  using (public.is_omnischolar_admin());

drop policy if exists "Authenticated users read allowed emails" on public.allowed_emails;
create policy "Authenticated users read allowed emails"
  on public.allowed_emails for select to authenticated
  using (true);

drop policy if exists "Admins manage allowed emails" on public.allowed_emails;
create policy "Admins manage allowed emails"
  on public.allowed_emails for all to authenticated
  using (public.is_omnischolar_admin())
  with check (public.is_omnischolar_admin());

-- No policies on user_scopus_keys for authenticated/anonymous: only server-side Worker can read/write.

-- 6. Explicit grants for Neon Data API roles
grant usage on schema public to authenticated;
grant select, insert, update on public.profiles to authenticated;
grant insert, select on public.activity_logs to authenticated;
grant select, insert, update, delete on public.allowed_emails to authenticated;
grant usage, select on all sequences in schema public to authenticated;
revoke all on public.user_scopus_keys from public, authenticated, anonymous;

-- After signing in once on your live site, promote yourself to administrator in Neon SQL Editor:
-- update public.profiles set is_admin = true where email = 'YOUR_ADMIN_EMAIL';
