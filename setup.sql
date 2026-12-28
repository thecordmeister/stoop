-- Stoop database setup. Paste all of this into Supabase > SQL Editor and press Run.
-- Safe to run again after an update: it keeps every account, message and the invite code.
-- The result at the bottom is your invite code. The first person to sign up becomes the owner.

create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;
create schema if not exists private;

create table if not exists private.settings (id int primary key default 1 check (id = 1), invite text not null);
insert into private.settings (invite)
  values (upper(encode(extensions.gen_random_bytes(6), 'hex'))) on conflict do nothing;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text not null unique,
  is_owner boolean not null default false,
  created_at timestamptz not null default now()
);
create unique index if not exists one_owner on public.profiles (is_owner) where is_owner;

create table if not exists public.docs (
  path text primary key,
  coll text not null,
  dm text,
  data jsonb not null,
  at bigint generated always as ((data->>'at')::bigint) stored,
  rev bigint not null default 1
);
create index if not exists docs_coll_at on public.docs (coll, at desc);
create index if not exists docs_by_at on public.docs ((data->>'by'), at desc);
create index if not exists docs_path_prefix on public.docs (path text_pattern_ops);

-- who may do what
create or replace function private.is_owner(u uuid) returns boolean language sql stable security definer set search_path = '' as
$$ select exists (select 1 from public.profiles where id = u and is_owner) $$;

create or replace function private.active(u uuid) returns boolean language sql stable security definer set search_path = '' as
$$ select exists (select 1 from public.profiles where id = u)
     and not coalesce((select (data->>'out')::boolean from public.docs where path = 'grants/' || u), false) $$;

create or replace function private.can_write(u uuid) returns boolean language sql stable security definer set search_path = '' as
$$ select private.active(u) and coalesce((select (data->>'until')::numeric from public.docs where path = 'grants/' || u), 0)
     <= extract(epoch from clock_timestamp()) * 1000 $$;

create or replace function private.is_admin(u uuid) returns boolean language sql stable security definer set search_path = '' as
$$ select private.is_owner(u) or exists (select 1 from public.docs where path = 'members/' || u and data->>'role' = 'admin') $$;

create or replace function private.is_mod(u uuid) returns boolean language sql stable security definer set search_path = '' as
$$ select private.is_admin(u)
     or exists (select 1 from public.docs where path = 'members/' || u and data->>'role' = 'mod')
     or exists (select 1 from public.docs g cross join lateral jsonb_array_elements_text(g.data->'roles') r(id)
                join public.docs d on d.path = 'roles/' || r.id
                where g.path = 'grants/' || u and (d.data->>'mod')::boolean) $$;

create or replace function private.txt(d jsonb, k text, n int) returns text language sql immutable set search_path = '' as
$$ select left(coalesce(d->>k, ''), n) $$;

create or replace function private.flag(d jsonb, k text) returns boolean language sql immutable set search_path = '' as
$$ select coalesce(d->k = 'true'::jsonb, false) $$;

create or replace function private.num(d jsonb, k text) returns bigint language sql immutable set search_path = '' as
$$ select case when jsonb_typeof(d->k) = 'number' then trunc(least(greatest((d->>k)::numeric, 0), 8000000000000000))::bigint else 0 end $$;

create or replace function private.words(d jsonb, k text, n int, len int) returns jsonb language sql immutable set search_path = '' as
$$ select coalesce((select jsonb_agg(left(x, len) order by i)
     from jsonb_array_elements_text(case when jsonb_typeof(d->k) = 'array' then d->k else '[]'::jsonb end) with ordinality t(x, i)
     where i <= n and x <> ''), '[]'::jsonb) $$;

-- accounts: an invite code is needed, and the first account is the owner
create or replace function private.before_signup() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if not exists (select 1 from private.settings where invite = upper(trim(coalesce(new.raw_user_meta_data->>'invite', '')))) then
    raise exception 'stoop:invite';
  end if;
  if split_part(coalesce(new.email, ''), '@', 1) !~ '^[a-z0-9_]{3,20}$' then raise exception 'stoop:username'; end if;
  new.raw_user_meta_data := '{}'::jsonb;
  return new;
end $$;

create or replace function private.after_signup() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  perform pg_advisory_xact_lock(7466);
  insert into public.profiles (id, username, is_owner)
    values (new.id, split_part(new.email, '@', 1), not exists (select 1 from public.profiles));
  insert into public.docs (path, coll, data) values ('members/' || new.id, 'members',
    jsonb_build_object('status', '', 'nick', '', 'role', '', 'at', (extract(epoch from clock_timestamp()) * 1000)::bigint));
  return new;
end $$;

drop trigger if exists stoop_before_signup on auth.users;
create trigger stoop_before_signup before insert on auth.users for each row execute function private.before_signup();
drop trigger if exists stoop_after_signup on auth.users;
create trigger stoop_after_signup after insert on auth.users for each row execute function private.after_signup();

create or replace function public.check_signup(p_username text, p_code text) returns text language sql stable security definer set search_path = '' as
$$ select case when not exists (select 1 from private.settings where invite = upper(trim(p_code))) then 'code'
     when exists (select 1 from public.profiles where username = lower(p_username)) then 'taken' else 'ok' end $$;

create or replace function public.invite_code(p_new boolean default false) returns text language plpgsql security definer set search_path = '' as $$
begin
  if not private.is_admin(auth.uid()) or not private.can_write(auth.uid()) then raise exception 'stoop:denied'; end if;
  if p_new then update private.settings set invite = upper(encode(extensions.gen_random_bytes(6), 'hex')) where id = 1; end if;
  return (select invite from private.settings);
end $$;

create or replace function public.reset_password(p_user uuid, p_password text) returns void language plpgsql security definer set search_path = '' as $$
begin
  if not private.is_owner(auth.uid()) then raise exception 'stoop:denied'; end if;
  if length(p_password) < 8 or octet_length(p_password) > 72 then raise exception 'stoop:denied'; end if;
  update auth.users set encrypted_password = extensions.crypt(p_password, extensions.gen_salt('bf', 10)), updated_at = now() where id = p_user;
  delete from auth.sessions where user_id = p_user;
end $$;

-- every write goes through doc_write or doc_delete
create or replace function public.doc_write(p_path text, p_data jsonb, p_update boolean default false) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  me uuid := auth.uid(); my text := auth.uid()::text; now_ms bigint := (extract(epoch from clock_timestamp()) * 1000)::bigint;
  s text[] := string_to_array(p_path, '/'); n int := cardinality(string_to_array(p_path, '/'));
  kind text; dmid text; old jsonb; d jsonb; k text; k2 text; v jsonb; pl jsonb; opts jsonb; parent text; target uuid; res public.docs;
begin
  if me is null or not private.can_write(me) then raise exception 'stoop:denied'; end if;
  if jsonb_typeof(p_data) is distinct from 'object' or octet_length(p_data::text) > 40000 then raise exception 'stoop:denied'; end if;
  if n is null or n not in (2, 4, 6) or length(p_path) > 300 or p_path !~ '^[A-Za-z0-9_/-]+$' or '' = any(s) then raise exception 'stoop:denied'; end if;
  kind := s[n - 1];
  if (n = 2 and kind not in ('spaces','rooms','members','roles','grants','events','emoji','dms'))
     or (n > 2 and (s[1] not in ('rooms','dms') or s[3] <> 'messages')) or (n = 6 and s[5] <> 'replies') then raise exception 'stoop:denied'; end if;
  if s[1] = 'dms' then
    dmid := s[2];
    if my <> split_part(dmid, '_', 1) and my <> split_part(dmid, '_', 2) then raise exception 'stoop:denied'; end if;
  end if;
  if n > 2 then
    parent := array_to_string(s[1:n - 2], '/');
    perform 1 from public.docs where path = parent for update;
    if not found then raise exception 'stoop:denied'; end if;
  end if;
  select data into old from public.docs where path = p_path for update;
  if p_update and old is null then raise exception 'stoop:denied'; end if;

  if kind in ('messages', 'replies') then
    if old is null then
      if (select count(*) from (select 1 from public.docs where data->>'by' = my and at > now_ms - 10000 limit 15) x) >= 15 then raise exception 'stoop:slow'; end if;
      d := jsonb_build_object('text', private.txt(p_data, 'text', 8000), 'by', my, 'at', now_ms);
      if jsonb_typeof(p_data->'re') = 'object' then d := d || jsonb_build_object('re', jsonb_build_object('id', private.txt(p_data->'re', 'id', 64), 'by', private.txt(p_data->'re', 'by', 64))); end if;
      v := private.words(p_data, 'imgs', 10, 64);
      if v <> '[]'::jsonb then d := d || jsonb_build_object('imgs', v); end if;
      if coalesce(p_data->>'title', '') <> '' and kind = 'messages' then
        d := d || jsonb_build_object('title', private.txt(p_data, 'title', 120), 'tags', private.words(p_data, 'tags', 5, 40)); end if;
      if jsonb_typeof(p_data->'poll') = 'object' then
        pl := p_data->'poll'; opts := private.words(pl, 'opts', 10, 80);
        if jsonb_array_length(opts) < 2 or coalesce(pl->>'q', '') = '' then raise exception 'stoop:denied'; end if;
        d := d || jsonb_build_object('poll', jsonb_build_object('q', private.txt(pl, 'q', 200), 'opts', opts, 'multi', private.flag(pl, 'multi'), 'ends', private.num(pl, 'ends')));
      end if;
      if d->>'text' = '' and not d ?| array['imgs','title','poll'] then raise exception 'stoop:denied'; end if;
    else
      if not p_update then raise exception 'stoop:denied'; end if;
      d := old;
      for k, v in select * from jsonb_each(p_data) loop
        if k = 'text' then
          if old->>'by' <> my or private.txt(p_data, 'text', 8000) = '' then raise exception 'stoop:denied'; end if;
          d := d || jsonb_build_object('text', private.txt(p_data, 'text', 8000), 'ed', true);
        elsif k = 'ed' then null;
        elsif k = 'pin' then d := d || jsonb_build_object('pin', private.flag(p_data, 'pin'));
        elsif k in ('rx', 'votes') and jsonb_typeof(v) = 'object' then
          if k = 'votes' and (d->'poll' is null or (private.num(d->'poll', 'ends') > 0 and private.num(d->'poll', 'ends') < now_ms)) then raise exception 'stoop:denied'; end if;
          for k2, pl in select * from jsonb_each(v) loop
            if length(k2) > 70 or jsonb_typeof(pl) <> 'object' or (pl - my) <> '{}'::jsonb then raise exception 'stoop:denied'; end if;
            if k = 'votes' and (k2 !~ '^[0-9]$' or k2::int >= jsonb_array_length(d->'poll'->'opts')) then raise exception 'stoop:denied'; end if;
            if private.flag(pl, my) then
              if k = 'votes' and not private.flag(d->'poll', 'multi') then
                d := jsonb_set(d, '{votes}', coalesce((select jsonb_object_agg(key, value - my) from jsonb_each(d->'votes')), '{}'::jsonb));
              end if;
              d := jsonb_set(d, array[k], coalesce(d->k, '{}'::jsonb));
              d := jsonb_set(d, array[k, k2], coalesce(d->k->k2, '{}'::jsonb) || jsonb_build_object(my, true));
              if (select count(*) from jsonb_object_keys(d->k)) > 30 then raise exception 'stoop:denied'; end if;
            elsif d->k->k2 is not null then
              d := jsonb_set(d, array[k, k2], (d->k->k2) - my);
              if k = 'rx' and d->k->k2 = '{}'::jsonb then d := d #- array[k, k2]; end if;
            end if;
          end loop;
        else raise exception 'stoop:denied'; end if;
      end loop;
    end if;

  elsif kind = 'members' then
    if s[2] = my then
      d := jsonb_build_object('status', private.txt(p_data, 'status', 60), 'nick', private.txt(p_data, 'nick', 32), 'role', coalesce(old->>'role', ''), 'at', coalesce((old->>'at')::bigint, now_ms));
      if p_update then raise exception 'stoop:denied'; end if;
    else
      target := s[2]::uuid;
      if old is null or not p_update or (p_data - 'role') <> '{}'::jsonb or private.txt(p_data, 'role', 9) not in ('', 'mod', 'admin')
         or not private.is_admin(me) or private.is_owner(target)
         or (not private.is_owner(me) and (old->>'role' = 'admin' or p_data->>'role' = 'admin')) then raise exception 'stoop:denied'; end if;
      d := old || jsonb_build_object('role', private.txt(p_data, 'role', 9));
    end if;

  elsif kind in ('roles', 'grants') then
    if not private.is_owner(me) or p_update then raise exception 'stoop:denied'; end if;
    if kind = 'roles' then
      d := jsonb_build_object('name', private.txt(p_data, 'name', 30), 'color', least(private.num(p_data, 'color'), 6), 'mod', private.flag(p_data, 'mod'), 'at', coalesce((old->>'at')::bigint, now_ms));
    else
      if not exists (select 1 from public.profiles where id::text = s[2]) then raise exception 'stoop:denied'; end if;
      d := jsonb_build_object('roles', private.words(p_data, 'roles', 30, 64), 'until', private.num(p_data, 'until'), 'out', private.flag(p_data, 'out'));
      if s[2] = my then d := d || '{"until":0,"out":false}'; end if;
    end if;

  elsif kind = 'dms' then
    if old is not null then d := old;
    else
      if split_part(dmid, '_', 1) >= split_part(dmid, '_', 2) or dmid <> split_part(dmid, '_', 1) || '_' || split_part(dmid, '_', 2)
         or (select count(*) from public.profiles where id::text in (split_part(dmid, '_', 1), split_part(dmid, '_', 2))) <> 2 then raise exception 'stoop:denied'; end if;
      d := jsonb_build_object('a', split_part(dmid, '_', 1), 'b', split_part(dmid, '_', 2), 'at', now_ms, 'last', 0, 'lastBy', my, 'by', my);
    end if;

  else -- spaces, rooms, events, emoji
    if old is null then
      if (select count(*) from (select 1 from public.docs where data->>'by' = my and at > now_ms - 10000 limit 15) x) >= 15 then raise exception 'stoop:slow'; end if;
      if kind <> 'spaces' then
        perform 1 from public.docs where path = 'spaces/' || private.txt(p_data, 'space', 64) for share;
        if not found then raise exception 'stoop:denied'; end if;
      end if;
      d := jsonb_build_object('by', my, 'at', now_ms);
      if kind <> 'spaces' then d := d || jsonb_build_object('space', p_data->>'space'); end if;
      if kind = 'spaces' then d := d || jsonb_build_object('name', private.txt(p_data, 'name', 40));
      elsif kind = 'rooms' then
        d := d || jsonb_build_object('name', private.txt(p_data, 'name', 40), 'topic', private.txt(p_data, 'topic', 120), 'kind', case when p_data->>'kind' = 'forum' then 'forum' else 'text' end, 'last', 0, 'lastBy', my, 'tags', private.words(p_data, 'tags', 12, 40));
      elsif kind = 'events' then
        if private.num(p_data, 'when') = 0 then raise exception 'stoop:denied'; end if;
        d := d || jsonb_build_object('title', private.txt(p_data, 'title', 80), 'when', private.num(p_data, 'when'), 'where', private.txt(p_data, 'where', 80), 'desc', private.txt(p_data, 'desc', 500), 'going', jsonb_build_object(my, true));
      else
        if coalesce(p_data->>'name', '') !~ '^[A-Za-z0-9_-]{2,32}$' then raise exception 'stoop:denied'; end if;
        d := d || jsonb_build_object('name', p_data->>'name', 'img', private.txt(p_data, 'img', 64));
      end if;
      if coalesce(d->>'name', d->>'title', '') = '' then raise exception 'stoop:denied'; end if;
    else
      if not p_update then raise exception 'stoop:denied'; end if;
      d := old;
      if kind = 'events' then
        v := p_data->'going';
        if (p_data - 'going') <> '{}'::jsonb or jsonb_typeof(v) is distinct from 'object' or (v - my) <> '{}'::jsonb then raise exception 'stoop:denied'; end if;
        d := jsonb_set(d, '{going}', case when private.flag(v, my) then (d->'going') || v else (d->'going') - my end);
      elsif kind in ('spaces', 'rooms') and (old->>'by' = my or private.is_mod(me)) then
        if p_data ? 'name' then
          if private.txt(p_data, 'name', 40) = '' then raise exception 'stoop:denied'; end if;
          d := d || jsonb_build_object('name', private.txt(p_data, 'name', 40)); end if;
        if kind = 'rooms' and p_data ? 'topic' then d := d || jsonb_build_object('topic', private.txt(p_data, 'topic', 120)); end if;
        if kind = 'rooms' and p_data ? 'tags' then d := d || jsonb_build_object('tags', private.words(p_data, 'tags', 12, 40)); end if;
      else raise exception 'stoop:denied'; end if;
    end if;
  end if;

  insert into public.docs as t (path, coll, dm, data) values (p_path, array_to_string(s[1:n - 1], '/'), dmid, d)
    on conflict (path) do update set data = excluded.data, rev = t.rev + 1 returning * into res;
  if kind in ('messages', 'replies') and old is null then
    if n = 6 then
      update public.docs set rev = rev + 1, data = data || jsonb_build_object('th', jsonb_build_object('n', (select count(*) from public.docs where coll = parent || '/replies'), 'last', now_ms)) where path = parent;
    end if;
    update public.docs set rev = rev + 1, data = data || jsonb_build_object('last', now_ms, 'lastBy', my) where path = s[1] || '/' || s[2];
  end if;
  return jsonb_build_object('path', res.path, 'coll', res.coll, 'data', res.data, 'rev', res.rev);
end $$;

create or replace function public.doc_delete(p_path text) returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := auth.uid(); my text := auth.uid()::text; s text[] := string_to_array(p_path, '/'); n int; kind text; old public.docs; sid text; r text; parent text;
begin
  n := cardinality(s);
  if me is null or not private.can_write(me) or n not in (2, 4, 6) then raise exception 'stoop:denied'; end if;
  kind := s[n - 1];
  select * into old from public.docs where path = p_path for update;
  if not found then return; end if;
  if kind in ('messages', 'replies') then
    if old.dm is not null and my <> split_part(old.dm, '_', 1) and my <> split_part(old.dm, '_', 2) then raise exception 'stoop:denied'; end if;
    if old.data->>'by' <> my and (old.dm is not null or not private.is_mod(me)) then raise exception 'stoop:denied'; end if;
  elsif kind in ('spaces', 'rooms', 'events', 'emoji') then
    if old.data->>'by' <> my and not private.is_mod(me) then raise exception 'stoop:denied'; end if;
  elsif kind <> 'roles' or not private.is_owner(me) then raise exception 'stoop:denied'; end if;
  if kind = 'spaces' then
    sid := s[2];
    for r in select path from public.docs where coll = 'rooms' and data->>'space' = sid loop
      delete from public.docs where path like replace(r, '_', '\_') || '/%';
    end loop;
    delete from public.docs where coll in ('rooms', 'events', 'emoji') and data->>'space' = sid;
  end if;
  delete from public.docs where path like replace(p_path, '_', '\_') || '/%';
  delete from public.docs where path = p_path;
  if n = 6 then
    parent := array_to_string(s[1:4], '/');
    update public.docs set rev = rev + 1, data = jsonb_set(data, '{th,n}', to_jsonb((select count(*) from public.docs where coll = parent || '/replies'))) where path = parent and data ? 'th';
  end if;
end $$;

-- reading: members only, and a direct message only by its two people
alter table public.docs enable row level security;
alter table public.profiles enable row level security;
revoke all on public.docs, public.profiles from anon, authenticated;
grant select on public.docs, public.profiles to authenticated;
drop policy if exists "members read" on public.docs;
create policy "members read" on public.docs for select to authenticated using (
  path = 'grants/' || (select auth.uid())::text
  or (private.active((select auth.uid())) and (dm is null or (select auth.uid())::text in (split_part(dm, '_', 1), split_part(dm, '_', 2)))));
drop policy if exists "members read" on public.profiles;
create policy "members read" on public.profiles for select to authenticated using (id = (select auth.uid()) or private.active((select auth.uid())));

revoke all on all functions in schema private from public, anon, authenticated;
revoke all on all tables in schema private from public, anon, authenticated;
grant usage on schema private to authenticated;
grant execute on function private.active(uuid), private.can_write(uuid) to authenticated;
revoke all on function public.doc_write(text, jsonb, boolean), public.doc_delete(text), public.invite_code(boolean), public.reset_password(uuid, text), public.check_signup(text, text) from public, anon, authenticated;
grant execute on function public.doc_write(text, jsonb, boolean), public.doc_delete(text), public.invite_code(boolean), public.reset_password(uuid, text) to authenticated;
grant execute on function public.check_signup(text, text) to anon, authenticated;

-- photos: anyone with a photo's long random link can open it; only members can add them
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
  values ('photos', 'photos', true, 10485760, array['image/png','image/jpeg','image/gif','image/webp'])
  on conflict (id) do update set public = true, file_size_limit = excluded.file_size_limit, allowed_mime_types = excluded.allowed_mime_types;
drop policy if exists "stoop photo add" on storage.objects;
create policy "stoop photo add" on storage.objects for insert to authenticated with check (bucket_id = 'photos' and private.can_write((select auth.uid())));
drop policy if exists "stoop photo own" on storage.objects;
create policy "stoop photo own" on storage.objects for select to authenticated using (bucket_id = 'photos' and owner_id = (select auth.uid())::text);
drop policy if exists "stoop photo remove" on storage.objects;
create policy "stoop photo remove" on storage.objects for delete to authenticated using (bucket_id = 'photos' and owner_id = (select auth.uid())::text);

-- live updates
do $$ begin
  if not exists (select 1 from pg_publication_tables where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'docs') then
    alter publication supabase_realtime add table public.docs;
  end if;
end $$;

select invite as "Your Stoop invite code" from private.settings;
