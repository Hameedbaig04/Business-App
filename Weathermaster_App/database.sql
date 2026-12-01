-- Weathermaster app database. Paste ALL of this into Supabase > SQL Editor and press Run (once).
create table public.profiles(
  id uuid primary key references auth.users(id) on delete cascade,
  email text, name text not null default '',
  role text not null default 'staff' check (role in ('admin','staff')),
  active boolean not null default false);

create function public.is_admin() returns boolean language sql stable security definer set search_path=public as
$$ select exists(select 1 from profiles where id=auth.uid() and role='admin' and active) $$;
create function public.is_member() returns boolean language sql stable security definer set search_path=public as
$$ select exists(select 1 from profiles where id=auth.uid() and active) $$;

-- every new login starts as inactive staff until the admin allows it
create function public.new_user() returns trigger language plpgsql security definer set search_path=public as
$$ begin insert into profiles(id,email,name) values(new.id,new.email,split_part(coalesce(new.email,''),'@',1)); return new; end $$;
create trigger on_auth_user after insert on auth.users for each row execute function public.new_user();
insert into public.profiles(id,email,name) select id,email,split_part(coalesce(email,''),'@',1) from auth.users on conflict do nothing;

create table public.employees(
  id uuid primary key default gen_random_uuid(),
  name text not null check (length(trim(name))>0), trade text not null default '',
  active boolean not null default true);
create table public.attendance(
  id uuid primary key default gen_random_uuid(),
  day date not null, employee_id uuid not null references public.employees(id),
  status text not null check (status in ('P','H','A','L')),
  ot numeric(4,1) not null default 0 check (ot>=0 and ot<=16),
  site text not null default '', note text not null default '',
  created_by uuid not null default auth.uid(), created_at timestamptz not null default now(),
  unique(day,employee_id));
create table public.spend(
  id uuid primary key default gen_random_uuid(),
  day date not null, site text not null, description text not null,
  sent_by text not null default '', paid_by text not null default '',
  amount numeric(12,2) not null, remark text not null default '',
  created_by uuid not null default auth.uid(), created_at timestamptz not null default now());
create table public.fuel(
  id uuid primary key default gen_random_uuid(),
  day date not null, vehicle text not null, amount numeric(12,2) not null,
  created_by uuid not null default auth.uid(), created_at timestamptz not null default now());
-- invoices, companies and quotations (admin only)
create table public.docs(coll text not null, key text not null, data jsonb not null, updated_at timestamptz not null default now(), primary key(coll,key));
-- invoice and quotation screens, with letterhead and stamp (admin only)
create table public.private_files(name text primary key, content text not null, updated_at timestamptz not null default now());
create table public.notifications(
  id bigint generated always as identity primary key,
  audience text not null default 'admin' check (audience in ('admin','all')),
  title text not null, body text not null default '',
  created_at timestamptz not null default now());

alter table public.profiles enable row level security;
alter table public.employees enable row level security;
alter table public.attendance enable row level security;
alter table public.spend enable row level security;
alter table public.fuel enable row level security;
alter table public.docs enable row level security;
alter table public.private_files enable row level security;
alter table public.notifications enable row level security;

create policy p_read on public.profiles for select to authenticated using (id=auth.uid() or is_admin());
create policy p_admin on public.profiles for update to authenticated using (is_admin()) with check (is_admin());
create policy e_read on public.employees for select to authenticated using (is_member());
create policy e_admin on public.employees for all to authenticated using (is_admin()) with check (is_admin());

-- staff: add new entries and see only their own. Admin: everything.
create policy a_admin on public.attendance for all to authenticated using (is_admin()) with check (is_admin());
create policy a_read on public.attendance for select to authenticated using (is_member() and created_by=auth.uid());
create policy a_add on public.attendance for insert to authenticated with check
  (is_member() and created_by=auth.uid() and day between (now() at time zone 'Asia/Dubai')::date-7 and (now() at time zone 'Asia/Dubai')::date);
create policy s_admin on public.spend for all to authenticated using (is_admin()) with check (is_admin());
create policy s_read on public.spend for select to authenticated using (is_member() and created_by=auth.uid());
create policy s_add on public.spend for insert to authenticated with check (is_member() and created_by=auth.uid());
create policy f_admin on public.fuel for all to authenticated using (is_admin()) with check (is_admin());
create policy f_read on public.fuel for select to authenticated using (is_member() and created_by=auth.uid());
create policy f_add on public.fuel for insert to authenticated with check (is_member() and created_by=auth.uid());
create policy d_admin on public.docs for all to authenticated using (is_admin()) with check (is_admin());
create policy pf_admin on public.private_files for all to authenticated using (is_admin()) with check (is_admin());
create policy n_admin on public.notifications for all to authenticated using (is_admin()) with check (is_admin());
create policy n_read on public.notifications for select to authenticated using (is_member() and audience='all');

-- who is already marked on a day (so two people do not mark the same worker)
create function public.marked_on(d date) returns setof uuid language sql stable security definer set search_path=public as
$$ select employee_id from attendance where day=d and is_member() $$;

-- notify the admin when staff add something (one message per save)
create function public.notify_admin() returns trigger language plpgsql security definer set search_path=public as
$$ declare who text; n int; total numeric; msg text;
begin
  if is_admin() or auth.uid() is null then return null; end if;
  select name into who from profiles where id=auth.uid();
  select count(*) into n from added; if n=0 then return null; end if;
  if tg_table_name='attendance' then
    select string_agg(distinct to_char(day,'DD/MM'),', ') into msg from added;
    msg := n||' worker(s) marked for '||msg;
  else
    select sum(amount) into total from added;
    msg := n||' entry(ies), AED '||to_char(total,'FM999,999,990.00');
  end if;
  insert into notifications(audience,title,body) values('admin',coalesce(who,'Staff')||' added '||case tg_table_name when 'spend' then 'spending' else tg_table_name::text end,msg);
  return null;
end $$;
create trigger n_att after insert on public.attendance referencing new table as added for each statement execute function public.notify_admin();
create trigger n_spend after insert on public.spend referencing new table as added for each statement execute function public.notify_admin();
create trigger n_fuel after insert on public.fuel referencing new table as added for each statement execute function public.notify_admin();

revoke all on all tables in schema public from anon;
grant usage on schema public to authenticated;
grant select,insert,update,delete on all tables in schema public to authenticated;
revoke execute on function public.new_user(), public.notify_admin() from public, anon, authenticated;

do $$ begin
  if exists(select 1 from pg_publication where pubname='supabase_realtime') then
    alter publication supabase_realtime add table public.notifications;
  end if;
end $$;
