-- Med Pass single-hospital pilot. Run once in a NEW Supabase project as postgres.
-- No browser-accessible direct table permissions. Never put a service-role key in HTML.
begin;
create table public.mp_profiles (
 id uuid primary key references auth.users(id) on delete cascade,
 name text not null, department text not null,
 role text not null check(role in ('Инженер','Техникч','Сувилагч','Эмч','Удирдлага')),
 active boolean not null default true
);
create table public.mp_workspace (
 id integer primary key check(id=1), revision integer not null default 0,
 data jsonb not null
);
insert into public.mp_workspace(id,data) values(1,'{"schema":1,"demo":false,"devices":[],"logs":[],"audit":[],"tickets":[],"checks":[],"stock":[],"movements":[],"attachments":[],"handoffs":[]}');
create table public.mp_sync_audit (
 id bigint generated always as identity primary key, actor_id uuid not null,
 role text not null, server_time timestamptz not null default clock_timestamp(),
 action text not null, revision integer not null
);
alter table public.mp_profiles enable row level security;
alter table public.mp_workspace enable row level security;
alter table public.mp_sync_audit enable row level security;
revoke all on public.mp_profiles,public.mp_workspace,public.mp_sync_audit from public,anon,authenticated;

create function public.mp_profile() returns jsonb language sql stable security definer set search_path='' as $$
 select jsonb_build_object('id',p.id,'name',p.name,'username',lower(u.email),'department',p.department,'role',p.role,'active',p.active)
 from public.mp_profiles p join auth.users u on u.id=p.id where p.id=auth.uid() and p.active
$$;
create function public.mp_read() returns jsonb language plpgsql security definer set search_path='' as $$
declare p jsonb; w public.mp_workspace%rowtype; staff jsonb;
begin
 p:=public.mp_profile(); if p is null then raise exception 'Active Med Pass profile required' using errcode='42501'; end if;
 select * into w from public.mp_workspace where id=1;
 select coalesce(jsonb_agg(jsonb_build_object('id',a.id,'name',a.name,'username',lower(u.email),'department',a.department,'role',a.role,'active',a.active)),'[]'::jsonb) into staff from public.mp_profiles a join auth.users u on u.id=a.id where a.active;
 return jsonb_build_object('ok',true,'revision',w.revision,'data',w.data,'profile',p,'staff',staff);
end $$;
-- Role validation is intentionally conservative. No deletion/rewriting of history.
create function public.mp_commit(expected_revision integer,new_data jsonb) returns jsonb language plpgsql security definer set search_path='' as $$
declare p jsonb; r text; w public.mp_workspace%rowtype; k text; o jsonb; n jsonb; h jsonb; prev jsonb; step_old integer; step_new integer;
 steps text[]:=array['Мэдээлсэн','Хүлээн авсан','Оношилсон','Засварлаж байгаа','Баталгаажуулах','Хүлээлгэн өгсөн'];
 keys text[]:=array['devices','logs','audit','tickets','checks','stock','movements','attachments','handoffs'];
begin
 p:=public.mp_profile(); if p is null then raise exception 'Active Med Pass profile required' using errcode='42501'; end if; r:=p->>'role';
 select * into w from public.mp_workspace where id=1 for update;
 if w.revision is distinct from expected_revision then return jsonb_build_object('ok',false,'conflict',true,'revision',w.revision); end if;
 if new_data is null or jsonb_typeof(new_data)<>'object' or pg_column_size(new_data)>8000000 or new_data->>'schema' is distinct from '1' or new_data->>'demo' is distinct from 'false' or (new_data - keys - 'schema' - 'demo') <> '{}'::jsonb then raise exception 'Invalid workspace'; end if;
 foreach k in array keys loop
   if jsonb_typeof(new_data->k) is distinct from 'array' then raise exception 'Invalid collection: %',k; end if;
   if exists(select 1 from jsonb_array_elements(new_data->k) a where jsonb_typeof(a)<>'object' or coalesce(a->>'id','') !~ '^[a-zA-Z0-9_-]{1,100}$') or (select count(*) from jsonb_array_elements(new_data->k))<>(select count(distinct a->>'id') from jsonb_array_elements(new_data->k) a) then raise exception 'Invalid or duplicate ID: %',k; end if;
   if exists(select 1 from jsonb_array_elements(w.data->k) a where not exists(select 1 from jsonb_array_elements(new_data->k) b where b->>'id'=a->>'id')) then raise exception 'Deletion not allowed: %',k; end if;
   for n in select a from jsonb_array_elements(new_data->k) a loop
     select a into o from jsonb_array_elements(w.data->k) a where a->>'id'=n->>'id';
     if n=o then continue; end if;
     if r='Удирдлага' and k<>'audit' then raise exception 'Read-only role'; end if;
     if k in ('audit','logs','checks','movements','attachments') then
       if o is not null then raise exception 'History cannot be edited: %',k; end if;
       if n->>'accountId' is distinct from p->>'id' or n->>'actor' is distinct from p->>'name' or n->>'role' is distinct from r or n->>'username' is distinct from p->>'username' then raise exception 'Actor mismatch: %',k; end if;
       if k='logs' and r not in ('Инженер','Техникч') and coalesce(n->>'type','') not in ('Өдөр тутмын ашиглалт','Эвдрэл гэмтэл','Шилжүүлэг') then raise exception 'Log role denied'; end if;
       -- Append-only shift handover: the designated second worker must accept exactly once.
       if k='logs' and n->>'mpKind'='shift' then
         if n->>'type' is distinct from 'Өдөр тутмын ашиглалт' or coalesce(n->>'description','')='' then raise exception 'Invalid shift entry'; end if;
         if n->>'mpShiftAction'='send' then
           if n->>'mpReceiver' is null or n->>'mpReceiver'=p->>'id' or not exists(select 1 from public.mp_profiles a where a.id::text=n->>'mpReceiver' and a.active and a.role<>'Удирдлага') then raise exception 'Invalid shift receiver'; end if;
         elsif n->>'mpShiftAction'='accept' then
           if not exists(select 1 from jsonb_array_elements(w.data->'logs') a where a->>'id'=n->>'mpShiftRef' and a->>'mpKind'='shift' and a->>'mpShiftAction'='send' and a->>'mpReceiver'=p->>'id' and a->>'device'=n->>'device') then raise exception 'Shift receiver mismatch'; end if;
           if (select count(*) from jsonb_array_elements(new_data->'logs') a where a->>'mpKind'='shift' and a->>'mpShiftAction'='accept' and a->>'mpShiftRef'=n->>'mpShiftRef')<>1 then raise exception 'Duplicate shift acceptance'; end if;
         else raise exception 'Invalid shift action'; end if;
       end if;
       if k='movements' and (r not in ('Инженер','Техникч') or (r='Техникч' and n->>'kind' is distinct from 'Зарлага')) then raise exception 'Stock role denied'; end if;
     elsif k='devices' then
       if coalesce(n->>'status','') not in ('Хэвийн','Засвар шаардлагатай','Засварт байгаа','Ашиглахыг хориглосон','Ашиглалтаас гарсан') or coalesce(n->>'code','')='' then raise exception 'Invalid device'; end if;
       -- Optional per-device deadline policy. Existing workspace format is unchanged.
       if n ? 'mpDaily' and jsonb_typeof(n->'mpDaily') is distinct from 'boolean' then raise exception 'Invalid daily deadline flag'; end if;
       if n ? 'mpTime' and coalesce(n->>'mpTime','') !~ '^([01][0-9]|2[0-3]):[0-5][0-9]$' then raise exception 'Invalid deadline time'; end if;
       if n ? 'mpStart' and coalesce(n->>'mpStart','') !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' then raise exception 'Invalid tracking start'; end if;
       if coalesce(n->>'mpCal','')<>'' and n->>'mpCal' !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' then raise exception 'Invalid calibration date'; end if;
       if n ? 'mpLead' and ((n->>'mpLead')::numeric not between 1 and 1440) then raise exception 'Invalid daily lead'; end if;
       if n ? 'mpServiceLead' and ((n->>'mpServiceLead')::numeric not between 1 and 90) then raise exception 'Invalid service lead'; end if;
       if n ? 'mpCalLead' and ((n->>'mpCalLead')::numeric not between 1 and 90) then raise exception 'Invalid calibration lead'; end if;
       if n ? 'mpEsc1' and ((n->>'mpEsc1')::numeric not between 1 and 720) then raise exception 'Invalid escalation'; end if;
       if n ? 'mpEsc2' and ((n->>'mpEsc2')::numeric not between coalesce((n->>'mpEsc1')::numeric,2) and 720) then raise exception 'Invalid escalation'; end if;
       if r<>'Инженер' then
         if o is null then raise exception 'Only engineer may create device'; end if;
         if (n-array['updated','status','next','department','owner']) is distinct from (o-array['updated','status','next','department','owner']) then raise exception 'Device edit denied'; end if;
         if r<>'Техникч' and n->>'next' is distinct from o->>'next' then raise exception 'Schedule edit denied'; end if;
         if n->>'status' is distinct from o->>'status' and not (n->>'status'='Ашиглахыг хориглосон' or (r='Техникч' and n->>'status'='Засварт байгаа')) then raise exception 'Status edit denied'; end if;
         if n->>'department' is distinct from o->>'department' or n->>'owner' is distinct from o->>'owner' then
           if not exists(select 1 from jsonb_array_elements(new_data->'handoffs') a where a->>'device'=n->>'id' and a->>'receiver'=p->>'id' and a->>'status'='Хүлээн авсан' and a->>'from'=o->>'department' and a->>'to'=n->>'department' and n->>'owner'=p->>'name' and not exists(select 1 from jsonb_array_elements(w.data->'handoffs') b where b->>'id'=a->>'id' and b->>'status'='Хүлээн авсан')) then raise exception 'Handoff required'; end if;
         end if;
       end if;
       if o->>'status'='Ашиглахыг хориглосон' and n->>'status'='Хэвийн' then
         if r<>'Инженер' or not exists(select 1 from jsonb_array_elements(new_data->'tickets') a join lateral (select b from jsonb_array_elements(w.data->'tickets') b where b->>'id'=a->>'id') oldticket on true where a->>'device'=n->>'id' and a->>'status'='Хүлээлгэн өгсөн' and oldticket.b->>'status'<>'Хүлээлгэн өгсөн') then raise exception 'Engineer acceptance required'; end if;
       end if;
     elsif k='tickets' then
       if o is null then
         if n->>'accountId' is distinct from p->>'id' or n->>'actor' is distinct from p->>'name' or n->>'role' is distinct from r or n->>'username' is distinct from p->>'username' or n->>'status' is distinct from steps[1] then raise exception 'Invalid ticket actor or status'; end if;
         if jsonb_typeof(n->'history') is distinct from 'array' or jsonb_array_length(n->'history')<>1 then raise exception 'Invalid ticket history'; end if;
       else
         if r not in ('Инженер','Техникч') or (n-array['status','history','assignee','closed']) is distinct from (o-array['status','history','assignee','closed']) then raise exception 'Ticket edit denied'; end if;
         step_old:=array_position(steps,o->>'status');step_new:=array_position(steps,n->>'status');
         if step_old is null or step_new is null or step_new<=step_old or (step_new=6 and r<>'Инженер') then raise exception 'Ticket transition denied'; end if;
         if jsonb_array_length(n->'history')<>jsonb_array_length(o->'history')+step_new-step_old then raise exception 'Invalid ticket history'; end if;
         if exists(select 1 from jsonb_array_elements(o->'history') with ordinality a(v,i) where (n->'history'->((a.i-1)::integer)) is distinct from a.v) then raise exception 'Ticket history cannot be rewritten'; end if;
       end if;
       for h in select a.v from jsonb_array_elements(n->'history') with ordinality a(v,i) where a.i>coalesce(jsonb_array_length(o->'history'),0) loop
         if h->>'accountId' is distinct from p->>'id' or h->>'actor' is distinct from p->>'name' or h->>'role' is distinct from r or h->>'username' is distinct from p->>'username' then raise exception 'Ticket history actor mismatch'; end if;
       end loop;
     elsif k='stock' then
       if r<>'Инженер' and (r<>'Техникч' or o is null or n-'qty' is distinct from o-'qty' or (n->>'qty')::numeric>(o->>'qty')::numeric) then raise exception 'Stock edit denied'; end if;
       if (n->>'qty')::numeric<0 then raise exception 'Negative stock'; end if;
     elsif k='handoffs' then
       if o is null then
         if r<>'Инженер' or n->>'accountId' is distinct from p->>'id' or n->>'actor' is distinct from p->>'name' or n->>'role' is distinct from r or n->>'status' is distinct from 'Хүлээгдэж буй' then raise exception 'Handoff creation denied'; end if;
       else
         if o->>'receiver' is distinct from p->>'id' or o->>'status' is distinct from 'Хүлээгдэж буй' or n->>'status' is distinct from 'Хүлээн авсан' or n->'accepted'->>'accountId' is distinct from p->>'id' or n->'accepted'->>'actor' is distinct from p->>'name' or (n-array['status','accepted']) is distinct from (o-array['status','accepted']) then raise exception 'Handoff acceptance denied'; end if;
       end if;
     end if;
   end loop;
 end loop;
 if (select count(*) from jsonb_array_elements(new_data->'devices'))<>(select count(distinct lower(a->>'code')) from jsonb_array_elements(new_data->'devices') a) then raise exception 'Duplicate equipment code'; end if;
 -- A device with an open ticket cannot be marked available.
 if exists(select 1 from jsonb_array_elements(new_data->'tickets') t join jsonb_array_elements(new_data->'devices') d on d->>'id'=t->>'device' where t->>'status'<>'Хүлээлгэн өгсөн' and d->>'status'='Хэвийн') then raise exception 'Open ticket prevents available status'; end if;
 update public.mp_workspace set data=new_data,revision=revision+1 where id=1;
 insert into public.mp_sync_audit(actor_id,role,action,revision) values(auth.uid(),r,'commit',w.revision+1);
 return public.mp_read();
end $$;
revoke execute on function public.mp_profile() from public,anon,authenticated;
revoke execute on function public.mp_read() from public,anon,authenticated;
revoke execute on function public.mp_commit(integer,jsonb) from public,anon,authenticated;
grant execute on function public.mp_read(),public.mp_commit(integer,jsonb) to authenticated;
commit;
