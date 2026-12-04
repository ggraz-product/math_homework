begin;

create schema trainer_private;
revoke all on schema trainer_private from public, anon, authenticated;

create table trainer_private.tasks (
  id text primary key,
  topic text not null check (topic in ('тригонометрия', 'логарифмы', 'текстовые задачи')),
  level text not null check (level in ('простая', 'средняя', 'сложная')),
  prompt text not null,
  answer numeric not null,
  explanation text not null,
  educational boolean not null
);

create table trainer_private.assignments (
  user_id uuid not null references auth.users(id) on delete cascade,
  id uuid not null,
  session_id uuid not null,
  task_id text not null references trainer_private.tasks(id),
  topic text not null,
  level text not null,
  prompt text not null,
  answer numeric not null,
  explanation text not null,
  primary key (user_id, id)
);

create table trainer_private.admins (
  user_id uuid primary key references auth.users(id) on delete cascade
);

create table public.trainer_events (
  user_id uuid not null references auth.users(id) on delete cascade,
  id text not null,
  assignment_id uuid not null,
  created_at timestamptz not null default now(),
  task_id text not null,
  topic text not null,
  level text not null,
  raw_answer text,
  correct boolean,
  event_type text not null check (event_type in ('issue', 'answer', 'invalid', 'failure')),
  session_id uuid not null,
  primary key (user_id, id),
  foreign key (user_id, assignment_id) references trainer_private.assignments(user_id, id) on delete cascade,
  check (char_length(raw_answer) <= 80)
);

create index trainer_history_idx on public.trainer_events (user_id, created_at desc, id desc)
  where event_type = 'answer';

alter table public.trainer_events enable row level security;
revoke all on table public.trainer_events from public, anon, authenticated;
grant select on table public.trainer_events to authenticated;
create policy trainer_events_read_own on public.trainer_events
  for select to authenticated using ((select auth.uid()) = user_id);

create function public.trainer_issue(p_id uuid, p_session uuid, p_topic text, p_level text, p_previous text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  actor uuid := auth.uid();
  assigned trainer_private.assignments%rowtype;
begin
  if actor is null then raise insufficient_privilege using message = 'Sign in required'; end if;

  insert into trainer_private.assignments (user_id, id, session_id, task_id, topic, level, prompt, answer, explanation)
  select actor, p_id, p_session, t.id, t.topic, t.level, t.prompt, t.answer, t.explanation
  from trainer_private.tasks as t
  where t.topic = p_topic and t.level = p_level
  order by (t.id = p_previous), t.id
  limit 1
  on conflict (user_id, id) do nothing;

  select a.* into assigned from trainer_private.assignments as a
  where a.user_id = actor and a.id = p_id;
  if not found or assigned.topic is distinct from p_topic or assigned.level is distinct from p_level
      or assigned.session_id is distinct from p_session then
    raise invalid_parameter_value using message = 'Task unavailable';
  end if;

  insert into public.trainer_events (user_id,id,assignment_id,task_id,topic,level,event_type,session_id)
  values (actor,p_id::text || ':issue',p_id,assigned.task_id,assigned.topic,assigned.level,'issue',assigned.session_id)
  on conflict (user_id,id) do nothing;

  return jsonb_build_object('id',assigned.task_id,'topic',assigned.topic,'level',assigned.level,
    'text',assigned.prompt,'ticket',jsonb_build_object('id',p_id));
end;
$$;

create function public.trainer_response(p_id uuid, p_raw text, p_action text, p_request uuid)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  actor uuid := auth.uid();
  assigned trainer_private.assignments%rowtype;
  saved public.trainer_events%rowtype;
  clean text;
  verdict boolean;
  event_id text;
begin
  if actor is null then raise insufficient_privilege using message = 'Sign in required'; end if;
  if p_raw is null or char_length(p_raw) > 80 or p_action is null
      or p_action not in ('grade','save','failure') then
    raise invalid_parameter_value using message = 'Invalid response parameters';
  end if;

  select a.* into assigned from trainer_private.assignments as a
  where a.user_id = actor and a.id = p_id;
  if not found then raise insufficient_privilege using message = 'Task unavailable'; end if;

  clean := replace(btrim(p_raw, U&'\0009\000A\000B\000C\000D\0020\00A0\1680\2000\2001\2002\2003\2004'
    || U&'\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000\FEFF'), '−', '-');
  if clean !~ '^[+-]?([0-9]+([.,][0-9]+)?|[.,][0-9]+)$' then
    if p_action <> 'grade' or p_request is null then
      raise invalid_parameter_value using message = 'Numeric answer required';
    end if;
    insert into public.trainer_events (user_id,id,assignment_id,task_id,topic,level,raw_answer,event_type,session_id)
    values (actor,p_id::text || ':invalid:' || p_request::text,p_id,assigned.task_id,assigned.topic,assigned.level,
      p_raw,'invalid',assigned.session_id)
    on conflict (user_id,id) do nothing;
    return jsonb_build_object('valid',false);
  end if;

  verdict := replace(clean, ',', '.')::numeric = assigned.answer;
  if p_action = 'grade' then
    return jsonb_build_object('valid',true,'correct',verdict,'explanation',assigned.explanation);
  end if;

  event_id := p_id::text || case when p_action = 'save' then ':answer' else ':failure' end;
  insert into public.trainer_events (user_id,id,assignment_id,task_id,topic,level,raw_answer,correct,event_type,session_id)
  values (actor,event_id,p_id,assigned.task_id,assigned.topic,assigned.level,p_raw,verdict,
    case when p_action = 'save' then 'answer' else 'failure' end,assigned.session_id)
  on conflict (user_id,id) do nothing;

  select e.* into strict saved from public.trainer_events as e where e.user_id = actor and e.id = event_id;
  return jsonb_build_object('id',saved.id,'raw',saved.raw_answer,'correct',saved.correct);
end;
$$;

create function public.trainer_is_admin()
returns boolean
language sql stable
security definer
set search_path = ''
as $$
  select exists (select 1 from trainer_private.admins as a where a.user_id = auth.uid());
$$;

create function public.trainer_history(p_before timestamptz, p_before_id text)
returns table (id text, created_at timestamptz, task_id text, topic text, level text, raw_answer text, correct boolean)
language sql stable
security invoker
set search_path = ''
as $$
  select e.id,e.created_at,e.task_id,e.topic,e.level,e.raw_answer,e.correct
  from public.trainer_events as e
  where e.user_id = auth.uid() and e.event_type = 'answer'
    and (p_before is null or (e.created_at,e.id) < (p_before,p_before_id))
  order by e.created_at desc,e.id desc
  limit 31;
$$;

create function public.trainer_metrics()
returns jsonb
language plpgsql stable
security definer
set search_path = ''
as $$
begin
  if not public.trainer_is_admin() then return jsonb_build_object('denied',true); end if;

  return (
    with all_events as (
      select * from public.trainer_events where id not like 'TEST-%'
    ), summary as (
      select count(*) as total,
        count(distinct (user_id,session_id)) filter (where event_type = 'issue') as sessions,
        count(*) filter (where event_type = 'issue') as issued,
        count(*) filter (where event_type = 'answer') as answers,
        count(*) filter (where event_type = 'answer' and correct) as correct,
        count(*) filter (where event_type = 'invalid') as invalid,
        count(*) filter (where event_type = 'failure') as failures
      from all_events
    ), latest as (
      select * from all_events order by created_at desc,id desc,user_id limit 200
    )
    select to_jsonb(summary) || jsonb_build_object('rows',coalesce((
      select jsonb_agg(jsonb_build_array(
        id, to_char(created_at at time zone 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'), task_id, topic,
        coalesce(raw_answer,''), case correct when true then 'верно' when false then 'неверно' else '' end,
        case event_type when 'issue' then 'выдана задача' when 'answer' then 'отправлен ответ'
          when 'invalid' then 'ошибка ввода' else 'сбой сохранения' end, session_id
      ) order by created_at desc,id desc,user_id) from latest
    ),'[]'::jsonb)) from summary
  );
end;
$$;

revoke all on function public.trainer_issue(uuid,uuid,text,text,text) from public, anon, authenticated;
revoke all on function public.trainer_response(uuid,text,text,uuid) from public, anon, authenticated;
revoke all on function public.trainer_is_admin() from public, anon, authenticated;
revoke all on function public.trainer_history(timestamptz,text) from public, anon, authenticated;
revoke all on function public.trainer_metrics() from public, anon, authenticated;
grant execute on function public.trainer_issue(uuid,uuid,text,text,text) to authenticated;
grant execute on function public.trainer_response(uuid,text,text,uuid) to authenticated;
grant execute on function public.trainer_is_admin() to authenticated;
grant execute on function public.trainer_history(timestamptz,text) to authenticated;
grant execute on function public.trainer_metrics() to authenticated;

commit;
