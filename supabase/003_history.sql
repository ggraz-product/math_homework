begin;

create index if not exists trainer_history_topic_idx
  on public.trainer_events (user_id, topic, created_at desc, id desc)
  where event_type = 'answer';

create or replace function public.trainer_history_panel(p_topic text, p_before timestamptz, p_before_id text)
returns jsonb
language sql stable
security invoker
set search_path = ''
as $$
  select jsonb_build_object(
    'rows', coalesce((
      select jsonb_agg(to_jsonb(page) order by page.created_at desc, page.id desc)
      from (
        select e.id,e.created_at,e.task_id,e.topic,e.level,e.raw_answer,e.correct
        from public.trainer_events as e
        where e.user_id = auth.uid() and e.event_type = 'answer'
          and (p_topic is null or e.topic = p_topic)
          and (p_before is null or (e.created_at,e.id) < (p_before,p_before_id))
        order by e.created_at desc,e.id desc
        limit 31
      ) as page
    ),'[]'::jsonb),
    'summary', case when p_before is null then coalesce((
      select jsonb_agg(to_jsonb(counts))
      from (
        select e.topic,e.level,count(*) as attempts,count(*) filter (where e.correct) as correct
        from public.trainer_events as e
        where e.user_id = auth.uid() and e.event_type = 'answer'
        group by e.topic,e.level
      ) as counts
    ),'[]'::jsonb) end
  );
$$;

create or replace function public.trainer_repeat(p_attempt_id text, p_id uuid, p_session uuid)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  actor uuid := auth.uid();
  original trainer_private.assignments%rowtype;
  assigned trainer_private.assignments%rowtype;
begin
  if actor is null then raise insufficient_privilege using message = 'Sign in required'; end if;

  select a.* into original
  from public.trainer_events as e
  join trainer_private.assignments as a on a.user_id = e.user_id and a.id = e.assignment_id
  where e.user_id = actor and e.id = p_attempt_id and e.event_type = 'answer';
  if not found then raise insufficient_privilege using message = 'Attempt unavailable'; end if;

  insert into trainer_private.assignments (user_id,id,session_id,task_id,topic,level,prompt,answer,explanation)
  values (actor,p_id,p_session,original.task_id,original.topic,original.level,original.prompt,original.answer,original.explanation)
  on conflict (user_id,id) do nothing;

  select a.* into strict assigned from trainer_private.assignments as a
  where a.user_id = actor and a.id = p_id;
  if (assigned.session_id,assigned.task_id,assigned.topic,assigned.level,assigned.prompt,assigned.answer,assigned.explanation)
     is distinct from
     (p_session,original.task_id,original.topic,original.level,original.prompt,original.answer,original.explanation) then
    raise invalid_parameter_value using message = 'Task unavailable';
  end if;

  insert into public.trainer_events (user_id,id,assignment_id,task_id,topic,level,event_type,session_id)
  values (actor,p_id::text || ':issue',p_id,assigned.task_id,assigned.topic,assigned.level,'issue',assigned.session_id)
  on conflict (user_id,id) do nothing;

  return jsonb_build_object('id',assigned.task_id,'topic',assigned.topic,'level',assigned.level,
    'text',assigned.prompt,'ticket',jsonb_build_object('id',p_id));
end;
$$;

revoke all on function public.trainer_history_panel(text,timestamptz,text) from public, anon, authenticated;
revoke all on function public.trainer_repeat(text,uuid,uuid) from public, anon, authenticated;
grant execute on function public.trainer_history_panel(text,timestamptz,text) to authenticated;
grant execute on function public.trainer_repeat(text,uuid,uuid) to authenticated;

notify pgrst, 'reload schema';
commit;
