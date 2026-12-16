-- TEST-PROJECT REMEDIATION ONLY.
-- Reviewed and applied only to Supabase project qwommrrrgtxfkduzhwde.
-- Do not apply to production until a reviewed migration is created and approved.
--
-- Prevents a queued command from being claimed after its catalog entry has
-- been disabled or removed. Disabled queued commands are cancelled with an
-- auditable event. The claim query also independently filters enabled catalog
-- entries as defense in depth.

CREATE OR REPLACE FUNCTION public.claim_next_command(p_node uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO ''
AS $function$
declare
  c public.commands%rowtype;
  v_token uuid;
begin
  if not gneuro_private.is_node_agent(p_node) then
    raise exception 'forbidden';
  end if;

  perform pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(p_node::text, 0)
  );

  if not gneuro_private.is_node_agent(p_node) then
    raise exception 'forbidden';
  end if;

  with expired as (
    update public.commands
       set status='expired', finished_at=pg_catalog.now()
     where node_id=p_node
       and status in ('pending','awaiting_confirmation')
       and expires_at<=pg_catalog.now()
     returning id,node_id
  )
  insert into public.command_events(command_id,node_id,event_type)
  select id,node_id,'expired' from expired;

  -- Fail closed when a command was disabled or removed after submission.
  with disabled as (
    update public.commands cmd
       set status='cancelled',
           finished_at=pg_catalog.now(),
           error_code='COMMAND_DISABLED',
           claim_token=null,
           lease_expires_at=null
     where cmd.node_id=p_node
       and cmd.status in ('pending','awaiting_confirmation')
       and not exists (
         select 1
           from public.command_catalog cc
          where cc.command=cmd.command
            and cc.enabled
       )
     returning cmd.id,cmd.node_id
  )
  insert into public.command_events(command_id,node_id,event_type,public_payload)
  select id,node_id,'cancelled',
         pg_catalog.jsonb_build_object('error_code','COMMAND_DISABLED')
    from disabled;

  with lost as (
    update public.commands
       set status='interrupted',
           finished_at=pg_catalog.now(),
           error_code='LEASE_EXPIRED',
           claim_token=null,
           lease_expires_at=null
     where node_id=p_node
       and status='running'
       and lease_expires_at<=pg_catalog.now()
     returning id,node_id
  )
  insert into public.command_events(command_id,node_id,event_type,public_payload)
  select id,node_id,'interrupted',
         pg_catalog.jsonb_build_object('error_code','LEASE_EXPIRED')
    from lost;

  if exists (
    select 1
      from public.commands
     where node_id=p_node
       and status='running'
  ) then
    return null;
  end if;

  select *
    into c
    from public.commands
   where node_id=p_node
     and status='pending'
     and expires_at>pg_catalog.now()
     and exists (
       select 1
         from public.command_catalog cc
        where cc.command=public.commands.command
          and cc.enabled
     )
   order by created_at
   limit 1
   for update skip locked;

  if not found then
    return null;
  end if;

  v_token:=pg_catalog.gen_random_uuid();

  update public.commands
     set status='running',
         claim_token=v_token,
         claimed_at=pg_catalog.now(),
         started_at=coalesce(started_at,pg_catalog.now()),
         attempt=attempt+1,
         max_runtime_at=pg_catalog.now()+pg_catalog.make_interval(
           secs=>(select max_runtime_seconds
                    from public.command_catalog
                   where command=c.command and enabled)
         ),
         lease_expires_at=least(
           pg_catalog.now()+interval '60 seconds',
           pg_catalog.now()+pg_catalog.make_interval(
             secs=>(select max_runtime_seconds
                      from public.command_catalog
                     where command=c.command and enabled)
           )
         )
   where id=c.id
   returning * into c;

  insert into public.command_events(
    command_id,node_id,event_type,public_payload
  )
  values(
    c.id,p_node,'claimed',
    pg_catalog.jsonb_build_object('attempt',c.attempt)
  );

  return pg_catalog.jsonb_build_object(
    'command_id',c.id,
    'command',c.command,
    'args',c.args,
    'release',(
      case when c.command='update_and_restart_api'
        then (
          select pg_catalog.jsonb_build_object(
            'repository_key',r.repository_key,
            'commit_sha',r.commit_sha,
            'version',r.version,
            'artifact_digest',r.artifact_digest
          )
          from public.deploy_releases r
          where r.id=(c.args->>'release_id')::uuid
            and r.enabled
        )
        else null
      end
    ),
    'claim_token',v_token,
    'attempt',c.attempt,
    'lease_expires_at',c.lease_expires_at,
    'max_runtime_at',c.max_runtime_at
  );
end
$function$;
