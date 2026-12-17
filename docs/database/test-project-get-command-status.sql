-- TEST PROJECT ONLY: qwommrrrgtxfkduzhwde
-- Allows either an application viewer+ role or the authenticated agent
-- assigned to the command's own enabled node to reconcile finish acknowledgements.
-- Do not apply to production until separately reviewed and approved.

create or replace function public.get_command_status(p_command_id uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $function$
declare
  c public.commands%rowtype;
begin
  select * into c
    from public.commands
   where id = p_command_id;

  if not found then
    raise exception 'command_not_found';
  end if;

  if not gneuro_private.has_role('viewer')
     and not exists (
       select 1
         from public.nodes n
        where n.id = c.node_id
          and n.agent_user_id = auth.uid()
          and n.enabled
     ) then
    raise exception 'forbidden' using errcode = '42501';
  end if;

  return pg_catalog.jsonb_build_object(
    'id', c.id,
    'node_id', c.node_id,
    'command', c.command,
    'status', c.status,
    'created_at', c.created_at,
    'expires_at', c.expires_at,
    'started_at', c.started_at,
    'finished_at', c.finished_at,
    'error_code', c.error_code
  );
end
$function$;

-- Existing grants are retained: authenticated may execute; anon may not.