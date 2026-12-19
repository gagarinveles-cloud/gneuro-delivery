-- GP-neuro task/conversation scope enforcement v1.
-- The Go API supplies credential scopes only after resolving a hashed machine credential.
-- No client or authenticated/anon role can set DB context directly.

CREATE OR REPLACE FUNCTION gneuro_private.api_has_scope(p_scope text)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $fn$
DECLARE v_scopes text;
BEGIN
  IF p_scope IS NULL OR length(p_scope)=0 OR length(p_scope)>128 THEN RETURN false; END IF;
  v_scopes := nullif(current_setting('app.scopes',true),'');
  IF v_scopes IS NULL THEN RETURN false; END IF;
  RETURN (v_scopes::jsonb) ? p_scope;
EXCEPTION WHEN invalid_text_representation THEN
  RETURN false;
END;
$fn$;

REVOKE ALL ON FUNCTION gneuro_private.api_has_scope(text) FROM PUBLIC,anon,authenticated,service_role;
GRANT EXECUTE ON FUNCTION gneuro_private.api_has_scope(text) TO gpneuro_api;

DROP POLICY task_events_runtime_insert ON tasks.task_events;
REVOKE INSERT ON tasks.task_events FROM gpneuro_api;

DROP POLICY task_artifacts_runtime_insert ON tasks.task_artifacts;
CREATE POLICY task_artifacts_runtime_insert ON tasks.task_artifacts
  FOR INSERT TO gpneuro_api
  WITH CHECK (
    tenant_id=gneuro_private.api_current_tenant_id()
    AND created_by_principal_id=gneuro_private.api_current_principal_id()
    AND gneuro_private.api_can_access_task(task_id,'viewer')
    AND (
      gneuro_private.api_has_tenant_role('admin')
      OR gneuro_private.api_has_scope('tasks:artifact:write')
    )
  );

DROP POLICY conversation_messages_runtime_insert ON tasks.conversation_messages;
CREATE POLICY conversation_messages_runtime_insert ON tasks.conversation_messages
  FOR INSERT TO gpneuro_api
  WITH CHECK (
    tenant_id=gneuro_private.api_current_tenant_id()
    AND sender_principal_id=gneuro_private.api_current_principal_id()
    AND gneuro_private.api_is_conversation_member(conversation_id)
    AND (
      gneuro_private.api_has_tenant_role('admin')
      OR gneuro_private.api_has_scope('conversations:write')
    )
  );

CREATE OR REPLACE FUNCTION tasks.claim_task(p_task_id uuid,p_lease_seconds integer)
RETURNS TABLE(fencing_token bigint,lease_expires_at timestamptz)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_task record;
  v_lease record;
  v_tenant uuid;
  v_principal uuid;
  v_token bigint;
  v_expires timestamptz;
BEGIN
  IF p_lease_seconds < 10 OR p_lease_seconds > 3600 THEN
    RAISE EXCEPTION 'lease duration must be between 10 and 3600 seconds' USING ERRCODE='22023';
  END IF;
  v_tenant := gneuro_private.api_current_tenant_id();
  v_principal := gneuro_private.api_current_principal_id();
  IF v_tenant IS NULL OR v_principal IS NULL THEN
    RAISE EXCEPTION 'missing tenant/principal context' USING ERRCODE='28000';
  END IF;
  IF NOT gneuro_private.api_has_tenant_role('admin')
     AND NOT gneuro_private.api_has_scope('tasks:claim') THEN
    RAISE EXCEPTION 'missing tasks:claim scope' USING ERRCODE='42501';
  END IF;

  SELECT t.* INTO v_task
  FROM tasks.tasks t
  WHERE t.id=p_task_id AND t.tenant_id=v_tenant
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'task not found' USING ERRCODE='P0002'; END IF;
  IF NOT (
    gneuro_private.api_can_access_project(v_task.project_id,'admin')
    OR v_task.assigned_principal_id=v_principal
  ) THEN
    RAISE EXCEPTION 'principal is not allowed to claim this task' USING ERRCODE='42501';
  END IF;
  IF v_task.status NOT IN ('queued','ready','running') THEN
    RAISE EXCEPTION 'task is not claimable in its current state' USING ERRCODE='55000';
  END IF;

  SELECT l.* INTO v_lease
  FROM tasks.task_leases l
  WHERE l.task_id=p_task_id
  FOR UPDATE;
  IF FOUND THEN
    IF v_lease.lease_expires_at > clock_timestamp() THEN
      IF v_lease.lease_owner_principal_id <> v_principal THEN
        RAISE EXCEPTION 'task already has an active lease' USING ERRCODE='55P03';
      END IF;
      RETURN QUERY SELECT v_lease.fencing_token,v_lease.lease_expires_at;
      RETURN;
    END IF;
    v_expires := clock_timestamp() + make_interval(secs => p_lease_seconds);
    UPDATE tasks.task_leases AS l
       SET lease_owner_principal_id=v_principal,
           fencing_token=v_lease.fencing_token+1,
           lease_expires_at=v_expires,
           acquired_at=clock_timestamp()
     WHERE l.task_id=p_task_id
     RETURNING l.fencing_token,l.lease_expires_at INTO v_token,v_expires;
  ELSE
    v_expires := clock_timestamp() + make_interval(secs => p_lease_seconds);
    INSERT INTO tasks.task_leases AS l (
      tenant_id,project_id,task_id,lease_owner_principal_id,
      fencing_token,lease_expires_at,acquired_at
    )
    VALUES (v_task.tenant_id,v_task.project_id,v_task.id,v_principal,1,v_expires,clock_timestamp())
    RETURNING l.fencing_token,l.lease_expires_at INTO v_token,v_expires;
  END IF;

  UPDATE tasks.tasks SET status='running',updated_at=clock_timestamp()
  WHERE id=p_task_id AND tenant_id=v_tenant;
  INSERT INTO tasks.task_events (tenant_id,project_id,task_id,event_type,payload)
  VALUES (v_task.tenant_id,v_task.project_id,v_task.id,'task_claimed',
    jsonb_build_object('fencing_token',v_token,'lease_expires_at',v_expires));
  RETURN QUERY SELECT v_token,v_expires;
END;
$fn$;

CREATE OR REPLACE FUNCTION tasks.renew_task_lease(p_task_id uuid,p_fencing_token bigint,p_lease_seconds integer)
RETURNS timestamptz
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_expires timestamptz;
BEGIN
  IF p_lease_seconds < 10 OR p_lease_seconds > 3600 THEN
    RAISE EXCEPTION 'lease duration must be between 10 and 3600 seconds' USING ERRCODE='22023';
  END IF;
  IF NOT gneuro_private.api_has_tenant_role('admin')
     AND NOT gneuro_private.api_has_scope('tasks:renew') THEN
    RAISE EXCEPTION 'missing tasks:renew scope' USING ERRCODE='42501';
  END IF;
  UPDATE tasks.task_leases
     SET lease_expires_at=clock_timestamp()+make_interval(secs => p_lease_seconds)
   WHERE task_id=p_task_id
     AND tenant_id=gneuro_private.api_current_tenant_id()
     AND lease_owner_principal_id=gneuro_private.api_current_principal_id()
     AND fencing_token=p_fencing_token
     AND lease_expires_at > clock_timestamp()
  RETURNING lease_expires_at INTO v_expires;
  IF NOT FOUND THEN RAISE EXCEPTION 'task lease is missing, expired or stale' USING ERRCODE='55000'; END IF;
  RETURN v_expires;
END;
$fn$;

CREATE OR REPLACE FUNCTION tasks.complete_task(p_task_id uuid,p_fencing_token bigint,p_status text,p_output jsonb)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_task record;
  v_tenant uuid;
  v_principal uuid;
BEGIN
  IF p_status NOT IN ('succeeded','failed','cancelled') THEN
    RAISE EXCEPTION 'invalid terminal task status' USING ERRCODE='22023';
  END IF;
  v_tenant := gneuro_private.api_current_tenant_id();
  v_principal := gneuro_private.api_current_principal_id();
  IF v_tenant IS NULL OR v_principal IS NULL THEN
    RAISE EXCEPTION 'missing tenant/principal context' USING ERRCODE='28000';
  END IF;
  IF NOT gneuro_private.api_has_tenant_role('admin')
     AND NOT gneuro_private.api_has_scope('tasks:complete') THEN
    RAISE EXCEPTION 'missing tasks:complete scope' USING ERRCODE='42501';
  END IF;
  SELECT t.* INTO v_task
  FROM tasks.tasks t
  WHERE t.id=p_task_id AND t.tenant_id=v_tenant
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'task not found' USING ERRCODE='P0002'; END IF;
  IF NOT (
    gneuro_private.api_can_access_project(v_task.project_id,'admin')
    OR v_task.assigned_principal_id=v_principal
  ) THEN
    RAISE EXCEPTION 'principal cannot complete this task' USING ERRCODE='42501';
  END IF;
  IF v_task.status <> 'running' THEN
    RAISE EXCEPTION 'task must be running before completion' USING ERRCODE='55000';
  END IF;

  UPDATE tasks.task_leases
     SET lease_expires_at=clock_timestamp()
   WHERE task_id=p_task_id
     AND tenant_id=v_tenant
     AND lease_owner_principal_id=v_principal
     AND fencing_token=p_fencing_token
     AND lease_expires_at > clock_timestamp();
  IF NOT FOUND THEN RAISE EXCEPTION 'task lease is missing, expired or stale' USING ERRCODE='55000'; END IF;

  UPDATE tasks.tasks
     SET status=p_status,output=p_output,updated_at=clock_timestamp()
   WHERE id=p_task_id AND tenant_id=v_tenant;
  INSERT INTO tasks.task_events (tenant_id,project_id,task_id,event_type,payload)
  VALUES (v_task.tenant_id,v_task.project_id,v_task.id,'task_' || p_status,
    jsonb_build_object('fencing_token',p_fencing_token,'status',p_status));
END;
$fn$;

