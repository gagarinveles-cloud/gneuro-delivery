CREATE OR REPLACE FUNCTION gneuro_private.append_audit_source_event(
  p_tenant_id uuid,p_project_id uuid,p_task_id uuid,p_actor_id uuid,
  p_action text,p_resource_type text,p_resource_id uuid,p_outcome text,
  p_correlation_id uuid,p_model_call_id uuid,p_source_schema text,
  p_source_table text,p_source_event_id uuid,p_metadata jsonb,
  p_occurred_at timestamptz
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_id uuid; v_actor_type text;
BEGIN
  IF p_tenant_id IS DISTINCT FROM gneuro_private.api_current_tenant_id()
     OR p_actor_id IS DISTINCT FROM gneuro_private.api_current_principal_id() THEN
    RAISE EXCEPTION 'source audit actor/tenant must match transaction principal context' USING ERRCODE='42501';
  END IF;
  SELECT p.principal_type INTO v_actor_type
  FROM identity.principals p
  WHERE p.tenant_id=p_tenant_id AND p.id=p_actor_id AND p.status='active';
  IF NOT FOUND THEN RAISE EXCEPTION 'active source audit principal not found' USING ERRCODE='28000'; END IF;
  IF p_source_schema IS NULL OR p_source_schema !~ '^[a-z][a-z0-9_]{0,62}$'
     OR p_source_table IS NULL OR p_source_table !~ '^[a-z][a-z0-9_]{0,62}$'
     OR p_source_event_id IS NULL
     OR p_action IS NULL OR p_action !~ '^[a-z0-9][a-z0-9._-]{0,95}$'
     OR p_resource_type IS NULL OR p_resource_type !~ '^[a-z0-9][a-z0-9._-]{0,63}$'
     OR p_outcome IS NULL OR p_outcome NOT IN ('recorded','succeeded','failed','denied','approved','rejected')
     OR coalesce(p_metadata,'{}') ?| ARRAY['password','token','secret','api_key','authorization','cookie']
     OR octet_length(coalesce(p_metadata,'{}')::text)>16384 THEN
    RAISE EXCEPTION 'invalid source audit event' USING ERRCODE='22023';
  END IF;
  IF p_project_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM core.projects pr WHERE pr.tenant_id=p_tenant_id AND pr.id=p_project_id
  ) THEN RAISE EXCEPTION 'source audit project not found' USING ERRCODE='22023'; END IF;
  IF p_task_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM tasks.tasks t WHERE t.tenant_id=p_tenant_id AND t.project_id=p_project_id AND t.id=p_task_id
  ) THEN RAISE EXCEPTION 'source audit task/project mismatch' USING ERRCODE='22023'; END IF;

  INSERT INTO audit.audit_events (
    tenant_id,project_id,task_id,actor_principal_id,actor_type,action,
    resource_type,resource_id,outcome,correlation_id,model_call_id,
    source_schema,source_table,source_event_id,metadata,occurred_at
  ) VALUES (
    p_tenant_id,p_project_id,p_task_id,p_actor_id,v_actor_type,p_action,
    p_resource_type,p_resource_id,p_outcome,p_correlation_id,p_model_call_id,
    p_source_schema,p_source_table,p_source_event_id,coalesce(p_metadata,'{}'),
    coalesce(p_occurred_at,clock_timestamp())
  ) RETURNING id INTO v_id;
  RETURN v_id;
END;
$fn$;