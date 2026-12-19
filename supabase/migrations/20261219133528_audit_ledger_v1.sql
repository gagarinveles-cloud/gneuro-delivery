-- GP-neuro centralized audit ledger v1.
-- Captures task, memory, model, routing and node-command lifecycle events without copying payload secrets.

CREATE SCHEMA audit AUTHORIZATION postgres;
REVOKE ALL ON SCHEMA audit FROM PUBLIC,anon,authenticated,service_role;
GRANT USAGE ON SCHEMA audit,gneuro_private TO gpneuro_api;

CREATE TABLE audit.audit_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  project_id uuid,
  task_id uuid,
  actor_principal_id uuid NOT NULL,
  actor_type text NOT NULL CHECK (actor_type IN ('human','agent','service','node')),
  action text NOT NULL CHECK (action ~ '^[a-z0-9][a-z0-9._-]{0,95}$'),
  resource_type text NOT NULL CHECK (resource_type ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
  resource_id uuid,
  outcome text NOT NULL,
  correlation_id uuid,
  model_call_id uuid,
  source_schema text NOT NULL,
  source_table text NOT NULL,
  source_event_id uuid,
  metadata jsonb NOT NULL DEFAULT '{}',
  occurred_at timestamptz NOT NULL DEFAULT now(),
  recorded_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,source_schema,source_table,source_event_id),
  FOREIGN KEY (tenant_id) REFERENCES core.tenants(id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,project_id)
    REFERENCES core.projects(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,project_id,task_id)
    REFERENCES tasks.tasks(tenant_id,project_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,actor_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,model_call_id)
    REFERENCES models.model_calls(tenant_id,id) ON DELETE RESTRICT,
  CHECK (task_id IS NULL OR project_id IS NOT NULL),
  CHECK (jsonb_typeof(metadata)='object' AND octet_length(metadata::text)<=16384)
);
CREATE INDEX audit_events_tenant_time_idx ON audit.audit_events(tenant_id,occurred_at DESC);
CREATE INDEX audit_events_actor_idx ON audit.audit_events(tenant_id,actor_principal_id,occurred_at DESC);
CREATE INDEX audit_events_project_idx ON audit.audit_events(tenant_id,project_id,occurred_at DESC)
  WHERE project_id IS NOT NULL;
CREATE INDEX audit_events_task_idx ON audit.audit_events(tenant_id,project_id,task_id,occurred_at DESC)
  WHERE task_id IS NOT NULL;
CREATE INDEX audit_events_model_call_fk_idx ON audit.audit_events(tenant_id,model_call_id)
  WHERE model_call_id IS NOT NULL;
CREATE INDEX audit_events_resource_idx ON audit.audit_events(tenant_id,resource_type,resource_id,occurred_at DESC)
  WHERE resource_id IS NOT NULL;
CREATE INDEX audit_events_source_idx ON audit.audit_events(tenant_id,source_schema,source_table,source_event_id)
  WHERE source_event_id IS NOT NULL;

CREATE OR REPLACE FUNCTION audit.set_audit_actor()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_actor uuid;
  v_actor_type text;
BEGIN
  v_actor := gneuro_private.api_current_principal_id();
  IF v_actor IS NULL OR NEW.tenant_id<>gneuro_private.api_current_tenant_id() THEN
    RAISE EXCEPTION 'missing or mismatched audit actor context' USING ERRCODE='28000';
  END IF;
  IF NEW.actor_principal_id IS NOT NULL AND NEW.actor_principal_id<>v_actor THEN
    RAISE EXCEPTION 'caller cannot choose audit actor' USING ERRCODE='42501';
  END IF;
  SELECT p.principal_type INTO v_actor_type
  FROM identity.principals p
  WHERE p.tenant_id=NEW.tenant_id AND p.id=v_actor AND p.status='active';
  IF NOT FOUND THEN RAISE EXCEPTION 'active audit principal required' USING ERRCODE='42501'; END IF;
  NEW.actor_principal_id := v_actor;
  NEW.actor_type := v_actor_type;
  NEW.recorded_at := clock_timestamp();
  RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.append_audit_source_event(
  p_tenant_id uuid,p_project_id uuid,p_task_id uuid,p_actor_id uuid,
  p_action text,p_resource_type text,p_resource_id uuid,p_outcome text,
  p_correlation_id uuid,p_model_call_id uuid,
  p_source_schema text,p_source_table text,p_source_event_id uuid,
  p_metadata jsonb,p_occurred_at timestamptz
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_id uuid;
BEGIN
  INSERT INTO audit.audit_events (
    tenant_id,project_id,task_id,actor_principal_id,actor_type,action,
    resource_type,resource_id,outcome,correlation_id,model_call_id,
    source_schema,source_table,source_event_id,metadata,occurred_at
  ) VALUES (
    p_tenant_id,p_project_id,p_task_id,p_actor_id,'human',p_action,
    p_resource_type,p_resource_id,p_outcome,p_correlation_id,p_model_call_id,
    p_source_schema,p_source_table,p_source_event_id,coalesce(p_metadata,'{}'),
    coalesce(p_occurred_at,clock_timestamp())
  ) RETURNING id INTO v_id;
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION audit.record_event(
  p_project_id uuid,p_task_id uuid,p_action text,p_resource_type text,
  p_resource_id uuid,p_outcome text,p_correlation_id uuid,
  p_model_call_id uuid,p_metadata jsonb
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_tenant uuid;
  v_project uuid;
  v_call_project uuid;
  v_call_task uuid;
  v_id uuid;
BEGIN
  v_tenant := gneuro_private.api_current_tenant_id();
  IF v_tenant IS NULL OR gneuro_private.api_current_principal_id() IS NULL THEN
    RAISE EXCEPTION 'missing audit principal context' USING ERRCODE='28000';
  END IF;
  IF NOT gneuro_private.api_has_tenant_role('admin')
     AND NOT gneuro_private.api_has_scope('audit:write') THEN
    RAISE EXCEPTION 'missing audit:write scope' USING ERRCODE='42501';
  END IF;
  IF p_action IS NULL OR p_action !~ '^[a-z0-9][a-z0-9._-]{0,95}$'
     OR p_resource_type IS NULL OR p_resource_type !~ '^[a-z0-9][a-z0-9._-]{0,63}$'
     OR p_outcome NOT IN ('recorded','succeeded','failed','denied','approved','rejected')
     OR p_metadata IS NULL OR jsonb_typeof(p_metadata)<>'object'
     OR octet_length(p_metadata::text)>16384
     OR p_metadata ?| ARRAY['password','token','secret','api_key','authorization','cookie'] THEN
    RAISE EXCEPTION 'invalid or sensitive audit metadata' USING ERRCODE='22023';
  END IF;
  v_project := p_project_id;
  IF p_task_id IS NOT NULL THEN
    SELECT t.project_id INTO v_project FROM tasks.tasks t
    WHERE t.tenant_id=v_tenant AND t.id=p_task_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'audit task not found' USING ERRCODE='P0002'; END IF;
    IF p_project_id IS NOT NULL AND p_project_id<>v_project THEN
      RAISE EXCEPTION 'audit task/project mismatch' USING ERRCODE='22023';
    END IF;
  END IF;
  IF v_project IS NOT NULL AND NOT gneuro_private.api_can_access_project(v_project,'viewer') THEN
    RAISE EXCEPTION 'audit project is not accessible' USING ERRCODE='42501';
  END IF;
  IF p_task_id IS NOT NULL AND NOT gneuro_private.api_can_access_task(p_task_id,'viewer') THEN
    RAISE EXCEPTION 'audit task is not accessible' USING ERRCODE='42501';
  END IF;
  IF p_model_call_id IS NOT NULL THEN
    SELECT mc.project_id,mc.task_id INTO v_call_project,v_call_task
    FROM models.model_calls mc WHERE mc.tenant_id=v_tenant AND mc.id=p_model_call_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'audit model call not found' USING ERRCODE='P0002'; END IF;
    IF v_call_project IS DISTINCT FROM v_project OR v_call_task IS DISTINCT FROM p_task_id THEN
      RAISE EXCEPTION 'audit model call scope mismatch' USING ERRCODE='22023';
    END IF;
  END IF;

  INSERT INTO audit.audit_events (
    tenant_id,project_id,task_id,actor_principal_id,actor_type,action,
    resource_type,resource_id,outcome,correlation_id,model_call_id,
    source_schema,source_table,source_event_id,metadata
  ) VALUES (
    v_tenant,v_project,p_task_id,gneuro_private.api_current_principal_id(),'human',
    p_action,p_resource_type,p_resource_id,p_outcome,p_correlation_id,p_model_call_id,
    'api','manual',gen_random_uuid(),p_metadata
  ) RETURNING id INTO v_id;
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION audit.capture_task_event()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
BEGIN
  PERFORM gneuro_private.append_audit_source_event(
    NEW.tenant_id,NEW.project_id,NEW.task_id,NEW.actor_principal_id,
    NEW.event_type,'task',NEW.task_id,'recorded',NEW.correlation_id,NULL,
    'tasks','task_events',NEW.id,
    jsonb_build_object('event_type',NEW.event_type,'task_sequence',NEW.sequence),
    NEW.occurred_at
  );
  RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION audit.capture_memory_event()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
BEGIN
  PERFORM gneuro_private.append_audit_source_event(
    NEW.tenant_id,NEW.project_id,NULL,NEW.actor_principal_id,
    NEW.event_type,CASE WHEN NEW.memory_item_id IS NULL THEN 'memory_event' ELSE 'memory_item' END,
    coalesce(NEW.memory_item_id,NEW.id),'recorded',NULL,NULL,
    'memory','memory_events',NEW.id,
    jsonb_build_object('scope_type',NEW.scope_type,'source_type',NEW.source_type,'source_id',NEW.source_id),
    NEW.occurred_at
  );
  RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION audit.capture_model_call()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
BEGIN
  PERFORM gneuro_private.append_audit_source_event(
    NEW.tenant_id,NEW.project_id,NEW.task_id,NEW.actor_principal_id,
    'model_call_recorded','model_call',NEW.id,NEW.outcome,NEW.correlation_id,NEW.id,
    'models','model_calls',NEW.id,
    jsonb_build_object(
      'provider_key',NEW.provider_key,'model_key',NEW.model_key,
      'input_tokens',NEW.input_tokens,'output_tokens',NEW.output_tokens,
      'estimated_cost',NEW.estimated_cost,'actual_cost',NEW.actual_cost,
      'latency_ms',NEW.latency_ms
    ),
    NEW.created_at
  );
  RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION audit.capture_routing_decision()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
BEGIN
  PERFORM gneuro_private.append_audit_source_event(
    NEW.tenant_id,NEW.project_id,NEW.task_id,NEW.actor_principal_id,
    'routing_decision','model_routing',NEW.id,
    CASE WHEN NEW.selected THEN 'selected' ELSE 'rejected' END,
    NEW.correlation_id,NULL,'models','routing_decisions',NEW.id,
    jsonb_build_object(
      'policy_key',NEW.policy_key,'policy_version',NEW.policy_version,
      'model_profile_id',NEW.model_profile_id,'reason',NEW.reason,
      'estimated_cost',NEW.estimated_cost,'selected',NEW.selected
    ),
    NEW.created_at
  );
  RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION audit.capture_command_event()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_command record;
BEGIN
  SELECT c.project_id,c.task_id INTO v_command
  FROM ops.commands c WHERE c.tenant_id=NEW.tenant_id AND c.id=NEW.command_id;
  PERFORM gneuro_private.append_audit_source_event(
    NEW.tenant_id,v_command.project_id,v_command.task_id,NEW.actor_principal_id,
    NEW.event_type,'command',NEW.command_id,'recorded',NULL,NULL,
    'ops','command_events',NEW.id,
    jsonb_build_object('node_id',NEW.node_id,'event_id',NEW.id),
    NEW.occurred_at
  );
  RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION audit.capture_command_confirmation()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_command record;
BEGIN
  SELECT c.project_id,c.task_id INTO v_command
  FROM ops.commands c WHERE c.tenant_id=NEW.tenant_id AND c.id=NEW.command_id;
  PERFORM gneuro_private.append_audit_source_event(
    NEW.tenant_id,v_command.project_id,v_command.task_id,NEW.confirmed_by_principal_id,
    'command_confirmed','command',NEW.command_id,'approved',NULL,NULL,
    'ops','command_confirmations',NEW.id,
    jsonb_build_object('confirmation_method',NEW.confirmation_method,'fingerprint',NEW.fingerprint),
    NEW.confirmed_at
  );
  RETURN NEW;
END;
$fn$;

CREATE TRIGGER audit_events_set_actor
BEFORE INSERT ON audit.audit_events
FOR EACH ROW EXECUTE FUNCTION audit.set_audit_actor();
CREATE TRIGGER audit_events_immutable
BEFORE UPDATE OR DELETE ON audit.audit_events
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

CREATE TRIGGER task_events_audit
AFTER INSERT ON tasks.task_events
FOR EACH ROW EXECUTE FUNCTION audit.capture_task_event();
CREATE TRIGGER memory_events_audit
AFTER INSERT ON memory.memory_events
FOR EACH ROW EXECUTE FUNCTION audit.capture_memory_event();
CREATE TRIGGER model_calls_audit
AFTER INSERT ON models.model_calls
FOR EACH ROW EXECUTE FUNCTION audit.capture_model_call();
CREATE TRIGGER routing_decisions_audit
AFTER INSERT ON models.routing_decisions
FOR EACH ROW EXECUTE FUNCTION audit.capture_routing_decision();
CREATE TRIGGER ops_command_events_audit
AFTER INSERT ON ops.command_events
FOR EACH ROW EXECUTE FUNCTION audit.capture_command_event();
CREATE TRIGGER ops_command_confirmations_audit
AFTER INSERT ON ops.command_confirmations
FOR EACH ROW EXECUTE FUNCTION audit.capture_command_confirmation();

ALTER TABLE audit.audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_events FORCE ROW LEVEL SECURITY;

CREATE POLICY audit_events_select ON audit.audit_events
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (actor_principal_id=gneuro_private.api_current_principal_id()
      OR gneuro_private.api_has_tenant_role('admin')));

REVOKE ALL ON ALL TABLES IN SCHEMA audit FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA audit FROM PUBLIC,anon,authenticated,service_role;
GRANT SELECT ON ALL TABLES IN SCHEMA audit TO gpneuro_api;

REVOKE ALL ON FUNCTION audit.set_audit_actor() FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.append_audit_source_event(uuid,uuid,uuid,uuid,text,text,uuid,text,uuid,uuid,text,text,uuid,jsonb,timestamptz) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION audit.record_event(uuid,uuid,text,text,uuid,text,uuid,uuid,jsonb) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION audit.capture_task_event() FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION audit.capture_memory_event() FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION audit.capture_model_call() FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION audit.capture_routing_decision() FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION audit.capture_command_event() FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION audit.capture_command_confirmation() FROM PUBLIC,anon,authenticated,service_role;

GRANT EXECUTE ON FUNCTION audit.record_event(uuid,uuid,text,text,uuid,text,uuid,uuid,jsonb) TO gpneuro_api;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA audit
  REVOKE ALL ON TABLES FROM PUBLIC,anon,authenticated,service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA audit
  REVOKE ALL ON SEQUENCES FROM PUBLIC,anon,authenticated,service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA audit
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC,anon,authenticated,service_role;
