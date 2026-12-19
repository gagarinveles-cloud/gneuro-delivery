-- GP-neuro agent registry and task/conversation foundation v1.
-- Additive Test-first migration. Legacy public tables and data are preserved.

CREATE SCHEMA agents AUTHORIZATION postgres;
CREATE SCHEMA tasks AUTHORIZATION postgres;
REVOKE ALL ON SCHEMA agents,tasks FROM PUBLIC,anon,authenticated,service_role;
GRANT USAGE ON SCHEMA agents,tasks,gneuro_private TO gpneuro_api;

CREATE TABLE agents.personas (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES core.tenants(id) ON DELETE RESTRICT,
  persona_key text NOT NULL,
  name text NOT NULL,
  description text,
  status text NOT NULL CHECK (status IN ('active','archived')),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,persona_key)
);

CREATE TABLE agents.persona_versions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  persona_id uuid NOT NULL,
  version integer NOT NULL CHECK (version > 0),
  prompt_ref text NOT NULL,
  config jsonb NOT NULL DEFAULT '{}',
  checksum text NOT NULL,
  approval_state text NOT NULL CHECK (approval_state IN ('draft','approved','rejected','retired')),
  approved_by_principal_id uuid,
  approved_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  UNIQUE (persona_id,version),
  FOREIGN KEY (tenant_id,persona_id)
    REFERENCES agents.personas(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,approved_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  CHECK (
    (approval_state='approved' AND approved_by_principal_id IS NOT NULL AND approved_at IS NOT NULL)
    OR approval_state<>'approved'
  )
);
CREATE INDEX persona_versions_persona_fk_idx ON agents.persona_versions(tenant_id,persona_id);
CREATE INDEX persona_versions_approver_fk_idx ON agents.persona_versions(tenant_id,approved_by_principal_id)
  WHERE approved_by_principal_id IS NOT NULL;

CREATE TABLE agents.agent_instances (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  principal_id uuid NOT NULL UNIQUE,
  project_id uuid,
  persona_version_id uuid NOT NULL,
  runtime_kind text NOT NULL CHECK (runtime_kind IN ('local','cloud','service','node')),
  status text NOT NULL CHECK (status IN ('provisioning','active','paused','revoked')),
  created_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz,
  UNIQUE (tenant_id,id),
  FOREIGN KEY (tenant_id,principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,project_id)
    REFERENCES core.projects(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,persona_version_id)
    REFERENCES agents.persona_versions(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX agent_instances_principal_fk_idx ON agents.agent_instances(tenant_id,principal_id);
CREATE INDEX agent_instances_project_fk_idx ON agents.agent_instances(tenant_id,project_id)
  WHERE project_id IS NOT NULL;
CREATE INDEX agent_instances_persona_version_fk_idx ON agents.agent_instances(tenant_id,persona_version_id);

CREATE TABLE tasks.tasks (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  project_id uuid NOT NULL,
  created_by_principal_id uuid NOT NULL,
  assigned_principal_id uuid,
  title text NOT NULL,
  description text,
  status text NOT NULL DEFAULT 'queued'
    CHECK (status IN ('queued','ready','running','blocked','succeeded','failed','cancelled')),
  priority smallint NOT NULL DEFAULT 5 CHECK (priority BETWEEN 0 AND 9),
  input jsonb NOT NULL DEFAULT '{}',
  output jsonb,
  idempotency_key text,
  due_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,project_id,id),
  FOREIGN KEY (tenant_id,project_id)
    REFERENCES core.projects(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,created_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,assigned_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX tasks_idempotency_uq
  ON tasks.tasks(tenant_id,project_id,created_by_principal_id,idempotency_key)
  WHERE idempotency_key IS NOT NULL;
CREATE INDEX tasks_project_queue_idx
  ON tasks.tasks(tenant_id,project_id,status,priority DESC,created_at);
CREATE INDEX tasks_assignee_status_idx
  ON tasks.tasks(tenant_id,assigned_principal_id,status)
  WHERE assigned_principal_id IS NOT NULL;
CREATE INDEX tasks_creator_fk_idx ON tasks.tasks(tenant_id,created_by_principal_id);
CREATE INDEX tasks_project_fk_idx ON tasks.tasks(tenant_id,project_id);

CREATE TABLE tasks.task_steps (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  project_id uuid NOT NULL,
  task_id uuid NOT NULL,
  ordinal integer NOT NULL CHECK (ordinal > 0),
  step_key text NOT NULL,
  status text NOT NULL DEFAULT 'queued'
    CHECK (status IN ('queued','running','blocked','succeeded','failed','skipped')),
  assigned_principal_id uuid,
  input jsonb NOT NULL DEFAULT '{}',
  output jsonb,
  started_at timestamptz,
  finished_at timestamptz,
  UNIQUE (tenant_id,id),
  UNIQUE (task_id,ordinal),
  FOREIGN KEY (tenant_id,project_id,task_id)
    REFERENCES tasks.tasks(tenant_id,project_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,assigned_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX task_steps_task_fk_idx ON tasks.task_steps(tenant_id,project_id,task_id);
CREATE INDEX task_steps_assignee_fk_idx ON tasks.task_steps(tenant_id,assigned_principal_id)
  WHERE assigned_principal_id IS NOT NULL;

CREATE TABLE tasks.task_leases (
  task_id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL,
  project_id uuid NOT NULL,
  lease_owner_principal_id uuid NOT NULL,
  fencing_token bigint NOT NULL CHECK (fencing_token > 0),
  lease_expires_at timestamptz NOT NULL,
  acquired_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id,project_id,task_id)
    REFERENCES tasks.tasks(tenant_id,project_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,lease_owner_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX task_leases_task_fk_idx ON tasks.task_leases(tenant_id,project_id,task_id);
CREATE INDEX task_leases_owner_fk_idx ON tasks.task_leases(tenant_id,lease_owner_principal_id);
CREATE INDEX task_leases_expiry_idx ON tasks.task_leases(lease_expires_at);

CREATE TABLE tasks.task_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  project_id uuid NOT NULL,
  task_id uuid NOT NULL,
  sequence bigint NOT NULL DEFAULT 0 CHECK (sequence > 0),
  actor_principal_id uuid NOT NULL,
  event_type text NOT NULL,
  payload jsonb NOT NULL DEFAULT '{}',
  correlation_id uuid NOT NULL DEFAULT gen_random_uuid(),
  occurred_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (task_id,sequence),
  FOREIGN KEY (tenant_id,project_id,task_id)
    REFERENCES tasks.tasks(tenant_id,project_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,actor_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX task_events_task_fk_idx ON tasks.task_events(tenant_id,project_id,task_id);
CREATE INDEX task_events_actor_fk_idx ON tasks.task_events(tenant_id,actor_principal_id);
CREATE INDEX task_events_correlation_idx ON tasks.task_events(correlation_id);

CREATE TABLE tasks.task_artifacts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  project_id uuid NOT NULL,
  task_id uuid NOT NULL,
  created_by_principal_id uuid NOT NULL,
  artifact_type text NOT NULL,
  object_key text NOT NULL UNIQUE,
  content_type text,
  size_bytes bigint CHECK (size_bytes IS NULL OR size_bytes >= 0),
  sha256 text NOT NULL,
  metadata jsonb NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id,project_id,task_id)
    REFERENCES tasks.tasks(tenant_id,project_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,created_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX task_artifacts_task_fk_idx ON tasks.task_artifacts(tenant_id,project_id,task_id);
CREATE INDEX task_artifacts_creator_fk_idx ON tasks.task_artifacts(tenant_id,created_by_principal_id);

CREATE TABLE tasks.conversations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  project_id uuid NOT NULL,
  task_id uuid,
  conversation_key text NOT NULL,
  created_by_principal_id uuid NOT NULL,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','archived')),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,project_id,id),
  UNIQUE (tenant_id,conversation_key),
  FOREIGN KEY (tenant_id,project_id)
    REFERENCES core.projects(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,project_id,task_id)
    REFERENCES tasks.tasks(tenant_id,project_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,created_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX conversations_project_fk_idx ON tasks.conversations(tenant_id,project_id);
CREATE INDEX conversations_task_fk_idx ON tasks.conversations(tenant_id,project_id,task_id)
  WHERE task_id IS NOT NULL;
CREATE INDEX conversations_creator_fk_idx ON tasks.conversations(tenant_id,created_by_principal_id);

CREATE TABLE tasks.conversation_members (
  tenant_id uuid NOT NULL,
  conversation_id uuid NOT NULL,
  principal_id uuid NOT NULL,
  member_role text NOT NULL CHECK (member_role IN ('owner','participant','observer')),
  joined_at timestamptz NOT NULL DEFAULT now(),
  left_at timestamptz,
  PRIMARY KEY (tenant_id,conversation_id,principal_id),
  FOREIGN KEY (tenant_id,conversation_id)
    REFERENCES tasks.conversations(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX conversation_members_principal_fk_idx
  ON tasks.conversation_members(tenant_id,principal_id);
CREATE INDEX conversation_members_active_idx
  ON tasks.conversation_members(tenant_id,principal_id,conversation_id)
  WHERE left_at IS NULL;

CREATE TABLE tasks.conversation_messages (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  project_id uuid NOT NULL,
  conversation_id uuid NOT NULL,
  sender_principal_id uuid NOT NULL,
  recipient_principal_id uuid,
  message_type text NOT NULL CHECK (message_type IN ('message','event','tool_call','tool_result','system')),
  body text NOT NULL CHECK (length(body) <= 65536),
  metadata jsonb NOT NULL DEFAULT '{}',
  reply_to uuid,
  correlation_id uuid NOT NULL DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,conversation_id,id),
  FOREIGN KEY (tenant_id,project_id,conversation_id)
    REFERENCES tasks.conversations(tenant_id,project_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,sender_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,recipient_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,conversation_id,reply_to)
    REFERENCES tasks.conversation_messages(tenant_id,conversation_id,id) ON DELETE RESTRICT
);
CREATE INDEX conversation_messages_conversation_idx
  ON tasks.conversation_messages(tenant_id,conversation_id,created_at DESC);
CREATE INDEX conversation_messages_sender_fk_idx
  ON tasks.conversation_messages(tenant_id,sender_principal_id);
CREATE INDEX conversation_messages_recipient_fk_idx
  ON tasks.conversation_messages(tenant_id,recipient_principal_id)
  WHERE recipient_principal_id IS NOT NULL;
CREATE INDEX conversation_messages_reply_fk_idx
  ON tasks.conversation_messages(tenant_id,conversation_id,reply_to)
  WHERE reply_to IS NOT NULL;

CREATE OR REPLACE FUNCTION gneuro_private.api_can_access_task(p_task_id uuid,p_min_role text)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $fn$
  SELECT EXISTS (
    SELECT 1
    FROM tasks.tasks t
    WHERE t.id=p_task_id
      AND t.tenant_id=gneuro_private.api_current_tenant_id()
      AND (
        gneuro_private.api_can_access_project(t.project_id,p_min_role)
        OR (
          p_min_role='viewer'
          AND t.assigned_principal_id=gneuro_private.api_current_principal_id()
        )
      )
  );
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.api_is_conversation_member(p_conversation_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $fn$
  SELECT EXISTS (
    SELECT 1 FROM tasks.conversation_members cm
    WHERE cm.tenant_id=gneuro_private.api_current_tenant_id()
      AND cm.conversation_id=p_conversation_id
      AND cm.principal_id=gneuro_private.api_current_principal_id()
      AND cm.left_at IS NULL
  );
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.api_can_manage_conversation(p_conversation_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $fn$
  SELECT EXISTS (
    SELECT 1 FROM tasks.conversations c
    WHERE c.tenant_id=gneuro_private.api_current_tenant_id()
      AND c.id=p_conversation_id
      AND gneuro_private.api_can_access_project(c.project_id,'admin')
  );
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.reject_append_only_mutation()
RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = ''
AS $fn$
BEGIN
  RAISE EXCEPTION 'append-only record cannot be changed or deleted'
    USING ERRCODE='55000';
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.set_task_event_context()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_actor uuid;
  v_project uuid;
  v_next bigint;
BEGIN
  v_actor := gneuro_private.api_current_principal_id();
  IF v_actor IS NULL THEN RAISE EXCEPTION 'missing principal context' USING ERRCODE='28000'; END IF;
  IF NEW.actor_principal_id IS NOT NULL AND NEW.actor_principal_id <> v_actor THEN
    RAISE EXCEPTION 'caller cannot choose task event actor' USING ERRCODE='42501';
  END IF;
  SELECT t.project_id INTO v_project
  FROM tasks.tasks t
  WHERE t.id=NEW.task_id AND t.tenant_id=NEW.tenant_id
  FOR UPDATE;
  IF NOT FOUND OR v_project IS DISTINCT FROM NEW.project_id THEN
    RAISE EXCEPTION 'task event scope mismatch' USING ERRCODE='23503';
  END IF;
  SELECT coalesce(max(e.sequence),0)+1 INTO v_next
  FROM tasks.task_events e
  WHERE e.task_id=NEW.task_id;
  NEW.actor_principal_id := v_actor;
  NEW.sequence := v_next;
  NEW.occurred_at := coalesce(NEW.occurred_at,clock_timestamp());
  NEW.correlation_id := coalesce(NEW.correlation_id,gen_random_uuid());
  RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.set_conversation_sender()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_sender uuid;
BEGIN
  v_sender := gneuro_private.api_current_principal_id();
  IF v_sender IS NULL THEN RAISE EXCEPTION 'missing principal context' USING ERRCODE='28000'; END IF;
  IF NEW.sender_principal_id IS NOT NULL AND NEW.sender_principal_id <> v_sender THEN
    RAISE EXCEPTION 'caller cannot choose conversation sender' USING ERRCODE='42501';
  END IF;
  IF NOT gneuro_private.api_is_conversation_member(NEW.conversation_id) THEN
    RAISE EXCEPTION 'sender is not an active conversation member' USING ERRCODE='42501';
  END IF;
  NEW.sender_principal_id := v_sender;
  RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.protect_task_identity()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_actor uuid;
BEGIN
  v_actor := gneuro_private.api_current_principal_id();
  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
     OR NEW.project_id IS DISTINCT FROM OLD.project_id
     OR NEW.created_by_principal_id IS DISTINCT FROM OLD.created_by_principal_id
     OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key THEN
    RAISE EXCEPTION 'task identity and scope are immutable' USING ERRCODE='42501';
  END IF;
  IF NOT gneuro_private.api_can_access_project(OLD.project_id,'admin') THEN
    IF OLD.assigned_principal_id IS DISTINCT FROM v_actor THEN
      RAISE EXCEPTION 'only the assigned principal or project admin may update this task' USING ERRCODE='42501';
    END IF;
    IF NEW.assigned_principal_id IS DISTINCT FROM OLD.assigned_principal_id
       OR NEW.title IS DISTINCT FROM OLD.title
       OR NEW.description IS DISTINCT FROM OLD.description
       OR NEW.priority IS DISTINCT FROM OLD.priority
       OR NEW.input IS DISTINCT FROM OLD.input
       OR NEW.due_at IS DISTINCT FROM OLD.due_at
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.status NOT IN ('running','blocked','succeeded','failed','cancelled') THEN
      RAISE EXCEPTION 'assigned principal may only update task execution state and output' USING ERRCODE='42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.protect_task_step_identity()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_actor uuid;
BEGIN
  v_actor := gneuro_private.api_current_principal_id();
  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
     OR NEW.project_id IS DISTINCT FROM OLD.project_id
     OR NEW.task_id IS DISTINCT FROM OLD.task_id
     OR NEW.ordinal IS DISTINCT FROM OLD.ordinal THEN
    RAISE EXCEPTION 'task step identity and scope are immutable' USING ERRCODE='42501';
  END IF;
  IF OLD.assigned_principal_id IS NOT NULL
     AND OLD.assigned_principal_id=v_actor
     AND NOT gneuro_private.api_can_access_project(OLD.project_id,'admin')
     AND NEW.assigned_principal_id IS DISTINCT FROM OLD.assigned_principal_id THEN
    RAISE EXCEPTION 'assigned agent cannot reassign its task step' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.protect_approved_persona_version()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
BEGIN
  IF OLD.approval_state='approved' THEN
    RAISE EXCEPTION 'approved persona versions are immutable' USING ERRCODE='55000';
  END IF;
  IF TG_OP='DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.validate_agent_instance()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_principal_type text;
  v_approval_state text;
BEGIN
  SELECT p.principal_type INTO v_principal_type
  FROM identity.principals p
  WHERE p.id=NEW.principal_id AND p.tenant_id=NEW.tenant_id AND p.status='active';
  IF NOT FOUND THEN RAISE EXCEPTION 'agent principal is missing or inactive' USING ERRCODE='23503'; END IF;
  IF (NEW.runtime_kind IN ('local','cloud') AND v_principal_type<>'agent')
     OR (NEW.runtime_kind='service' AND v_principal_type<>'service')
     OR (NEW.runtime_kind='node' AND v_principal_type<>'node') THEN
    RAISE EXCEPTION 'runtime kind does not match principal type' USING ERRCODE='23514';
  END IF;
  SELECT pv.approval_state INTO v_approval_state
  FROM agents.persona_versions pv
  WHERE pv.id=NEW.persona_version_id AND pv.tenant_id=NEW.tenant_id;
  IF NOT FOUND OR v_approval_state<>'approved' THEN
    RAISE EXCEPTION 'agent instance must pin an approved persona version' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END;
$fn$;

CREATE TRIGGER task_events_set_context
BEFORE INSERT ON tasks.task_events
FOR EACH ROW EXECUTE FUNCTION gneuro_private.set_task_event_context();

CREATE TRIGGER task_events_immutable
BEFORE UPDATE OR DELETE ON tasks.task_events
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

CREATE TRIGGER conversation_messages_set_sender
BEFORE INSERT ON tasks.conversation_messages
FOR EACH ROW EXECUTE FUNCTION gneuro_private.set_conversation_sender();

CREATE TRIGGER conversation_messages_immutable
BEFORE UPDATE OR DELETE ON tasks.conversation_messages
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

CREATE TRIGGER tasks_protect_identity
BEFORE UPDATE ON tasks.tasks
FOR EACH ROW EXECUTE FUNCTION gneuro_private.protect_task_identity();

CREATE TRIGGER task_steps_protect_identity
BEFORE UPDATE ON tasks.task_steps
FOR EACH ROW EXECUTE FUNCTION gneuro_private.protect_task_step_identity();

CREATE TRIGGER persona_versions_approved_immutable
BEFORE UPDATE OR DELETE ON agents.persona_versions
FOR EACH ROW EXECUTE FUNCTION gneuro_private.protect_approved_persona_version();

CREATE TRIGGER agent_instances_validate
BEFORE INSERT OR UPDATE ON agents.agent_instances
FOR EACH ROW EXECUTE FUNCTION gneuro_private.validate_agent_instance();

ALTER TABLE agents.personas ENABLE ROW LEVEL SECURITY;
ALTER TABLE agents.personas FORCE ROW LEVEL SECURITY;
ALTER TABLE agents.persona_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE agents.persona_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE agents.agent_instances ENABLE ROW LEVEL SECURITY;
ALTER TABLE agents.agent_instances FORCE ROW LEVEL SECURITY;
ALTER TABLE tasks.tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE tasks.tasks FORCE ROW LEVEL SECURITY;
ALTER TABLE tasks.task_steps ENABLE ROW LEVEL SECURITY;
ALTER TABLE tasks.task_steps FORCE ROW LEVEL SECURITY;
ALTER TABLE tasks.task_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE tasks.task_leases FORCE ROW LEVEL SECURITY;
ALTER TABLE tasks.task_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE tasks.task_events FORCE ROW LEVEL SECURITY;
ALTER TABLE tasks.task_artifacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE tasks.task_artifacts FORCE ROW LEVEL SECURITY;
ALTER TABLE tasks.conversations ENABLE ROW LEVEL SECURITY;
ALTER TABLE tasks.conversations FORCE ROW LEVEL SECURITY;
ALTER TABLE tasks.conversation_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE tasks.conversation_members FORCE ROW LEVEL SECURITY;
ALTER TABLE tasks.conversation_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE tasks.conversation_messages FORCE ROW LEVEL SECURITY;

CREATE POLICY personas_runtime_select ON agents.personas
  FOR SELECT TO gpneuro_api
  USING (
    tenant_id=gneuro_private.api_current_tenant_id()
    AND (
      gneuro_private.api_has_tenant_role('viewer')
      OR EXISTS (
        SELECT 1
        FROM agents.persona_versions pv
        JOIN agents.agent_instances ai
          ON ai.tenant_id=pv.tenant_id AND ai.persona_version_id=pv.id
        WHERE pv.tenant_id=agents.personas.tenant_id
          AND pv.persona_id=agents.personas.id
          AND ai.principal_id=gneuro_private.api_current_principal_id()
      )
    )
  );

CREATE POLICY persona_versions_runtime_select ON agents.persona_versions
  FOR SELECT TO gpneuro_api
  USING (
    tenant_id=gneuro_private.api_current_tenant_id()
    AND (
      gneuro_private.api_has_tenant_role('admin')
      OR (
        approval_state='approved'
        AND (
          gneuro_private.api_has_tenant_role('viewer')
          OR EXISTS (
            SELECT 1 FROM agents.agent_instances ai
            WHERE ai.tenant_id=agents.persona_versions.tenant_id
              AND ai.persona_version_id=agents.persona_versions.id
              AND ai.principal_id=gneuro_private.api_current_principal_id()
          )
        )
      )
    )
  );

CREATE POLICY agent_instances_runtime_select ON agents.agent_instances
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (principal_id=gneuro_private.api_current_principal_id()
      OR gneuro_private.api_has_tenant_role('admin')));

CREATE POLICY tasks_runtime_select ON tasks.tasks
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_can_access_project(project_id,'viewer')
      OR assigned_principal_id=gneuro_private.api_current_principal_id()));

CREATE POLICY tasks_runtime_insert ON tasks.tasks
  FOR INSERT TO gpneuro_api
  WITH CHECK (tenant_id=gneuro_private.api_current_tenant_id()
    AND created_by_principal_id=gneuro_private.api_current_principal_id()
    AND gneuro_private.api_can_access_project(project_id,'admin'));

CREATE POLICY tasks_runtime_update ON tasks.tasks
  FOR UPDATE TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND gneuro_private.api_can_access_project(project_id,'admin'))
  WITH CHECK (tenant_id=gneuro_private.api_current_tenant_id()
    AND gneuro_private.api_can_access_project(project_id,'admin'));

CREATE POLICY task_steps_runtime_select ON tasks.task_steps
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND gneuro_private.api_can_access_task(task_id,'viewer'));

CREATE POLICY task_steps_runtime_insert ON tasks.task_steps
  FOR INSERT TO gpneuro_api
  WITH CHECK (tenant_id=gneuro_private.api_current_tenant_id()
    AND gneuro_private.api_can_access_project(project_id,'admin'));

CREATE POLICY task_steps_runtime_update ON tasks.task_steps
  FOR UPDATE TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND gneuro_private.api_can_access_project(project_id,'admin'))
  WITH CHECK (tenant_id=gneuro_private.api_current_tenant_id()
    AND gneuro_private.api_can_access_project(project_id,'admin'));

CREATE POLICY task_leases_runtime_select ON tasks.task_leases
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND gneuro_private.api_can_access_task(task_id,'viewer'));

CREATE POLICY task_events_runtime_select ON tasks.task_events
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND gneuro_private.api_can_access_task(task_id,'viewer'));

CREATE POLICY task_events_runtime_insert ON tasks.task_events
  FOR INSERT TO gpneuro_api
  WITH CHECK (tenant_id=gneuro_private.api_current_tenant_id()
    AND actor_principal_id=gneuro_private.api_current_principal_id()
    AND gneuro_private.api_can_access_task(task_id,'viewer'));

CREATE POLICY task_artifacts_runtime_select ON tasks.task_artifacts
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND gneuro_private.api_can_access_task(task_id,'viewer'));

CREATE POLICY task_artifacts_runtime_insert ON tasks.task_artifacts
  FOR INSERT TO gpneuro_api
  WITH CHECK (tenant_id=gneuro_private.api_current_tenant_id()
    AND created_by_principal_id=gneuro_private.api_current_principal_id()
    AND gneuro_private.api_can_access_task(task_id,'viewer'));

CREATE POLICY conversations_runtime_select ON tasks.conversations
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_can_access_project(project_id,'viewer')
      OR gneuro_private.api_is_conversation_member(id)));

CREATE POLICY conversations_runtime_insert ON tasks.conversations
  FOR INSERT TO gpneuro_api
  WITH CHECK (tenant_id=gneuro_private.api_current_tenant_id()
    AND created_by_principal_id=gneuro_private.api_current_principal_id()
    AND gneuro_private.api_can_access_project(project_id,'admin'));

CREATE POLICY conversations_runtime_update ON tasks.conversations
  FOR UPDATE TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND gneuro_private.api_can_access_project(project_id,'admin'))
  WITH CHECK (tenant_id=gneuro_private.api_current_tenant_id()
    AND gneuro_private.api_can_access_project(project_id,'admin'));

CREATE POLICY conversation_members_runtime_select ON tasks.conversation_members
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (principal_id=gneuro_private.api_current_principal_id()
      OR gneuro_private.api_can_manage_conversation(conversation_id)));

CREATE POLICY conversation_members_runtime_insert ON tasks.conversation_members
  FOR INSERT TO gpneuro_api
  WITH CHECK (tenant_id=gneuro_private.api_current_tenant_id()
    AND gneuro_private.api_can_manage_conversation(conversation_id));

CREATE POLICY conversation_members_runtime_update ON tasks.conversation_members
  FOR UPDATE TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND gneuro_private.api_can_manage_conversation(conversation_id))
  WITH CHECK (tenant_id=gneuro_private.api_current_tenant_id()
    AND gneuro_private.api_can_manage_conversation(conversation_id));

CREATE POLICY conversation_messages_runtime_select ON tasks.conversation_messages
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND gneuro_private.api_is_conversation_member(conversation_id));

CREATE POLICY conversation_messages_runtime_insert ON tasks.conversation_messages
  FOR INSERT TO gpneuro_api
  WITH CHECK (tenant_id=gneuro_private.api_current_tenant_id()
    AND sender_principal_id=gneuro_private.api_current_principal_id()
    AND gneuro_private.api_is_conversation_member(conversation_id));

REVOKE ALL ON ALL TABLES IN SCHEMA agents,tasks FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA agents,tasks FROM PUBLIC,anon,authenticated,service_role;

GRANT SELECT ON agents.personas,agents.persona_versions,agents.agent_instances TO gpneuro_api;
GRANT SELECT,INSERT,UPDATE ON tasks.tasks,tasks.task_steps TO gpneuro_api;
GRANT SELECT ON tasks.task_leases TO gpneuro_api;
GRANT SELECT,INSERT ON tasks.task_events,tasks.task_artifacts,tasks.conversation_messages TO gpneuro_api;
GRANT SELECT,INSERT,UPDATE ON tasks.conversations,tasks.conversation_members TO gpneuro_api;

REVOKE ALL ON FUNCTION gneuro_private.api_can_access_task(uuid,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.api_is_conversation_member(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.api_can_manage_conversation(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.reject_append_only_mutation() FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.set_task_event_context() FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.set_conversation_sender() FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.protect_task_identity() FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.protect_task_step_identity() FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.protect_approved_persona_version() FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.validate_agent_instance() FROM PUBLIC,anon,authenticated,service_role;

GRANT EXECUTE ON FUNCTION gneuro_private.api_can_access_task(uuid,text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION gneuro_private.api_is_conversation_member(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION gneuro_private.api_can_manage_conversation(uuid) TO gpneuro_api;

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
    UPDATE tasks.task_leases
       SET lease_owner_principal_id=v_principal,
           fencing_token=v_lease.fencing_token+1,
           lease_expires_at=v_expires,
           acquired_at=clock_timestamp()
     WHERE task_id=p_task_id
     RETURNING fencing_token,lease_expires_at
       INTO v_token,v_expires;
  ELSE
    v_expires := clock_timestamp() + make_interval(secs => p_lease_seconds);
    INSERT INTO tasks.task_leases (
      tenant_id,project_id,task_id,lease_owner_principal_id,
      fencing_token,lease_expires_at,acquired_at
    )
    VALUES (v_task.tenant_id,v_task.project_id,v_task.id,v_principal,1,v_expires,clock_timestamp())
    RETURNING tasks.task_leases.fencing_token,tasks.task_leases.lease_expires_at
      INTO v_token,v_expires;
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

REVOKE ALL ON FUNCTION tasks.claim_task(uuid,integer) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION tasks.renew_task_lease(uuid,bigint,integer) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION tasks.complete_task(uuid,bigint,text,jsonb) FROM PUBLIC,anon,authenticated,service_role;
GRANT EXECUTE ON FUNCTION tasks.claim_task(uuid,integer) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION tasks.renew_task_lease(uuid,bigint,integer) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION tasks.complete_task(uuid,bigint,text,jsonb) TO gpneuro_api;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA agents,tasks
  REVOKE ALL ON TABLES FROM PUBLIC,anon,authenticated,service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA agents,tasks
  REVOKE ALL ON SEQUENCES FROM PUBLIC,anon,authenticated,service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA agents,tasks
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC,anon,authenticated,service_role;
