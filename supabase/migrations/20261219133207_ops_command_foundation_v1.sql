-- GP-neuro node operations and command lifecycle foundation v1.
-- Mutating commands remain disabled unless an owner registers and explicitly enables them.
-- Independent approval is mandatory for non-read risk levels.

CREATE SCHEMA ops AUTHORIZATION postgres;
REVOKE ALL ON SCHEMA ops FROM PUBLIC,anon,authenticated,service_role;
GRANT USAGE ON SCHEMA ops,gneuro_private TO gpneuro_api;

CREATE TABLE ops.nodes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES core.tenants(id) ON DELETE RESTRICT,
  project_id uuid,
  principal_id uuid NOT NULL,
  node_key text NOT NULL CHECK (node_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
  platform text NOT NULL CHECK (platform IN ('android','linux','windows','macos','other')),
  status text NOT NULL DEFAULT 'offline' CHECK (status IN ('online','offline','disabled','retired')),
  enabled boolean NOT NULL DEFAULT true,
  last_seen_at timestamptz,
  registered_by_principal_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,principal_id),
  UNIQUE (tenant_id,node_key),
  FOREIGN KEY (tenant_id,project_id)
    REFERENCES core.projects(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,registered_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX ops_nodes_project_fk_idx ON ops.nodes(tenant_id,project_id) WHERE project_id IS NOT NULL;
CREATE INDEX ops_nodes_registrar_fk_idx ON ops.nodes(tenant_id,registered_by_principal_id);

CREATE TABLE ops.node_live (
  tenant_id uuid NOT NULL,
  node_id uuid NOT NULL,
  observed_at timestamptz NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  health_state text NOT NULL CHECK (health_state IN ('healthy','degraded','unhealthy','unknown')),
  metrics jsonb NOT NULL DEFAULT '{}',
  PRIMARY KEY (tenant_id,node_id),
  FOREIGN KEY (tenant_id,node_id)
    REFERENCES ops.nodes(tenant_id,id) ON DELETE RESTRICT
);

CREATE TABLE ops.node_metrics (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  node_id uuid NOT NULL,
  reported_by_principal_id uuid NOT NULL,
  sampled_at timestamptz NOT NULL,
  metrics jsonb NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  FOREIGN KEY (tenant_id,node_id)
    REFERENCES ops.nodes(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,reported_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX ops_node_metrics_node_sampled_idx ON ops.node_metrics(tenant_id,node_id,sampled_at DESC);
CREATE INDEX ops_node_metrics_reporter_fk_idx ON ops.node_metrics(tenant_id,reported_by_principal_id);

CREATE TABLE ops.node_service_allowlist (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  node_id uuid NOT NULL,
  service_key text NOT NULL CHECK (service_key ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$'),
  enabled boolean NOT NULL DEFAULT true,
  created_by_principal_id uuid NOT NULL,
  updated_by_principal_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,node_id,service_key),
  FOREIGN KEY (tenant_id,node_id)
    REFERENCES ops.nodes(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,created_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,updated_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX ops_allowlist_creator_fk_idx ON ops.node_service_allowlist(tenant_id,created_by_principal_id);
CREATE INDEX ops_allowlist_updater_fk_idx ON ops.node_service_allowlist(tenant_id,updated_by_principal_id);

CREATE TABLE ops.node_services (
  tenant_id uuid NOT NULL,
  node_id uuid NOT NULL,
  service_key text NOT NULL,
  status text NOT NULL CHECK (status IN ('active','inactive','failed','unknown')),
  pid bigint CHECK (pid IS NULL OR pid>0),
  version text,
  reported_at timestamptz NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id,node_id,service_key),
  FOREIGN KEY (tenant_id,node_id,service_key)
    REFERENCES ops.node_service_allowlist(tenant_id,node_id,service_key) ON DELETE RESTRICT
);

CREATE TABLE ops.command_catalog (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES core.tenants(id) ON DELETE RESTRICT,
  command_key text NOT NULL CHECK (command_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
  min_role text NOT NULL CHECK (min_role IN ('viewer','admin','owner')),
  risk_level text NOT NULL CHECK (risk_level IN ('read','low','medium','high','critical')),
  confirmation_policy text NOT NULL CHECK (confirmation_policy IN ('none','admin_confirm','owner_confirm')),
  enabled boolean NOT NULL DEFAULT false,
  args_schema jsonb NOT NULL DEFAULT '{"type":"object","additionalProperties":false}',
  max_runtime_seconds integer NOT NULL CHECK (max_runtime_seconds BETWEEN 10 AND 3600),
  catalog_version integer NOT NULL DEFAULT 1 CHECK (catalog_version>0),
  created_by_principal_id uuid NOT NULL,
  updated_by_principal_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,command_key),
  CHECK (risk_level IN ('read','low') OR confirmation_policy<>'none'),
  CHECK (jsonb_typeof(args_schema)='object'),
  FOREIGN KEY (tenant_id,created_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,updated_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX ops_command_catalog_creator_fk_idx ON ops.command_catalog(tenant_id,created_by_principal_id);
CREATE INDEX ops_command_catalog_updater_fk_idx ON ops.command_catalog(tenant_id,updated_by_principal_id);

CREATE TABLE ops.commands (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  project_id uuid,
  node_id uuid NOT NULL,
  task_id uuid,
  requested_by_principal_id uuid NOT NULL,
  approved_by_principal_id uuid,
  command_key text NOT NULL,
  catalog_version integer NOT NULL,
  args jsonb NOT NULL,
  fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
  idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 200),
  status text NOT NULL CHECK (status IN ('awaiting_confirmation','pending','running','succeeded','failed','cancelled','expired','interrupted')),
  confirmation_required boolean NOT NULL,
  confirmation_deadline timestamptz,
  claim_token uuid,
  fencing_token bigint NOT NULL DEFAULT 0 CHECK (fencing_token>=0),
  lease_expires_at timestamptz,
  max_runtime_at timestamptz,
  attempt integer NOT NULL DEFAULT 0 CHECK (attempt>=0),
  result jsonb,
  error_code text,
  created_at timestamptz NOT NULL DEFAULT now(),
  started_at timestamptz,
  finished_at timestamptz,
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,node_id,idempotency_key),
  FOREIGN KEY (tenant_id,project_id)
    REFERENCES core.projects(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,node_id)
    REFERENCES ops.nodes(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,project_id,task_id)
    REFERENCES tasks.tasks(tenant_id,project_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,requested_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,approved_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,command_key)
    REFERENCES ops.command_catalog(tenant_id,command_key) ON DELETE RESTRICT,
  CHECK (task_id IS NULL OR project_id IS NOT NULL),
  CHECK (
    (confirmation_required AND confirmation_deadline IS NOT NULL)
    OR (NOT confirmation_required AND confirmation_deadline IS NULL)
  )
);
CREATE INDEX ops_commands_node_queue_idx ON ops.commands(tenant_id,node_id,status,created_at);
CREATE INDEX ops_commands_project_fk_idx ON ops.commands(tenant_id,project_id) WHERE project_id IS NOT NULL;
CREATE INDEX ops_commands_requester_idx ON ops.commands(tenant_id,requested_by_principal_id,created_at DESC);
CREATE INDEX ops_commands_approver_fk_idx ON ops.commands(tenant_id,approved_by_principal_id)
  WHERE approved_by_principal_id IS NOT NULL;
CREATE INDEX ops_commands_task_fk_idx ON ops.commands(tenant_id,project_id,task_id)
  WHERE task_id IS NOT NULL;
CREATE INDEX ops_commands_catalog_fk_idx ON ops.commands(tenant_id,command_key);

CREATE TABLE ops.command_confirmations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  command_id uuid NOT NULL,
  confirmed_by_principal_id uuid NOT NULL,
  fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
  confirmation_method text NOT NULL CHECK (confirmation_method IN ('password_session','owner_console')),
  confirmed_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,command_id),
  FOREIGN KEY (tenant_id,command_id)
    REFERENCES ops.commands(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,confirmed_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX ops_confirmations_actor_fk_idx ON ops.command_confirmations(tenant_id,confirmed_by_principal_id);

CREATE TABLE ops.command_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  command_id uuid NOT NULL,
  node_id uuid NOT NULL,
  actor_principal_id uuid NOT NULL,
  event_type text NOT NULL,
  payload jsonb NOT NULL DEFAULT '{}',
  occurred_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  FOREIGN KEY (tenant_id,command_id)
    REFERENCES ops.commands(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,node_id)
    REFERENCES ops.nodes(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,actor_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX ops_command_events_command_idx ON ops.command_events(tenant_id,command_id,occurred_at);
CREATE INDEX ops_command_events_node_fk_idx ON ops.command_events(tenant_id,node_id);
CREATE INDEX ops_command_events_actor_fk_idx ON ops.command_events(tenant_id,actor_principal_id);

CREATE TABLE ops.deploy_releases (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  project_id uuid,
  node_id uuid NOT NULL,
  version text NOT NULL,
  commit_sha text NOT NULL,
  artifact_sha256 text NOT NULL CHECK (artifact_sha256 ~ '^[0-9a-f]{64}$'),
  status text NOT NULL CHECK (status IN ('pending','approved','installed','failed','revoked')),
  approved_by_principal_id uuid,
  approved_at timestamptz,
  created_by_principal_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  FOREIGN KEY (tenant_id,project_id)
    REFERENCES core.projects(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,node_id)
    REFERENCES ops.nodes(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,approved_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,created_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX ops_releases_project_fk_idx ON ops.deploy_releases(tenant_id,project_id)
  WHERE project_id IS NOT NULL;
CREATE INDEX ops_releases_node_fk_idx ON ops.deploy_releases(tenant_id,node_id);
CREATE INDEX ops_releases_approver_fk_idx ON ops.deploy_releases(tenant_id,approved_by_principal_id)
  WHERE approved_by_principal_id IS NOT NULL;
CREATE INDEX ops_releases_creator_fk_idx ON ops.deploy_releases(tenant_id,created_by_principal_id);

CREATE TABLE ops.node_outbox_receipts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  node_id uuid NOT NULL,
  node_principal_id uuid NOT NULL,
  receipt_key text NOT NULL CHECK (length(receipt_key) BETWEEN 1 AND 200),
  event_type text NOT NULL CHECK (length(event_type) BETWEEN 1 AND 100),
  payload_sha256 text NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
  received_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,node_id,receipt_key),
  FOREIGN KEY (tenant_id,node_id)
    REFERENCES ops.nodes(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,node_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX ops_outbox_principal_fk_idx ON ops.node_outbox_receipts(tenant_id,node_principal_id);

CREATE TABLE ops.node_sync_cursors (
  tenant_id uuid NOT NULL,
  node_id uuid NOT NULL,
  stream_key text NOT NULL CHECK (stream_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
  last_sequence bigint NOT NULL DEFAULT 0 CHECK (last_sequence>=0),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id,node_id,stream_key),
  FOREIGN KEY (tenant_id,node_id)
    REFERENCES ops.nodes(tenant_id,id) ON DELETE RESTRICT
);

CREATE OR REPLACE FUNCTION gneuro_private.validate_command_args(p_schema jsonb,p_args jsonb)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_required jsonb;
  v_properties jsonb;
  v_key text;
  v_prop jsonb;
  v_type text;
  v_value jsonb;
  v_num numeric;
BEGIN
  IF jsonb_typeof(p_schema)<>'object' OR jsonb_typeof(p_args)<>'object' THEN RETURN false; END IF;
  IF p_schema->>'type' IS DISTINCT FROM 'object' THEN RETURN false; END IF;
  v_properties := coalesce(p_schema->'properties','{}'::jsonb);
  v_required := coalesce(p_schema->'required','[]'::jsonb);
  IF jsonb_typeof(v_properties)<>'object' OR jsonb_typeof(v_required)<>'array' THEN RETURN false; END IF;
  FOR v_value IN SELECT value FROM jsonb_array_elements(v_required)
  LOOP
    IF jsonb_typeof(v_value)<>'string' OR NOT (p_args ? (v_value #>> '{}')) THEN RETURN false; END IF;
  END LOOP;
  FOR v_key,v_value IN SELECT key,value FROM jsonb_each(p_args)
  LOOP
    IF NOT (v_properties ? v_key) THEN
      IF coalesce((p_schema->>'additionalProperties')::boolean,false)=false THEN RETURN false; END IF;
      CONTINUE;
    END IF;
    v_prop := v_properties->v_key;
    v_type := v_prop->>'type';
    IF v_type='string' THEN
      IF jsonb_typeof(v_value)<>'string' THEN RETURN false; END IF;
      IF v_prop ? 'maxLength' AND length(v_value #>> '{}')>(v_prop->>'maxLength')::integer THEN RETURN false; END IF;
      IF v_prop ? 'minLength' AND length(v_value #>> '{}')<(v_prop->>'minLength')::integer THEN RETURN false; END IF;
    ELSIF v_type='integer' THEN
      IF jsonb_typeof(v_value)<>'number' THEN RETURN false; END IF;
      v_num := (v_value #>> '{}')::numeric;
      IF v_num<>trunc(v_num) THEN RETURN false; END IF;
      IF v_prop ? 'minimum' AND v_num<(v_prop->>'minimum')::numeric THEN RETURN false; END IF;
      IF v_prop ? 'maximum' AND v_num>(v_prop->>'maximum')::numeric THEN RETURN false; END IF;
    ELSIF v_type='number' THEN
      IF jsonb_typeof(v_value)<>'number' THEN RETURN false; END IF;
      v_num := (v_value #>> '{}')::numeric;
      IF v_prop ? 'minimum' AND v_num<(v_prop->>'minimum')::numeric THEN RETURN false; END IF;
      IF v_prop ? 'maximum' AND v_num>(v_prop->>'maximum')::numeric THEN RETURN false; END IF;
    ELSIF v_type='boolean' THEN
      IF jsonb_typeof(v_value)<>'boolean' THEN RETURN false; END IF;
    ELSIF v_type='object' THEN
      IF jsonb_typeof(v_value)<>'object' THEN RETURN false; END IF;
    ELSIF v_type='array' THEN
      IF jsonb_typeof(v_value)<>'array' THEN RETURN false; END IF;
    ELSE
      RETURN false;
    END IF;
  END LOOP;
  RETURN true;
EXCEPTION WHEN OTHERS THEN
  RETURN false;
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.append_command_event(
  p_tenant_id uuid,p_command_id uuid,p_node_id uuid,p_event_type text,p_payload jsonb
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_id uuid;
BEGIN
  INSERT INTO ops.command_events (
    tenant_id,command_id,node_id,actor_principal_id,event_type,payload
  ) VALUES (
    p_tenant_id,p_command_id,p_node_id,
    gneuro_private.api_current_principal_id(),p_event_type,coalesce(p_payload,'{}')
  ) RETURNING id INTO v_id;
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.set_ops_command_actor()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_actor uuid;
BEGIN
  v_actor := gneuro_private.api_current_principal_id();
  IF v_actor IS NULL OR NEW.tenant_id<>gneuro_private.api_current_tenant_id() THEN
    RAISE EXCEPTION 'missing or mismatched command actor context' USING ERRCODE='28000';
  END IF;
  IF NEW.actor_principal_id IS NOT NULL AND NEW.actor_principal_id<>v_actor THEN
    RAISE EXCEPTION 'caller cannot choose command event actor' USING ERRCODE='42501';
  END IF;
  NEW.actor_principal_id := v_actor;
  RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.set_ops_confirmation_actor()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_actor uuid;
BEGIN
  v_actor := gneuro_private.api_current_principal_id();
  IF v_actor IS NULL OR NEW.tenant_id<>gneuro_private.api_current_tenant_id() THEN
    RAISE EXCEPTION 'missing or mismatched confirmation actor context' USING ERRCODE='28000';
  END IF;
  IF NEW.confirmed_by_principal_id IS NOT NULL AND NEW.confirmed_by_principal_id<>v_actor THEN
    RAISE EXCEPTION 'caller cannot choose confirmation actor' USING ERRCODE='42501';
  END IF;
  NEW.confirmed_by_principal_id := v_actor;
  RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.set_ops_node_metric_actor()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_actor uuid;
BEGIN
  v_actor := gneuro_private.api_current_principal_id();
  IF v_actor IS NULL OR NEW.tenant_id<>gneuro_private.api_current_tenant_id() THEN
    RAISE EXCEPTION 'missing or mismatched node metric actor context' USING ERRCODE='28000';
  END IF;
  IF NEW.reported_by_principal_id IS NOT NULL AND NEW.reported_by_principal_id<>v_actor THEN
    RAISE EXCEPTION 'caller cannot choose node metric reporter' USING ERRCODE='42501';
  END IF;
  NEW.reported_by_principal_id := v_actor;
  RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.set_ops_outbox_node()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_actor uuid;
  v_node uuid;
BEGIN
  v_actor := gneuro_private.api_current_principal_id();
  IF v_actor IS NULL OR NEW.tenant_id<>gneuro_private.api_current_tenant_id() THEN
    RAISE EXCEPTION 'missing or mismatched outbox actor context' USING ERRCODE='28000';
  END IF;
  SELECT n.id INTO v_node FROM ops.nodes n
  WHERE n.tenant_id=NEW.tenant_id AND n.principal_id=v_actor AND n.enabled;
  IF NOT FOUND THEN RAISE EXCEPTION 'enabled node principal required' USING ERRCODE='42501'; END IF;
  IF NEW.node_id IS NOT NULL AND NEW.node_id<>v_node THEN RAISE EXCEPTION 'node identity mismatch' USING ERRCODE='42501'; END IF;
  IF NEW.node_principal_id IS NOT NULL AND NEW.node_principal_id<>v_actor THEN RAISE EXCEPTION 'node principal mismatch' USING ERRCODE='42501'; END IF;
  NEW.node_id := v_node;
  NEW.node_principal_id := v_actor;
  RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION ops.register_node(
  p_principal_id uuid,p_node_key text,p_name text,p_platform text,p_project_id uuid
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_id uuid;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may register nodes' USING ERRCODE='42501';
  END IF;
  IF p_node_key IS NULL OR p_node_key !~ '^[a-z0-9][a-z0-9._-]{0,63}$'
     OR p_name IS NULL OR length(p_name) NOT BETWEEN 1 AND 128
     OR p_platform NOT IN ('android','linux','windows','macos','other') THEN
    RAISE EXCEPTION 'invalid node registration' USING ERRCODE='22023';
  END IF;
  IF p_project_id IS NOT NULL AND NOT gneuro_private.api_can_access_project(p_project_id,'admin') THEN
    RAISE EXCEPTION 'project is not accessible' USING ERRCODE='42501';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM identity.principals p
    WHERE p.tenant_id=gneuro_private.api_current_tenant_id()
      AND p.id=p_principal_id AND p.principal_type='node' AND p.status='active'
  ) THEN RAISE EXCEPTION 'active node principal required' USING ERRCODE='22023'; END IF;
  INSERT INTO ops.nodes (
    tenant_id,project_id,principal_id,node_key,name,platform,registered_by_principal_id
  ) VALUES (
    gneuro_private.api_current_tenant_id(),p_project_id,p_principal_id,p_node_key,p_name,
    p_platform,gneuro_private.api_current_principal_id()
  ) RETURNING id INTO v_id;
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION ops.register_command(
  p_command_key text,p_min_role text,p_risk_level text,p_confirmation_policy text,
  p_enabled boolean,p_args_schema jsonb,p_max_runtime_seconds integer
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_id uuid;
  v_catalog_version integer;
  v_command record;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may register commands' USING ERRCODE='42501';
  END IF;
  IF p_command_key IS NULL OR p_command_key !~ '^[a-z0-9][a-z0-9._-]{0,63}$'
     OR p_min_role NOT IN ('viewer','admin','owner')
     OR p_risk_level NOT IN ('read','low','medium','high','critical')
     OR p_confirmation_policy NOT IN ('none','admin_confirm','owner_confirm')
     OR p_enabled IS NULL OR jsonb_typeof(p_args_schema)<>'object'
     OR p_max_runtime_seconds NOT BETWEEN 10 AND 3600
     OR (p_risk_level IN ('medium','high','critical') AND p_confirmation_policy='none') THEN
    RAISE EXCEPTION 'invalid command catalog entry' USING ERRCODE='22023';
  END IF;
  INSERT INTO ops.command_catalog (
    tenant_id,command_key,min_role,risk_level,confirmation_policy,enabled,args_schema,
    max_runtime_seconds,catalog_version,created_by_principal_id,updated_by_principal_id
  ) VALUES (
    gneuro_private.api_current_tenant_id(),p_command_key,p_min_role,p_risk_level,
    p_confirmation_policy,p_enabled,p_args_schema,p_max_runtime_seconds,1,
    gneuro_private.api_current_principal_id(),gneuro_private.api_current_principal_id()
  )
  ON CONFLICT (tenant_id,command_key) DO UPDATE
    SET min_role=EXCLUDED.min_role,risk_level=EXCLUDED.risk_level,
        confirmation_policy=EXCLUDED.confirmation_policy,enabled=EXCLUDED.enabled,
        args_schema=EXCLUDED.args_schema,max_runtime_seconds=EXCLUDED.max_runtime_seconds,
        catalog_version=ops.command_catalog.catalog_version+1,
        updated_by_principal_id=gneuro_private.api_current_principal_id(),
        updated_at=clock_timestamp()
  RETURNING id INTO v_id;
  SELECT catalog_version INTO v_catalog_version
  FROM ops.command_catalog WHERE tenant_id=gneuro_private.api_current_tenant_id() AND id=v_id;
  FOR v_command IN
    SELECT c.* FROM ops.commands c
    WHERE c.tenant_id=gneuro_private.api_current_tenant_id()
      AND c.command_key=p_command_key AND c.catalog_version<>v_catalog_version
      AND c.status IN ('awaiting_confirmation','pending','running')
    FOR UPDATE
  LOOP
    UPDATE ops.commands
       SET status=CASE WHEN v_command.status='running' THEN 'interrupted' ELSE 'cancelled' END,
           finished_at=clock_timestamp(),claim_token=NULL,lease_expires_at=clock_timestamp()
     WHERE id=v_command.id;
    PERFORM gneuro_private.append_command_event(
      v_command.tenant_id,v_command.id,v_command.node_id,
      CASE WHEN v_command.status='running' THEN 'command_interrupted_catalog_changed' ELSE 'command_cancelled_catalog_changed' END,
      jsonb_build_object('old_catalog_version',v_command.catalog_version,'new_catalog_version',v_catalog_version)
    );
  END LOOP;
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION ops.submit_command(
  p_node_id uuid,p_project_id uuid,p_command_key text,p_args jsonb,p_idempotency_key text,p_task_id uuid
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_tenant uuid;
  v_actor uuid;
  v_node record;
  v_catalog record;
  v_existing record;
  v_fingerprint text;
  v_id uuid;
  v_role_ok boolean;
  v_confirmation boolean;
  v_project uuid;
  v_allowlist_id uuid;
BEGIN
  v_tenant := gneuro_private.api_current_tenant_id();
  v_actor := gneuro_private.api_current_principal_id();
  IF v_tenant IS NULL OR v_actor IS NULL THEN RAISE EXCEPTION 'missing tenant/principal context' USING ERRCODE='28000'; END IF;
  IF p_idempotency_key IS NULL OR length(p_idempotency_key) NOT BETWEEN 1 AND 200
     OR p_args IS NULL OR octet_length(p_args::text)>65536 THEN
    RAISE EXCEPTION 'invalid command request or idempotency key' USING ERRCODE='22023';
  END IF;
  SELECT n.* INTO v_node FROM ops.nodes n
  WHERE n.tenant_id=v_tenant AND n.id=p_node_id AND n.enabled AND n.status<>'retired'
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'enabled node not found' USING ERRCODE='P0002'; END IF;

  v_project := p_project_id;
  IF p_task_id IS NOT NULL THEN
    SELECT t.project_id INTO v_project FROM tasks.tasks t
    WHERE t.tenant_id=v_tenant AND t.id=p_task_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'task not found' USING ERRCODE='P0002'; END IF;
    IF p_project_id IS NOT NULL AND p_project_id<>v_project THEN
      RAISE EXCEPTION 'task/project scope mismatch' USING ERRCODE='22023';
    END IF;
  END IF;
  IF v_project IS NOT NULL AND NOT gneuro_private.api_can_access_project(v_project,'viewer') THEN
    RAISE EXCEPTION 'project is not accessible' USING ERRCODE='42501';
  END IF;
  IF p_task_id IS NOT NULL AND NOT gneuro_private.api_can_access_task(p_task_id,'viewer') THEN
    RAISE EXCEPTION 'task is not accessible' USING ERRCODE='42501';
  END IF;
  IF v_node.project_id IS NOT NULL THEN
    IF v_project IS NOT NULL AND v_node.project_id<>v_project THEN
      RAISE EXCEPTION 'node is not assigned to this project' USING ERRCODE='42501';
    END IF;
    v_project := v_node.project_id;
    IF NOT gneuro_private.api_can_access_project(v_project,'viewer') THEN
      RAISE EXCEPTION 'node project is not accessible' USING ERRCODE='42501';
    END IF;
  END IF;

  SELECT c.* INTO v_catalog FROM ops.command_catalog c
  WHERE c.tenant_id=v_tenant AND c.command_key=p_command_key AND c.enabled
  FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'command is not enabled in catalog' USING ERRCODE='22023'; END IF;
  v_role_ok := CASE v_catalog.min_role
    WHEN 'owner' THEN gneuro_private.api_has_tenant_role('owner')
    WHEN 'admin' THEN gneuro_private.api_has_tenant_role('admin')
    ELSE gneuro_private.api_has_tenant_role('viewer')
  END;
  IF NOT v_role_ok AND NOT gneuro_private.api_has_scope('ops:command:submit') THEN
    RAISE EXCEPTION 'insufficient command submission role/scope' USING ERRCODE='42501';
  END IF;
  IF NOT gneuro_private.validate_command_args(v_catalog.args_schema,p_args) THEN
    RAISE EXCEPTION 'command arguments do not match catalog schema' USING ERRCODE='22023';
  END IF;
  IF p_command_key='logs_tail' THEN
    SELECT a.id INTO v_allowlist_id FROM ops.node_service_allowlist a
    WHERE a.tenant_id=v_tenant AND a.node_id=p_node_id
      AND a.service_key=p_args->>'service_key' AND a.enabled
    FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'service is not allowlisted for this node' USING ERRCODE='42501'; END IF;
  END IF;

  v_fingerprint := encode(extensions.digest(convert_to(jsonb_build_object(
    'tenant_id',v_tenant,'project_id',v_project,'node_id',p_node_id,
    'command_key',p_command_key,'args',p_args,'catalog_version',v_catalog.catalog_version
  )::text,'UTF8'),'sha256'),'hex');
  SELECT c.* INTO v_existing FROM ops.commands c
  WHERE c.tenant_id=v_tenant AND c.node_id=p_node_id AND c.idempotency_key=p_idempotency_key
  FOR UPDATE;
  IF FOUND THEN
    IF v_existing.fingerprint=v_fingerprint THEN RETURN v_existing.id; END IF;
    RAISE EXCEPTION 'idempotency key reused with different command payload' USING ERRCODE='23505';
  END IF;

  v_confirmation := v_catalog.confirmation_policy<>'none';
  INSERT INTO ops.commands (
    tenant_id,project_id,node_id,task_id,requested_by_principal_id,command_key,
    catalog_version,args,fingerprint,idempotency_key,status,confirmation_required,confirmation_deadline
  ) VALUES (
    v_tenant,v_project,p_node_id,p_task_id,v_actor,p_command_key,v_catalog.catalog_version,
    p_args,v_fingerprint,p_idempotency_key,
    CASE WHEN v_confirmation THEN 'awaiting_confirmation' ELSE 'pending' END,
    v_confirmation,CASE WHEN v_confirmation THEN clock_timestamp()+interval '15 minutes' ELSE NULL END
  ) RETURNING id INTO v_id;

  PERFORM gneuro_private.append_command_event(
    v_tenant,v_id,p_node_id,'command_submitted',
    jsonb_build_object('command_key',p_command_key,'confirmation_required',v_confirmation,'fingerprint',v_fingerprint)
  );
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION ops.confirm_command(p_command_id uuid,p_expected_fingerprint text)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_command record;
BEGIN
  SELECT c.*,cat.confirmation_policy,cat.enabled AS catalog_enabled,
         cat.catalog_version AS current_catalog_version
  INTO v_command
  FROM ops.commands c
  JOIN ops.command_catalog cat
    ON cat.tenant_id=c.tenant_id AND cat.command_key=c.command_key
  WHERE c.tenant_id=gneuro_private.api_current_tenant_id()
    AND c.id=p_command_id
  FOR UPDATE OF c;
  IF NOT FOUND OR v_command.status<>'awaiting_confirmation'
     OR v_command.confirmation_deadline<=clock_timestamp()
     OR NOT v_command.catalog_enabled
     OR v_command.catalog_version<>v_command.current_catalog_version THEN
    RAISE EXCEPTION 'command is not awaiting valid confirmation' USING ERRCODE='55000';
  END IF;
  IF p_expected_fingerprint IS NULL OR p_expected_fingerprint<>v_command.fingerprint THEN
    RAISE EXCEPTION 'command fingerprint mismatch' USING ERRCODE='22023';
  END IF;
  IF v_command.requested_by_principal_id=gneuro_private.api_current_principal_id() THEN
    RAISE EXCEPTION 'requester cannot approve their own command' USING ERRCODE='42501';
  END IF;
  IF v_command.confirmation_policy='owner_confirm'
     AND NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'owner approval required' USING ERRCODE='42501';
  ELSIF v_command.confirmation_policy='admin_confirm'
     AND NOT gneuro_private.api_has_tenant_role('admin') THEN
    RAISE EXCEPTION 'admin approval required' USING ERRCODE='42501';
  ELSIF v_command.confirmation_policy='none' THEN
    RAISE EXCEPTION 'command does not require confirmation' USING ERRCODE='22023';
  END IF;

  UPDATE ops.commands
     SET status='pending',approved_by_principal_id=gneuro_private.api_current_principal_id()
   WHERE id=p_command_id AND tenant_id=v_command.tenant_id;

  INSERT INTO ops.command_confirmations (
    tenant_id,command_id,confirmed_by_principal_id,fingerprint,confirmation_method,expires_at
  ) VALUES (
    v_command.tenant_id,p_command_id,gneuro_private.api_current_principal_id(),
    v_command.fingerprint,'password_session',v_command.confirmation_deadline
  );
  PERFORM gneuro_private.append_command_event(
    v_command.tenant_id,p_command_id,v_command.node_id,'command_confirmed',
    jsonb_build_object('approved_by',gneuro_private.api_current_principal_id())
  );
END;
$fn$;

CREATE OR REPLACE FUNCTION ops.claim_next_command(p_node_id uuid,p_lease_seconds integer)
RETURNS TABLE(command_id uuid,command_key text,args jsonb,claim_token uuid,fencing_token bigint,lease_expires_at timestamptz,max_runtime_at timestamptz)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_node record;
  v_command record;
  v_now timestamptz := clock_timestamp();
  v_token uuid;
  v_fencing bigint;
  v_lease timestamptz;
  v_max_runtime timestamptz;
  v_expired record;
BEGIN
  IF p_lease_seconds NOT BETWEEN 10 AND 300 THEN
    RAISE EXCEPTION 'lease duration must be between 10 and 300 seconds' USING ERRCODE='22023';
  END IF;
  SELECT n.* INTO v_node FROM ops.nodes n
  WHERE n.tenant_id=gneuro_private.api_current_tenant_id()
    AND n.id=p_node_id AND n.enabled
    AND n.principal_id=gneuro_private.api_current_principal_id()
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'enabled node principal required' USING ERRCODE='42501'; END IF;

  FOR v_expired IN
    SELECT c.* FROM ops.commands c
    WHERE c.tenant_id=v_node.tenant_id AND c.node_id=p_node_id AND c.status='running'
      AND (c.lease_expires_at<=v_now OR c.max_runtime_at<=v_now)
    ORDER BY c.started_at
    LIMIT 20
    FOR UPDATE SKIP LOCKED
  LOOP
    UPDATE ops.commands SET status='expired',finished_at=v_now,claim_token=NULL,lease_expires_at=v_now
    WHERE id=v_expired.id;
    PERFORM gneuro_private.append_command_event(
      v_node.tenant_id,v_expired.id,p_node_id,'command_lease_expired',
      jsonb_build_object('fencing_token',v_expired.fencing_token)
    );
  END LOOP;

  IF EXISTS (
    SELECT 1 FROM ops.commands c
    WHERE c.tenant_id=v_node.tenant_id AND c.node_id=p_node_id
      AND c.status='running' AND c.lease_expires_at>v_now AND c.max_runtime_at>v_now
  ) THEN
    RETURN;
  END IF;

  SELECT c.*,cat.max_runtime_seconds INTO v_command
  FROM ops.commands c
  JOIN ops.command_catalog cat
    ON cat.tenant_id=c.tenant_id AND cat.command_key=c.command_key
       AND cat.catalog_version=c.catalog_version
  WHERE c.tenant_id=v_node.tenant_id AND c.node_id=p_node_id
    AND c.status='pending' AND cat.enabled
  ORDER BY c.created_at
  LIMIT 1
  FOR UPDATE OF c SKIP LOCKED;
  IF NOT FOUND THEN RETURN; END IF;

  v_token := gen_random_uuid();
  v_fencing := v_command.fencing_token+1;
  v_max_runtime := v_now+make_interval(secs=>v_command.max_runtime_seconds);
  v_lease := least(v_now+make_interval(secs=>p_lease_seconds),v_max_runtime);

  UPDATE ops.commands
     SET status='running',claim_token=v_token,fencing_token=v_fencing,
         lease_expires_at=v_lease,max_runtime_at=v_max_runtime,
         started_at=v_now,attempt=attempt+1
   WHERE id=v_command.id AND tenant_id=v_node.tenant_id;

  PERFORM gneuro_private.append_command_event(
    v_node.tenant_id,v_command.id,p_node_id,'command_claimed',
    jsonb_build_object('fencing_token',v_fencing,'lease_expires_at',v_lease,'max_runtime_at',v_max_runtime)
  );
  RETURN QUERY SELECT v_command.id,v_command.command_key,v_command.args,v_token,v_fencing,v_lease,v_max_runtime;
END;
$fn$;

CREATE OR REPLACE FUNCTION ops.heartbeat_command(
  p_command_id uuid,p_claim_token uuid,p_fencing_token bigint,p_lease_seconds integer
)
RETURNS timestamptz
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_expires timestamptz;
BEGIN
  IF p_lease_seconds NOT BETWEEN 10 AND 300 THEN
    RAISE EXCEPTION 'lease duration must be between 10 and 300 seconds' USING ERRCODE='22023';
  END IF;
  UPDATE ops.commands c
     SET lease_expires_at=least(clock_timestamp()+make_interval(secs=>p_lease_seconds),c.max_runtime_at)
   WHERE c.tenant_id=gneuro_private.api_current_tenant_id()
     AND c.id=p_command_id AND c.status='running'
     AND c.claim_token=p_claim_token AND c.fencing_token=p_fencing_token
     AND c.lease_expires_at>clock_timestamp() AND c.max_runtime_at>clock_timestamp()
     AND EXISTS (
       SELECT 1 FROM ops.nodes n WHERE n.tenant_id=c.tenant_id AND n.id=c.node_id
         AND n.enabled AND n.principal_id=gneuro_private.api_current_principal_id()
     )
  RETURNING c.lease_expires_at INTO v_expires;
  IF NOT FOUND THEN RAISE EXCEPTION 'command lease is missing, expired, revoked or stale' USING ERRCODE='55000'; END IF;
  RETURN v_expires;
END;
$fn$;

CREATE OR REPLACE FUNCTION ops.finish_command(
  p_command_id uuid,p_claim_token uuid,p_fencing_token bigint,p_status text,p_result jsonb,p_error_code text
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_command record;
BEGIN
  IF p_status NOT IN ('succeeded','failed') OR octet_length(coalesce(p_result,'{}')::text)>131072
     OR (p_error_code IS NOT NULL AND length(p_error_code)>128) THEN
    RAISE EXCEPTION 'invalid command result' USING ERRCODE='22023';
  END IF;
  SELECT c.* INTO v_command
  FROM ops.commands c
  WHERE c.tenant_id=gneuro_private.api_current_tenant_id()
    AND c.id=p_command_id AND c.status='running'
    AND c.claim_token=p_claim_token AND c.fencing_token=p_fencing_token
    AND c.lease_expires_at>clock_timestamp() AND c.max_runtime_at>clock_timestamp()
    AND EXISTS (
      SELECT 1 FROM ops.nodes n WHERE n.tenant_id=c.tenant_id AND n.id=c.node_id
        AND n.enabled AND n.principal_id=gneuro_private.api_current_principal_id()
    )
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'command execution lease is missing, expired, revoked or stale' USING ERRCODE='55000'; END IF;

  UPDATE ops.commands
     SET status=p_status,result=coalesce(p_result,'{}'),error_code=p_error_code,
         finished_at=clock_timestamp(),lease_expires_at=clock_timestamp(),claim_token=NULL
   WHERE id=p_command_id AND tenant_id=v_command.tenant_id;
  PERFORM gneuro_private.append_command_event(
    v_command.tenant_id,p_command_id,v_command.node_id,'command_'||p_status,
    jsonb_build_object('fencing_token',p_fencing_token,'error_code',p_error_code)
  );
END;
$fn$;

CREATE OR REPLACE FUNCTION ops.cancel_command(p_command_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_command record;
BEGIN
  SELECT c.* INTO v_command FROM ops.commands c
  WHERE c.tenant_id=gneuro_private.api_current_tenant_id() AND c.id=p_command_id
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'command not found' USING ERRCODE='P0002'; END IF;
  IF v_command.requested_by_principal_id<>gneuro_private.api_current_principal_id()
     AND NOT gneuro_private.api_has_tenant_role('admin') THEN
    RAISE EXCEPTION 'not authorized to cancel command' USING ERRCODE='42501';
  END IF;
  IF v_command.status NOT IN ('awaiting_confirmation','pending') THEN
    RAISE EXCEPTION 'only unclaimed commands can be cancelled' USING ERRCODE='55000';
  END IF;
  UPDATE ops.commands SET status='cancelled',finished_at=clock_timestamp()
  WHERE id=p_command_id AND tenant_id=v_command.tenant_id;
  PERFORM gneuro_private.append_command_event(
    v_command.tenant_id,p_command_id,v_command.node_id,'command_cancelled','{}'::jsonb
  );
END;
$fn$;

CREATE OR REPLACE FUNCTION ops.set_node_enabled(p_node_id uuid,p_enabled boolean)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_node record;
  v_command record;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may enable/disable nodes' USING ERRCODE='42501';
  END IF;
  IF p_enabled IS NULL THEN RAISE EXCEPTION 'enabled flag is required' USING ERRCODE='22023'; END IF;
  SELECT n.* INTO v_node FROM ops.nodes n
  WHERE n.tenant_id=gneuro_private.api_current_tenant_id() AND n.id=p_node_id
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'node not found' USING ERRCODE='P0002'; END IF;
  UPDATE ops.nodes SET enabled=p_enabled,status=CASE WHEN p_enabled THEN 'offline' ELSE 'disabled' END,
    updated_at=clock_timestamp() WHERE id=p_node_id AND tenant_id=v_node.tenant_id;

  IF NOT p_enabled THEN
    FOR v_command IN
      SELECT c.* FROM ops.commands c
      WHERE c.tenant_id=v_node.tenant_id AND c.node_id=p_node_id
        AND c.status IN ('awaiting_confirmation','pending','running')
      FOR UPDATE
    LOOP
      UPDATE ops.commands
         SET status=CASE WHEN v_command.status='running' THEN 'interrupted' ELSE 'cancelled' END,
             finished_at=clock_timestamp(),claim_token=NULL,lease_expires_at=clock_timestamp()
       WHERE id=v_command.id;
      PERFORM gneuro_private.append_command_event(
        v_node.tenant_id,v_command.id,p_node_id,
        CASE WHEN v_command.status='running' THEN 'command_interrupted_node_disabled' ELSE 'command_cancelled_node_disabled' END,
        jsonb_build_object('previous_status',v_command.status)
      );
    END LOOP;
  END IF;
END;
$fn$;

CREATE OR REPLACE FUNCTION ops.set_node_service_allowlist(
  p_node_id uuid,p_service_key text,p_enabled boolean
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_id uuid;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may change service allowlist' USING ERRCODE='42501';
  END IF;
  IF p_service_key IS NULL OR p_service_key !~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$' OR p_enabled IS NULL THEN
    RAISE EXCEPTION 'invalid service allowlist entry' USING ERRCODE='22023';
  END IF;
  INSERT INTO ops.node_service_allowlist (
    tenant_id,node_id,service_key,enabled,created_by_principal_id,updated_by_principal_id
  ) VALUES (
    gneuro_private.api_current_tenant_id(),p_node_id,p_service_key,p_enabled,
    gneuro_private.api_current_principal_id(),gneuro_private.api_current_principal_id()
  )
  ON CONFLICT (tenant_id,node_id,service_key) DO UPDATE
    SET enabled=EXCLUDED.enabled,updated_by_principal_id=gneuro_private.api_current_principal_id(),
        updated_at=clock_timestamp()
  RETURNING id INTO v_id;
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION ops.report_node_telemetry(p_metrics jsonb,p_sampled_at timestamptz)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_node record;
  v_health text;
BEGIN
  IF p_metrics IS NULL OR jsonb_typeof(p_metrics)<>'object'
     OR octet_length(p_metrics::text)>32768
     OR p_sampled_at IS NULL
     OR p_sampled_at<clock_timestamp()-interval '1 day'
     OR p_sampled_at>clock_timestamp()+interval '1 minute' THEN
    RAISE EXCEPTION 'invalid node telemetry payload' USING ERRCODE='22023';
  END IF;
  SELECT n.* INTO v_node FROM ops.nodes n
  WHERE n.tenant_id=gneuro_private.api_current_tenant_id()
    AND n.principal_id=gneuro_private.api_current_principal_id() AND n.enabled
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'enabled node principal required' USING ERRCODE='42501'; END IF;
  IF EXISTS (
    SELECT 1 FROM ops.node_live l WHERE l.tenant_id=v_node.tenant_id
      AND l.node_id=v_node.id AND l.received_at>clock_timestamp()-interval '1 second'
  ) THEN RAISE EXCEPTION 'node telemetry rate limit exceeded' USING ERRCODE='55P03'; END IF;
  IF EXISTS (
    SELECT 1 FROM ops.node_live l WHERE l.tenant_id=v_node.tenant_id
      AND l.node_id=v_node.id AND l.observed_at>=p_sampled_at
  ) THEN RAISE EXCEPTION 'stale or duplicate telemetry sample' USING ERRCODE='22023'; END IF;
  v_health := coalesce(p_metrics->>'health_state','unknown');
  IF v_health NOT IN ('healthy','degraded','unhealthy','unknown') THEN
    RAISE EXCEPTION 'invalid node health state' USING ERRCODE='22023';
  END IF;
  INSERT INTO ops.node_live (tenant_id,node_id,observed_at,received_at,health_state,metrics)
  VALUES (v_node.tenant_id,v_node.id,p_sampled_at,clock_timestamp(),v_health,p_metrics)
  ON CONFLICT (tenant_id,node_id) DO UPDATE
    SET observed_at=EXCLUDED.observed_at,received_at=EXCLUDED.received_at,
        health_state=EXCLUDED.health_state,metrics=EXCLUDED.metrics;
  INSERT INTO ops.node_metrics (tenant_id,node_id,reported_by_principal_id,sampled_at,metrics)
  VALUES (v_node.tenant_id,v_node.id,v_node.principal_id,p_sampled_at,p_metrics);
  UPDATE ops.nodes SET status='online',last_seen_at=clock_timestamp(),updated_at=clock_timestamp()
  WHERE id=v_node.id AND tenant_id=v_node.tenant_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION ops.report_service_status(p_services jsonb)
RETURNS integer
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_node record;
  v_item jsonb;
  v_key text;
  v_status text;
  v_count integer := 0;
  v_pid bigint;
  v_version text;
BEGIN
  IF p_services IS NULL OR jsonb_typeof(p_services)<>'array' OR jsonb_array_length(p_services)>50 THEN
    RAISE EXCEPTION 'service status must be an array of at most 50 entries' USING ERRCODE='22023';
  END IF;
  SELECT n.* INTO v_node FROM ops.nodes n
  WHERE n.tenant_id=gneuro_private.api_current_tenant_id()
    AND n.principal_id=gneuro_private.api_current_principal_id() AND n.enabled
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'enabled node principal required' USING ERRCODE='42501'; END IF;

  FOR v_item IN SELECT value FROM jsonb_array_elements(p_services)
  LOOP
    IF jsonb_typeof(v_item)<>'object' THEN RAISE EXCEPTION 'service status entry must be object' USING ERRCODE='22023'; END IF;
    v_key := v_item->>'service_key';
    v_status := v_item->>'status';
    v_pid := CASE WHEN v_item ? 'pid' AND v_item->>'pid' IS NOT NULL THEN (v_item->>'pid')::bigint ELSE NULL END;
    v_version := v_item->>'version';
    IF v_key IS NULL OR v_key !~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$'
       OR v_status NOT IN ('active','inactive','failed','unknown')
       OR (v_pid IS NOT NULL AND v_pid<=0)
       OR (v_version IS NOT NULL AND length(v_version)>128) THEN
      RAISE EXCEPTION 'invalid service status entry' USING ERRCODE='22023';
    END IF;
    IF NOT EXISTS (
      SELECT 1 FROM ops.node_service_allowlist a
      WHERE a.tenant_id=v_node.tenant_id AND a.node_id=v_node.id
        AND a.service_key=v_key AND a.enabled
    ) THEN RAISE EXCEPTION 'service is not allowlisted' USING ERRCODE='42501'; END IF;
    INSERT INTO ops.node_services (
      tenant_id,node_id,service_key,status,pid,version,reported_at,received_at
    ) VALUES (
      v_node.tenant_id,v_node.id,v_key,v_status,v_pid,v_version,clock_timestamp(),clock_timestamp()
    )
    ON CONFLICT (tenant_id,node_id,service_key) DO UPDATE
      SET status=EXCLUDED.status,pid=EXCLUDED.pid,version=EXCLUDED.version,
          reported_at=EXCLUDED.reported_at,received_at=EXCLUDED.received_at;
    v_count := v_count+1;
  END LOOP;
  RETURN v_count;
END;
$fn$;

CREATE OR REPLACE FUNCTION ops.record_node_outbox_receipt(
  p_receipt_key text,p_event_type text,p_payload_sha256 text
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_node record;
  v_id uuid;
  v_existing record;
BEGIN
  IF p_receipt_key IS NULL OR length(p_receipt_key) NOT BETWEEN 1 AND 200
     OR p_event_type IS NULL OR length(p_event_type) NOT BETWEEN 1 AND 100
     OR p_payload_sha256 IS NULL OR p_payload_sha256 !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid node outbox receipt' USING ERRCODE='22023';
  END IF;
  SELECT n.* INTO v_node FROM ops.nodes n
  WHERE n.tenant_id=gneuro_private.api_current_tenant_id()
    AND n.principal_id=gneuro_private.api_current_principal_id() AND n.enabled
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'enabled node principal required' USING ERRCODE='42501'; END IF;
  INSERT INTO ops.node_outbox_receipts (
    tenant_id,node_id,node_principal_id,receipt_key,event_type,payload_sha256
  ) VALUES (
    v_node.tenant_id,v_node.id,v_node.principal_id,p_receipt_key,p_event_type,p_payload_sha256
  )
  ON CONFLICT (tenant_id,node_id,receipt_key) DO NOTHING
  RETURNING id INTO v_id;
  IF FOUND THEN RETURN v_id; END IF;

  SELECT r.* INTO v_existing FROM ops.node_outbox_receipts r
  WHERE r.tenant_id=v_node.tenant_id AND r.node_id=v_node.id AND r.receipt_key=p_receipt_key;
  IF NOT FOUND OR v_existing.payload_sha256<>p_payload_sha256 OR v_existing.event_type<>p_event_type THEN
    RAISE EXCEPTION 'node outbox receipt key reused with different payload' USING ERRCODE='23505';
  END IF;
  RETURN v_existing.id;
END;
$fn$;

CREATE OR REPLACE FUNCTION ops.advance_node_sync_cursor(p_stream_key text,p_sequence bigint)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_node record; v_result bigint;
BEGIN
  IF p_stream_key IS NULL OR p_stream_key !~ '^[a-z0-9][a-z0-9._-]{0,63}$' OR p_sequence<0 THEN
    RAISE EXCEPTION 'invalid node sync cursor' USING ERRCODE='22023';
  END IF;
  SELECT n.* INTO v_node FROM ops.nodes n
  WHERE n.tenant_id=gneuro_private.api_current_tenant_id()
    AND n.principal_id=gneuro_private.api_current_principal_id() AND n.enabled
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'enabled node principal required' USING ERRCODE='42501'; END IF;
  INSERT INTO ops.node_sync_cursors (tenant_id,node_id,stream_key,last_sequence)
  VALUES (v_node.tenant_id,v_node.id,p_stream_key,p_sequence)
  ON CONFLICT (tenant_id,node_id,stream_key) DO UPDATE
    SET last_sequence=EXCLUDED.last_sequence,updated_at=clock_timestamp()
    WHERE EXCLUDED.last_sequence>=ops.node_sync_cursors.last_sequence
  RETURNING last_sequence INTO v_result;
  IF NOT FOUND THEN RAISE EXCEPTION 'sync cursor cannot move backwards' USING ERRCODE='55000'; END IF;
  RETURN v_result;
END;
$fn$;

CREATE TRIGGER ops_command_events_set_actor
BEFORE INSERT ON ops.command_events
FOR EACH ROW EXECUTE FUNCTION gneuro_private.set_ops_command_actor();
CREATE TRIGGER ops_command_events_immutable
BEFORE UPDATE OR DELETE ON ops.command_events
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

CREATE TRIGGER ops_command_confirmations_set_actor
BEFORE INSERT ON ops.command_confirmations
FOR EACH ROW EXECUTE FUNCTION gneuro_private.set_ops_confirmation_actor();
CREATE TRIGGER ops_command_confirmations_immutable
BEFORE UPDATE OR DELETE ON ops.command_confirmations
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

CREATE TRIGGER ops_node_metrics_set_actor
BEFORE INSERT ON ops.node_metrics
FOR EACH ROW EXECUTE FUNCTION gneuro_private.set_ops_node_metric_actor();
CREATE TRIGGER ops_node_metrics_immutable
BEFORE UPDATE OR DELETE ON ops.node_metrics
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

CREATE TRIGGER ops_node_outbox_set_node
BEFORE INSERT ON ops.node_outbox_receipts
FOR EACH ROW EXECUTE FUNCTION gneuro_private.set_ops_outbox_node();
CREATE TRIGGER ops_node_outbox_immutable
BEFORE UPDATE OR DELETE ON ops.node_outbox_receipts
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

ALTER TABLE ops.nodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.nodes FORCE ROW LEVEL SECURITY;
ALTER TABLE ops.node_live ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.node_live FORCE ROW LEVEL SECURITY;
ALTER TABLE ops.node_metrics ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.node_metrics FORCE ROW LEVEL SECURITY;
ALTER TABLE ops.node_service_allowlist ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.node_service_allowlist FORCE ROW LEVEL SECURITY;
ALTER TABLE ops.node_services ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.node_services FORCE ROW LEVEL SECURITY;
ALTER TABLE ops.command_catalog ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.command_catalog FORCE ROW LEVEL SECURITY;
ALTER TABLE ops.commands ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.commands FORCE ROW LEVEL SECURITY;
ALTER TABLE ops.command_confirmations ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.command_confirmations FORCE ROW LEVEL SECURITY;
ALTER TABLE ops.command_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.command_events FORCE ROW LEVEL SECURITY;
ALTER TABLE ops.deploy_releases ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.deploy_releases FORCE ROW LEVEL SECURITY;
ALTER TABLE ops.node_outbox_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.node_outbox_receipts FORCE ROW LEVEL SECURITY;
ALTER TABLE ops.node_sync_cursors ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.node_sync_cursors FORCE ROW LEVEL SECURITY;

CREATE POLICY ops_nodes_select ON ops.nodes
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('viewer') OR principal_id=gneuro_private.api_current_principal_id()));
CREATE POLICY ops_node_live_select ON ops.node_live
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('viewer') OR EXISTS (
      SELECT 1 FROM ops.nodes n WHERE n.tenant_id=node_live.tenant_id
        AND n.id=node_live.node_id AND n.principal_id=gneuro_private.api_current_principal_id()
    )));
CREATE POLICY ops_node_metrics_select ON ops.node_metrics
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('viewer') OR reported_by_principal_id=gneuro_private.api_current_principal_id()));
CREATE POLICY ops_node_allowlist_select ON ops.node_service_allowlist
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('admin') OR EXISTS (
      SELECT 1 FROM ops.nodes n WHERE n.tenant_id=node_service_allowlist.tenant_id
        AND n.id=node_service_allowlist.node_id AND n.principal_id=gneuro_private.api_current_principal_id()
    )));
CREATE POLICY ops_node_services_select ON ops.node_services
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('viewer') OR EXISTS (
      SELECT 1 FROM ops.nodes n WHERE n.tenant_id=node_services.tenant_id
        AND n.id=node_services.node_id AND n.principal_id=gneuro_private.api_current_principal_id()
    )));
CREATE POLICY ops_command_catalog_select ON ops.command_catalog
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('viewer')
      OR gneuro_private.api_has_scope('ops:command:read')
      OR gneuro_private.api_has_scope('ops:command:submit')));
CREATE POLICY ops_commands_select ON ops.commands
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (
      requested_by_principal_id=gneuro_private.api_current_principal_id()
      OR approved_by_principal_id=gneuro_private.api_current_principal_id()
      OR gneuro_private.api_has_tenant_role('admin')
      OR EXISTS (
        SELECT 1 FROM ops.nodes n WHERE n.tenant_id=ops.commands.tenant_id
          AND n.id=ops.commands.node_id AND n.principal_id=gneuro_private.api_current_principal_id()
      )
    ));
CREATE POLICY ops_command_confirmations_select ON ops.command_confirmations
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (
      confirmed_by_principal_id=gneuro_private.api_current_principal_id()
      OR gneuro_private.api_has_tenant_role('admin')
      OR EXISTS (
        SELECT 1 FROM ops.commands c WHERE c.tenant_id=ops.command_confirmations.tenant_id
          AND c.id=ops.command_confirmations.command_id
          AND c.requested_by_principal_id=gneuro_private.api_current_principal_id()
      )
    ));
CREATE POLICY ops_command_events_select ON ops.command_events
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (
      actor_principal_id=gneuro_private.api_current_principal_id()
      OR gneuro_private.api_has_tenant_role('admin')
      OR EXISTS (
        SELECT 1 FROM ops.commands c
        WHERE c.tenant_id=ops.command_events.tenant_id AND c.id=ops.command_events.command_id
          AND c.requested_by_principal_id=gneuro_private.api_current_principal_id()
      )
      OR EXISTS (
        SELECT 1 FROM ops.nodes n WHERE n.tenant_id=ops.command_events.tenant_id
          AND n.id=ops.command_events.node_id AND n.principal_id=gneuro_private.api_current_principal_id()
      )
    ));
CREATE POLICY ops_deploy_releases_select ON ops.deploy_releases
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id() AND gneuro_private.api_has_tenant_role('admin'));
CREATE POLICY ops_outbox_select ON ops.node_outbox_receipts
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (node_principal_id=gneuro_private.api_current_principal_id() OR gneuro_private.api_has_tenant_role('admin')));
CREATE POLICY ops_sync_cursors_select ON ops.node_sync_cursors
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (EXISTS (
      SELECT 1 FROM ops.nodes n WHERE n.tenant_id=node_sync_cursors.tenant_id
        AND n.id=node_sync_cursors.node_id AND n.principal_id=gneuro_private.api_current_principal_id()
    ) OR gneuro_private.api_has_tenant_role('admin')));

REVOKE ALL ON ALL TABLES IN SCHEMA ops FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA ops FROM PUBLIC,anon,authenticated,service_role;
GRANT SELECT ON ALL TABLES IN SCHEMA ops TO gpneuro_api;

REVOKE ALL ON FUNCTION gneuro_private.validate_command_args(jsonb,jsonb) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.append_command_event(uuid,uuid,uuid,text,jsonb) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.set_ops_command_actor() FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.set_ops_confirmation_actor() FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.set_ops_node_metric_actor() FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.set_ops_outbox_node() FROM PUBLIC,anon,authenticated,service_role;

REVOKE ALL ON FUNCTION ops.register_node(uuid,text,text,text,uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION ops.register_command(text,text,text,text,boolean,jsonb,integer) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION ops.submit_command(uuid,uuid,text,jsonb,text,uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION ops.confirm_command(uuid,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION ops.claim_next_command(uuid,integer) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION ops.heartbeat_command(uuid,uuid,bigint,integer) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION ops.finish_command(uuid,uuid,bigint,text,jsonb,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION ops.cancel_command(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION ops.set_node_enabled(uuid,boolean) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION ops.set_node_service_allowlist(uuid,text,boolean) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION ops.report_node_telemetry(jsonb,timestamptz) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION ops.report_service_status(jsonb) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION ops.record_node_outbox_receipt(text,text,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION ops.advance_node_sync_cursor(text,bigint) FROM PUBLIC,anon,authenticated,service_role;

GRANT EXECUTE ON FUNCTION ops.register_node(uuid,text,text,text,uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION ops.register_command(text,text,text,text,boolean,jsonb,integer) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION ops.submit_command(uuid,uuid,text,jsonb,text,uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION ops.confirm_command(uuid,text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION ops.claim_next_command(uuid,integer) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION ops.heartbeat_command(uuid,uuid,bigint,integer) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION ops.finish_command(uuid,uuid,bigint,text,jsonb,text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION ops.cancel_command(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION ops.set_node_enabled(uuid,boolean) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION ops.set_node_service_allowlist(uuid,text,boolean) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION ops.report_node_telemetry(jsonb,timestamptz) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION ops.report_service_status(jsonb) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION ops.record_node_outbox_receipt(text,text,text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION ops.advance_node_sync_cursor(text,bigint) TO gpneuro_api;

INSERT INTO ops.command_catalog (
  tenant_id,command_key,min_role,risk_level,confirmation_policy,enabled,args_schema,
  max_runtime_seconds,catalog_version,created_by_principal_id,updated_by_principal_id
)
SELECT t.id,'logs_tail','viewer','read','none',true,
  '{"type":"object","properties":{"service_key":{"type":"string","maxLength":64},"lines":{"type":"integer","minimum":1,"maximum":200}},"required":["service_key"],"additionalProperties":false}'::jsonb,
  60,1,rb.principal_id,rb.principal_id
FROM core.tenants t
JOIN identity.role_bindings rb ON rb.tenant_id=t.id AND rb.role_key='owner' AND rb.revoked_at IS NULL
WHERE t.tenant_key='gp-neuro'
ON CONFLICT (tenant_id,command_key) DO NOTHING;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA ops
  REVOKE ALL ON TABLES FROM PUBLIC,anon,authenticated,service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA ops
  REVOKE ALL ON SEQUENCES FROM PUBLIC,anon,authenticated,service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA ops
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC,anon,authenticated,service_role;
