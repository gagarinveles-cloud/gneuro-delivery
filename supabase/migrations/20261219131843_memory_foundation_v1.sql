-- GP-neuro provenance-aware memory foundation v1.
-- Single-company tenant; system-scope items require explicit grants.
-- No vector extension, legacy memory data or external corpus is migrated here.

CREATE SCHEMA memory AUTHORIZATION postgres;
REVOKE ALL ON SCHEMA memory FROM PUBLIC,anon,authenticated,service_role;
GRANT USAGE ON SCHEMA memory,gneuro_private TO gpneuro_api;

CREATE TABLE memory.memory_items (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES core.tenants(id) ON DELETE RESTRICT,
  project_id uuid,
  scope_type text NOT NULL CHECK (scope_type IN ('tenant','project','principal','system')),
  owner_principal_id uuid,
  item_key text NOT NULL CHECK (length(item_key) BETWEEN 1 AND 256),
  sensitivity text NOT NULL CHECK (sensitivity IN ('public','internal','confidential','restricted')),
  confidence numeric(4,3) NOT NULL DEFAULT 0.500 CHECK (confidence BETWEEN 0 AND 1),
  review_state text NOT NULL DEFAULT 'draft'
    CHECK (review_state IN ('draft','approved','rejected','needs_review','archived')),
  current_version_id uuid,
  created_by_principal_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  CHECK (
    (scope_type IN ('tenant','system') AND project_id IS NULL AND owner_principal_id IS NULL)
    OR (scope_type='project' AND project_id IS NOT NULL AND owner_principal_id IS NULL)
    OR (scope_type='principal' AND project_id IS NULL AND owner_principal_id IS NOT NULL)
  ),
  FOREIGN KEY (tenant_id,project_id)
    REFERENCES core.projects(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,owner_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,created_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX memory_items_tenant_key_uq
  ON memory.memory_items(tenant_id,item_key) WHERE scope_type='tenant';
CREATE UNIQUE INDEX memory_items_project_key_uq
  ON memory.memory_items(tenant_id,project_id,item_key) WHERE scope_type='project';
CREATE UNIQUE INDEX memory_items_principal_key_uq
  ON memory.memory_items(tenant_id,owner_principal_id,item_key) WHERE scope_type='principal';
CREATE UNIQUE INDEX memory_items_system_key_uq
  ON memory.memory_items(tenant_id,item_key) WHERE scope_type='system';
CREATE INDEX memory_items_project_fk_idx
  ON memory.memory_items(tenant_id,project_id) WHERE project_id IS NOT NULL;
CREATE INDEX memory_items_owner_fk_idx
  ON memory.memory_items(tenant_id,owner_principal_id) WHERE owner_principal_id IS NOT NULL;
CREATE INDEX memory_items_creator_fk_idx
  ON memory.memory_items(tenant_id,created_by_principal_id);

CREATE TABLE memory.memory_item_versions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  memory_item_id uuid NOT NULL,
  version integer NOT NULL CHECK (version > 0),
  content text NOT NULL CHECK (length(content) <= 1048576),
  content_format text NOT NULL CHECK (content_format IN ('plain_text','markdown','json')),
  source_refs jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(source_refs)='array' AND jsonb_array_length(source_refs)<=100),
  content_sha256 text NOT NULL,
  created_by_principal_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,memory_item_id,id),
  UNIQUE (memory_item_id,version),
  FOREIGN KEY (tenant_id,memory_item_id)
    REFERENCES memory.memory_items(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,created_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX memory_versions_item_fk_idx ON memory.memory_item_versions(tenant_id,memory_item_id);
CREATE INDEX memory_versions_creator_fk_idx ON memory.memory_item_versions(tenant_id,created_by_principal_id);

ALTER TABLE memory.memory_items
  ADD CONSTRAINT memory_items_current_version_fk
  FOREIGN KEY (tenant_id,id,current_version_id)
  REFERENCES memory.memory_item_versions(tenant_id,memory_item_id,id)
  DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE memory.memory_grants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  memory_item_id uuid NOT NULL,
  principal_id uuid NOT NULL,
  permission text NOT NULL CHECK (permission IN ('read','propose','update')),
  granted_by_principal_id uuid NOT NULL,
  expires_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (principal_id <> granted_by_principal_id),
  FOREIGN KEY (tenant_id,memory_item_id)
    REFERENCES memory.memory_items(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,granted_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX memory_grants_active_lookup_idx
  ON memory.memory_grants(tenant_id,memory_item_id,principal_id,permission,expires_at)
  WHERE revoked_at IS NULL;
CREATE INDEX memory_grants_principal_idx
  ON memory.memory_grants(tenant_id,principal_id) WHERE revoked_at IS NULL;
CREATE INDEX memory_grants_grantor_idx
  ON memory.memory_grants(tenant_id,granted_by_principal_id);

CREATE TABLE memory.memory_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  memory_item_id uuid,
  project_id uuid,
  scope_type text NOT NULL CHECK (scope_type IN ('tenant','project','principal','system')),
  owner_principal_id uuid,
  actor_principal_id uuid NOT NULL,
  event_type text NOT NULL,
  source_type text,
  source_id text,
  payload jsonb NOT NULL DEFAULT '{}',
  occurred_at timestamptz NOT NULL DEFAULT now(),
  recorded_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  CHECK (
    (scope_type IN ('tenant','system') AND project_id IS NULL AND owner_principal_id IS NULL)
    OR (scope_type='project' AND project_id IS NOT NULL AND owner_principal_id IS NULL)
    OR (scope_type='principal' AND project_id IS NULL AND owner_principal_id IS NOT NULL)
  ),
  FOREIGN KEY (tenant_id,memory_item_id)
    REFERENCES memory.memory_items(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,project_id)
    REFERENCES core.projects(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,owner_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,actor_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX memory_events_item_fk_idx ON memory.memory_events(tenant_id,memory_item_id)
  WHERE memory_item_id IS NOT NULL;
CREATE INDEX memory_events_project_fk_idx ON memory.memory_events(tenant_id,project_id)
  WHERE project_id IS NOT NULL;
CREATE INDEX memory_events_owner_fk_idx ON memory.memory_events(tenant_id,owner_principal_id)
  WHERE owner_principal_id IS NOT NULL;
CREATE INDEX memory_events_actor_fk_idx ON memory.memory_events(tenant_id,actor_principal_id);
CREATE INDEX memory_events_recorded_idx ON memory.memory_events(tenant_id,recorded_at DESC);

CREATE TABLE memory.memory_item_reviews (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  memory_item_id uuid NOT NULL,
  memory_version_id uuid NOT NULL,
  reviewer_principal_id uuid NOT NULL,
  decision text NOT NULL CHECK (decision IN ('approved','rejected','needs_review')),
  notes text,
  reviewed_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id,memory_item_id)
    REFERENCES memory.memory_items(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,memory_item_id,memory_version_id)
    REFERENCES memory.memory_item_versions(tenant_id,memory_item_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,reviewer_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX memory_reviews_item_fk_idx ON memory.memory_item_reviews(tenant_id,memory_item_id);
CREATE INDEX memory_reviews_version_fk_idx ON memory.memory_item_reviews(tenant_id,memory_item_id,memory_version_id);
CREATE INDEX memory_reviews_reviewer_fk_idx ON memory.memory_item_reviews(tenant_id,reviewer_principal_id);

CREATE TABLE memory.context_snapshots (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  project_id uuid,
  principal_id uuid NOT NULL,
  task_id uuid,
  snapshot jsonb NOT NULL,
  memory_version_refs jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(memory_version_refs)='array' AND jsonb_array_length(memory_version_refs)<=1000),
  policy_version text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  CHECK (task_id IS NULL OR project_id IS NOT NULL),
  FOREIGN KEY (tenant_id,project_id)
    REFERENCES core.projects(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,project_id,task_id)
    REFERENCES tasks.tasks(tenant_id,project_id,id) ON DELETE RESTRICT
);
CREATE INDEX context_snapshots_project_fk_idx ON memory.context_snapshots(tenant_id,project_id)
  WHERE project_id IS NOT NULL;
CREATE INDEX context_snapshots_principal_idx ON memory.context_snapshots(tenant_id,principal_id,created_at DESC);
CREATE INDEX context_snapshots_task_fk_idx ON memory.context_snapshots(tenant_id,project_id,task_id)
  WHERE task_id IS NOT NULL;

CREATE OR REPLACE FUNCTION gneuro_private.api_can_access_memory_item(p_item_id uuid,p_permission text)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_item record;
  v_scope_allowed boolean := false;
BEGIN
  IF p_permission NOT IN ('read','propose','update') THEN RETURN false; END IF;
  SELECT i.* INTO v_item
  FROM memory.memory_items i
  WHERE i.id=p_item_id AND i.tenant_id=gneuro_private.api_current_tenant_id();
  IF NOT FOUND THEN RETURN false; END IF;

  IF p_permission='read' THEN
    CASE v_item.scope_type
      WHEN 'tenant' THEN v_scope_allowed := gneuro_private.api_has_tenant_role('viewer');
      WHEN 'project' THEN v_scope_allowed := gneuro_private.api_can_access_project(v_item.project_id,'viewer');
      WHEN 'principal' THEN v_scope_allowed := v_item.owner_principal_id=gneuro_private.api_current_principal_id();
      WHEN 'system' THEN v_scope_allowed := v_item.created_by_principal_id=gneuro_private.api_current_principal_id();
    END CASE;
    IF v_item.sensitivity IN ('confidential','restricted') THEN
      v_scope_allowed := (
        v_item.created_by_principal_id=gneuro_private.api_current_principal_id()
        OR (v_item.scope_type='principal' AND v_item.owner_principal_id=gneuro_private.api_current_principal_id())
      );
    END IF;
  ELSIF p_permission='update' THEN
    CASE v_item.scope_type
      WHEN 'tenant' THEN v_scope_allowed := gneuro_private.api_has_tenant_role('admin');
      WHEN 'project' THEN v_scope_allowed := gneuro_private.api_can_access_project(v_item.project_id,'admin');
      WHEN 'principal' THEN v_scope_allowed := (
        v_item.owner_principal_id=gneuro_private.api_current_principal_id()
        AND (gneuro_private.api_has_scope('memory:write') OR gneuro_private.api_has_tenant_role('admin'))
      );
      WHEN 'system' THEN v_scope_allowed := gneuro_private.api_has_tenant_role('owner')
        AND gneuro_private.api_has_scope('memory:system:write');
    END CASE;
  ELSE
    CASE v_item.scope_type
      WHEN 'tenant' THEN v_scope_allowed := gneuro_private.api_has_tenant_role('admin');
      WHEN 'project' THEN v_scope_allowed := gneuro_private.api_can_access_project(v_item.project_id,'admin');
      WHEN 'principal' THEN v_scope_allowed := (
        v_item.owner_principal_id=gneuro_private.api_current_principal_id()
        AND (gneuro_private.api_has_scope('memory:write') OR gneuro_private.api_has_tenant_role('admin'))
      );
      WHEN 'system' THEN v_scope_allowed := gneuro_private.api_has_tenant_role('owner')
        AND gneuro_private.api_has_scope('memory:system:write');
    END CASE;
  END IF;
  IF v_scope_allowed THEN RETURN true; END IF;

  RETURN EXISTS (
    SELECT 1
    FROM memory.memory_grants g
    WHERE g.tenant_id=v_item.tenant_id
      AND g.memory_item_id=v_item.id
      AND g.principal_id=gneuro_private.api_current_principal_id()
      AND g.revoked_at IS NULL
      AND (g.expires_at IS NULL OR g.expires_at > statement_timestamp())
      AND CASE p_permission
        WHEN 'read' THEN g.permission IN ('read','propose','update')
        WHEN 'propose' THEN g.permission IN ('propose','update')
        WHEN 'update' THEN g.permission='update'
        ELSE false
      END
  );
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.set_memory_event_actor()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_actor uuid;
BEGIN
  v_actor := gneuro_private.api_current_principal_id();
  IF v_actor IS NULL THEN RAISE EXCEPTION 'missing principal context' USING ERRCODE='28000'; END IF;
  IF NEW.actor_principal_id IS NOT NULL AND NEW.actor_principal_id<>v_actor THEN
    RAISE EXCEPTION 'caller cannot choose memory event actor' USING ERRCODE='42501';
  END IF;
  IF NEW.tenant_id<>gneuro_private.api_current_tenant_id() THEN
    RAISE EXCEPTION 'memory event tenant mismatch' USING ERRCODE='42501';
  END IF;
  IF NEW.memory_item_id IS NOT NULL THEN
    IF NOT gneuro_private.api_can_access_memory_item(NEW.memory_item_id,'update')
       AND NOT gneuro_private.api_has_tenant_role('admin')
       AND NOT (
         NEW.scope_type='project'
         AND gneuro_private.api_can_access_project(NEW.project_id,'admin')
       )
       AND NOT (
         NEW.scope_type='system'
         AND gneuro_private.api_has_tenant_role('owner')
         AND (
           gneuro_private.api_has_scope('memory:system:write')
           OR gneuro_private.api_has_scope('memory:system:grant')
           OR gneuro_private.api_has_scope('memory:system:review')
         )
       ) THEN
      RAISE EXCEPTION 'principal cannot append event to this memory item' USING ERRCODE='42501';
    END IF;
    IF NOT EXISTS (
      SELECT 1 FROM memory.memory_items i
      WHERE i.id=NEW.memory_item_id AND i.tenant_id=NEW.tenant_id
        AND i.scope_type=NEW.scope_type
        AND i.project_id IS NOT DISTINCT FROM NEW.project_id
        AND i.owner_principal_id IS NOT DISTINCT FROM NEW.owner_principal_id
    ) THEN
      RAISE EXCEPTION 'memory event scope does not match item scope' USING ERRCODE='23514';
    END IF;
  ELSE
    IF NEW.scope_type='tenant' AND NOT gneuro_private.api_has_tenant_role('admin')
       AND NOT gneuro_private.api_has_scope('memory:event:write') THEN
      RAISE EXCEPTION 'missing memory event write permission' USING ERRCODE='42501';
    ELSIF NEW.scope_type='project'
       AND (
         NOT gneuro_private.api_can_access_project(NEW.project_id,'viewer')
         OR (
           NOT gneuro_private.api_can_access_project(NEW.project_id,'admin')
           AND NOT gneuro_private.api_has_scope('memory:event:write')
         )
       ) THEN
      RAISE EXCEPTION 'missing project memory event write permission' USING ERRCODE='42501';
    ELSIF NEW.scope_type='principal'
       AND (
         NEW.owner_principal_id<>v_actor
         OR (
           NOT gneuro_private.api_has_scope('memory:event:write')
           AND NOT gneuro_private.api_has_tenant_role('admin')
         )
       ) THEN
      RAISE EXCEPTION 'missing principal memory event write permission' USING ERRCODE='42501';
    ELSIF NEW.scope_type='system'
       AND NOT gneuro_private.api_has_scope('memory:system:write') THEN
      RAISE EXCEPTION 'missing system memory event write permission' USING ERRCODE='42501';
    END IF;
  END IF;
  NEW.actor_principal_id := v_actor;
  NEW.recorded_at := clock_timestamp();
  RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.set_context_snapshot_principal()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_principal uuid;
BEGIN
  v_principal := gneuro_private.api_current_principal_id();
  IF v_principal IS NULL THEN RAISE EXCEPTION 'missing principal context' USING ERRCODE='28000'; END IF;
  IF NEW.principal_id IS NOT NULL AND NEW.principal_id<>v_principal THEN
    RAISE EXCEPTION 'caller cannot choose context snapshot principal' USING ERRCODE='42501';
  END IF;
  IF NEW.tenant_id<>gneuro_private.api_current_tenant_id() THEN
    RAISE EXCEPTION 'context snapshot tenant mismatch' USING ERRCODE='42501';
  END IF;
  IF NEW.project_id IS NOT NULL AND NOT gneuro_private.api_can_access_project(NEW.project_id,'viewer') THEN
    RAISE EXCEPTION 'project is not accessible' USING ERRCODE='42501';
  END IF;
  IF NEW.task_id IS NOT NULL AND NOT gneuro_private.api_can_access_task(NEW.task_id,'viewer') THEN
    RAISE EXCEPTION 'task is not accessible' USING ERRCODE='42501';
  END IF;
  NEW.principal_id := v_principal;
  RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.protect_memory_grant_revocation()
RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = ''
AS $fn$
BEGIN
  IF TG_OP='DELETE' THEN
    RAISE EXCEPTION 'memory grants cannot be deleted; revoke them' USING ERRCODE='55000';
  END IF;
  IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL
     OR NEW.id IS DISTINCT FROM OLD.id
     OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
     OR NEW.memory_item_id IS DISTINCT FROM OLD.memory_item_id
     OR NEW.principal_id IS DISTINCT FROM OLD.principal_id
     OR NEW.permission IS DISTINCT FROM OLD.permission
     OR NEW.granted_by_principal_id IS DISTINCT FROM OLD.granted_by_principal_id
     OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'memory grant is immutable except for one-way revocation' USING ERRCODE='55000';
  END IF;
  RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION memory.create_memory_item(
  p_scope_type text,
  p_project_id uuid,
  p_owner_principal_id uuid,
  p_item_key text,
  p_sensitivity text,
  p_confidence numeric,
  p_content text,
  p_content_format text,
  p_source_refs jsonb
)
RETURNS TABLE(memory_item_id uuid,memory_version_id uuid)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_tenant uuid;
  v_actor uuid;
  v_item uuid;
  v_version uuid;
  v_allowed boolean := false;
BEGIN
  v_tenant := gneuro_private.api_current_tenant_id();
  v_actor := gneuro_private.api_current_principal_id();
  IF v_tenant IS NULL OR v_actor IS NULL THEN RAISE EXCEPTION 'missing tenant/principal context' USING ERRCODE='28000'; END IF;
  IF p_item_key IS NULL OR length(p_item_key) NOT BETWEEN 1 AND 256
     OR p_content IS NULL OR length(p_content)>1048576
     OR p_confidence IS NULL OR p_confidence NOT BETWEEN 0 AND 1
     OR p_sensitivity NOT IN ('public','internal','confidential','restricted')
     OR p_content_format NOT IN ('plain_text','markdown','json')
     OR (p_source_refs IS NOT NULL AND (jsonb_typeof(p_source_refs)<>'array' OR jsonb_array_length(p_source_refs)>100)) THEN
    RAISE EXCEPTION 'invalid memory item payload' USING ERRCODE='22023';
  END IF;
  IF p_content_format='json' THEN PERFORM p_content::jsonb; END IF;
  CASE p_scope_type
    WHEN 'tenant' THEN
      v_allowed := p_project_id IS NULL AND p_owner_principal_id IS NULL
        AND gneuro_private.api_has_tenant_role('admin');
    WHEN 'project' THEN
      v_allowed := p_project_id IS NOT NULL AND p_owner_principal_id IS NULL
        AND gneuro_private.api_can_access_project(p_project_id,'admin');
    WHEN 'principal' THEN
      v_allowed := p_project_id IS NULL AND p_owner_principal_id IS NOT NULL
        AND (
          (p_owner_principal_id=v_actor AND gneuro_private.api_has_scope('memory:write'))
          OR gneuro_private.api_has_tenant_role('admin')
        );
    WHEN 'system' THEN
      v_allowed := p_project_id IS NULL AND p_owner_principal_id IS NULL
        AND gneuro_private.api_has_tenant_role('owner')
        AND gneuro_private.api_has_scope('memory:system:write');
    ELSE
      v_allowed := false;
  END CASE;
  IF NOT v_allowed THEN RAISE EXCEPTION 'not authorized to create memory in requested scope' USING ERRCODE='42501'; END IF;

  INSERT INTO memory.memory_items (
    tenant_id,project_id,scope_type,owner_principal_id,item_key,sensitivity,confidence,
    review_state,created_by_principal_id
  ) VALUES (
    v_tenant,p_project_id,p_scope_type,p_owner_principal_id,p_item_key,p_sensitivity,p_confidence,
    'draft',v_actor
  ) RETURNING id INTO v_item;

  INSERT INTO memory.memory_item_versions (
    tenant_id,memory_item_id,version,content,content_format,source_refs,content_sha256,created_by_principal_id
  ) VALUES (
    v_tenant,v_item,1,p_content,p_content_format,coalesce(p_source_refs,'[]'),
    encode(extensions.digest(convert_to(p_content,'UTF8'),'sha256'),'hex'),v_actor
  ) RETURNING id INTO v_version;

  UPDATE memory.memory_items SET current_version_id=v_version,updated_at=clock_timestamp()
  WHERE id=v_item AND tenant_id=v_tenant;

  INSERT INTO memory.memory_events (
    tenant_id,memory_item_id,scope_type,project_id,owner_principal_id,actor_principal_id,event_type,payload
  ) VALUES (
    v_tenant,v_item,p_scope_type,p_project_id,p_owner_principal_id,v_actor,'memory_item_created',
    jsonb_build_object('item_key',p_item_key,'sensitivity',p_sensitivity,'version',1)
  );

  RETURN QUERY SELECT v_item,v_version;
END;
$fn$;

CREATE OR REPLACE FUNCTION memory.append_memory_version(
  p_memory_item_id uuid,
  p_content text,
  p_content_format text,
  p_source_refs jsonb,
  p_confidence numeric
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_item record;
  v_version_number integer;
  v_version_id uuid;
BEGIN
  IF p_content IS NULL OR length(p_content)>1048576
     OR p_content_format NOT IN ('plain_text','markdown','json')
     OR p_confidence IS NULL OR p_confidence NOT BETWEEN 0 AND 1
     OR (p_source_refs IS NOT NULL AND (jsonb_typeof(p_source_refs)<>'array' OR jsonb_array_length(p_source_refs)>100)) THEN
    RAISE EXCEPTION 'invalid memory version payload' USING ERRCODE='22023';
  END IF;
  IF p_content_format='json' THEN PERFORM p_content::jsonb; END IF;
  IF NOT gneuro_private.api_can_access_memory_item(p_memory_item_id,'update') THEN
    RAISE EXCEPTION 'memory item update access denied' USING ERRCODE='42501';
  END IF;
  SELECT i.* INTO v_item
  FROM memory.memory_items i
  WHERE i.id=p_memory_item_id
    AND i.tenant_id=gneuro_private.api_current_tenant_id()
  FOR UPDATE;
  IF NOT FOUND OR v_item.review_state='archived' THEN
    RAISE EXCEPTION 'memory item not found or archived' USING ERRCODE='P0002';
  END IF;
  SELECT coalesce(max(v.version),0)+1 INTO v_version_number
  FROM memory.memory_item_versions v
  WHERE v.tenant_id=v_item.tenant_id AND v.memory_item_id=v_item.id;
  INSERT INTO memory.memory_item_versions (
    tenant_id,memory_item_id,version,content,content_format,source_refs,content_sha256,created_by_principal_id
  ) VALUES (
    v_item.tenant_id,v_item.id,v_version_number,p_content,p_content_format,coalesce(p_source_refs,'[]'),
    encode(extensions.digest(convert_to(p_content,'UTF8'),'sha256'),'hex'),
    gneuro_private.api_current_principal_id()
  ) RETURNING id INTO v_version_id;
  UPDATE memory.memory_items
     SET current_version_id=v_version_id,confidence=p_confidence,review_state='draft',updated_at=clock_timestamp()
   WHERE id=v_item.id AND tenant_id=v_item.tenant_id;
  INSERT INTO memory.memory_events (
    tenant_id,memory_item_id,scope_type,project_id,owner_principal_id,actor_principal_id,event_type,payload
  ) VALUES (
    v_item.tenant_id,v_item.id,v_item.scope_type,v_item.project_id,v_item.owner_principal_id,
    gneuro_private.api_current_principal_id(),'memory_version_added',
    jsonb_build_object('version',v_version_number,'content_sha256',encode(extensions.digest(convert_to(p_content,'UTF8'),'sha256'),'hex'))
  );
  RETURN v_version_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION memory.grant_memory_access(
  p_memory_item_id uuid,
  p_target_principal_id uuid,
  p_permission text,
  p_expires_at timestamptz
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_item record;
  v_grant uuid;
  v_actor uuid;
  v_allowed boolean := false;
BEGIN
  v_actor := gneuro_private.api_current_principal_id();
  IF v_actor IS NULL OR p_target_principal_id IS NULL OR p_target_principal_id=v_actor
     OR p_permission NOT IN ('read','propose','update')
     OR (p_expires_at IS NOT NULL AND p_expires_at<=statement_timestamp()) THEN
    RAISE EXCEPTION 'invalid or self-directed memory grant' USING ERRCODE='22023';
  END IF;
  SELECT i.* INTO v_item
  FROM memory.memory_items i
  WHERE i.id=p_memory_item_id AND i.tenant_id=gneuro_private.api_current_tenant_id()
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'memory item not found' USING ERRCODE='P0002'; END IF;
  IF NOT EXISTS (
    SELECT 1 FROM identity.principals p
    WHERE p.id=p_target_principal_id AND p.tenant_id=v_item.tenant_id AND p.status='active'
  ) THEN RAISE EXCEPTION 'target principal is not active in this tenant' USING ERRCODE='23503'; END IF;
  IF EXISTS (
    SELECT 1 FROM memory.memory_grants g
    WHERE g.tenant_id=v_item.tenant_id
      AND g.memory_item_id=v_item.id
      AND g.principal_id=p_target_principal_id
      AND g.permission=p_permission
      AND g.revoked_at IS NULL
      AND (g.expires_at IS NULL OR g.expires_at>statement_timestamp())
  ) THEN
    RAISE EXCEPTION 'an active grant with this permission already exists' USING ERRCODE='23505';
  END IF;

  CASE v_item.scope_type
    WHEN 'tenant' THEN v_allowed := gneuro_private.api_has_tenant_role('admin');
    WHEN 'project' THEN v_allowed := gneuro_private.api_can_access_project(v_item.project_id,'admin');
    WHEN 'principal' THEN v_allowed := v_item.owner_principal_id=v_actor OR gneuro_private.api_has_tenant_role('admin');
    WHEN 'system' THEN v_allowed := gneuro_private.api_has_tenant_role('owner')
      AND gneuro_private.api_has_scope('memory:system:grant');
  END CASE;
  IF NOT v_allowed THEN RAISE EXCEPTION 'not authorized to grant memory access' USING ERRCODE='42501'; END IF;

  INSERT INTO memory.memory_grants (
    tenant_id,memory_item_id,principal_id,permission,granted_by_principal_id,expires_at
  ) VALUES (
    v_item.tenant_id,v_item.id,p_target_principal_id,p_permission,v_actor,p_expires_at
  ) RETURNING id INTO v_grant;

  INSERT INTO memory.memory_events (
    tenant_id,memory_item_id,scope_type,project_id,owner_principal_id,actor_principal_id,event_type,payload
  ) VALUES (
    v_item.tenant_id,v_item.id,v_item.scope_type,v_item.project_id,v_item.owner_principal_id,v_actor,
    'memory_access_granted',jsonb_build_object('target_principal_id',p_target_principal_id,'permission',p_permission)
  );
  RETURN v_grant;
END;
$fn$;

CREATE OR REPLACE FUNCTION memory.revoke_memory_access(p_grant_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_grant record;
BEGIN
  SELECT g.* INTO v_grant
  FROM memory.memory_grants g
  WHERE g.id=p_grant_id AND g.tenant_id=gneuro_private.api_current_tenant_id()
  FOR UPDATE;
  IF NOT FOUND OR v_grant.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'memory grant not found or already revoked' USING ERRCODE='P0002';
  END IF;
  IF v_grant.granted_by_principal_id<>gneuro_private.api_current_principal_id()
     AND NOT gneuro_private.api_has_tenant_role('admin') THEN
    RAISE EXCEPTION 'not authorized to revoke memory grant' USING ERRCODE='42501';
  END IF;
  UPDATE memory.memory_grants SET revoked_at=clock_timestamp() WHERE id=p_grant_id;
  INSERT INTO memory.memory_events (
    tenant_id,memory_item_id,scope_type,project_id,owner_principal_id,actor_principal_id,event_type,payload
  )
  SELECT i.tenant_id,i.id,i.scope_type,i.project_id,i.owner_principal_id,
         gneuro_private.api_current_principal_id(),'memory_access_revoked',
         jsonb_build_object('grant_id',p_grant_id)
  FROM memory.memory_items i WHERE i.id=v_grant.memory_item_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION memory.review_memory_item(
  p_memory_item_id uuid,
  p_memory_version_id uuid,
  p_decision text,
  p_notes text
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_item record;
  v_creator uuid;
BEGIN
  IF p_decision NOT IN ('approved','rejected','needs_review') THEN
    RAISE EXCEPTION 'invalid memory review decision' USING ERRCODE='22023';
  END IF;
  SELECT i.* INTO v_item
  FROM memory.memory_items i
  WHERE i.id=p_memory_item_id AND i.tenant_id=gneuro_private.api_current_tenant_id()
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'memory item not found' USING ERRCODE='P0002'; END IF;
  IF v_item.scope_type='system' THEN
    IF NOT gneuro_private.api_has_tenant_role('owner')
       OR NOT gneuro_private.api_has_scope('memory:system:review') THEN
      RAISE EXCEPTION 'system memory review requires owner and memory:system:review scope' USING ERRCODE='42501';
    END IF;
  ELSIF NOT (
    gneuro_private.api_has_tenant_role('admin')
    OR (v_item.project_id IS NOT NULL AND gneuro_private.api_can_access_project(v_item.project_id,'admin'))
  ) THEN
    RAISE EXCEPTION 'memory review requires project/tenant admin' USING ERRCODE='42501';
  END IF;
  SELECT v.created_by_principal_id INTO v_creator
  FROM memory.memory_item_versions v
  WHERE v.id=p_memory_version_id AND v.memory_item_id=p_memory_item_id AND v.tenant_id=v_item.tenant_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'memory version not found' USING ERRCODE='P0002'; END IF;
  IF p_memory_version_id IS DISTINCT FROM v_item.current_version_id THEN
    RAISE EXCEPTION 'only the current memory version can be reviewed' USING ERRCODE='55000';
  END IF;
  IF v_creator=gneuro_private.api_current_principal_id() THEN
    RAISE EXCEPTION 'memory author cannot review their own version' USING ERRCODE='42501';
  END IF;

  INSERT INTO memory.memory_item_reviews (
    tenant_id,memory_item_id,memory_version_id,reviewer_principal_id,decision,notes
  ) VALUES (
    v_item.tenant_id,v_item.id,p_memory_version_id,
    gneuro_private.api_current_principal_id(),p_decision,p_notes
  );
  UPDATE memory.memory_items SET review_state=p_decision,updated_at=clock_timestamp()
  WHERE id=v_item.id AND tenant_id=v_item.tenant_id;
  INSERT INTO memory.memory_events (
    tenant_id,memory_item_id,scope_type,project_id,owner_principal_id,actor_principal_id,event_type,payload
  ) VALUES (
    v_item.tenant_id,v_item.id,v_item.scope_type,v_item.project_id,v_item.owner_principal_id,
    gneuro_private.api_current_principal_id(),'memory_item_reviewed',
    jsonb_build_object('version_id',p_memory_version_id,'decision',p_decision)
  );
END;
$fn$;

CREATE OR REPLACE FUNCTION memory.create_context_snapshot(
  p_project_id uuid,
  p_task_id uuid,
  p_snapshot jsonb,
  p_memory_version_refs jsonb,
  p_policy_version text
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_id uuid;
  v_ref jsonb;
  v_item_id uuid;
  v_version_id uuid;
BEGIN
  IF p_snapshot IS NULL OR p_policy_version IS NULL OR length(p_policy_version)=0
     OR octet_length(p_snapshot::text)>2000000
     OR (p_memory_version_refs IS NOT NULL
       AND (jsonb_typeof(p_memory_version_refs)<>'array' OR jsonb_array_length(p_memory_version_refs)>1000)) THEN
    RAISE EXCEPTION 'snapshot or memory references are invalid/too large' USING ERRCODE='22023';
  END IF;
  FOR v_ref IN
    SELECT value FROM jsonb_array_elements(coalesce(p_memory_version_refs,'[]'::jsonb)) AS refs(value)
  LOOP
    IF jsonb_typeof(v_ref)<>'object'
       OR v_ref->>'memory_item_id' IS NULL
       OR v_ref->>'memory_version_id' IS NULL THEN
      RAISE EXCEPTION 'memory version reference must contain memory_item_id and memory_version_id' USING ERRCODE='22023';
    END IF;
    v_item_id := (v_ref->>'memory_item_id')::uuid;
    v_version_id := (v_ref->>'memory_version_id')::uuid;
    IF NOT gneuro_private.api_can_access_memory_item(v_item_id,'read')
       OR NOT EXISTS (
         SELECT 1 FROM memory.memory_item_versions v
         WHERE v.tenant_id=gneuro_private.api_current_tenant_id()
           AND v.memory_item_id=v_item_id AND v.id=v_version_id
       ) THEN
      RAISE EXCEPTION 'snapshot references inaccessible or nonexistent memory version' USING ERRCODE='42501';
    END IF;
  END LOOP;
  IF p_project_id IS NOT NULL AND NOT gneuro_private.api_can_access_project(p_project_id,'viewer') THEN
    RAISE EXCEPTION 'project is not accessible' USING ERRCODE='42501';
  END IF;
  IF p_task_id IS NOT NULL AND NOT gneuro_private.api_can_access_task(p_task_id,'viewer') THEN
    RAISE EXCEPTION 'task is not accessible' USING ERRCODE='42501';
  END IF;
  INSERT INTO memory.context_snapshots (
    tenant_id,project_id,principal_id,task_id,snapshot,memory_version_refs,policy_version
  ) VALUES (
    gneuro_private.api_current_tenant_id(),p_project_id,
    gneuro_private.api_current_principal_id(),p_task_id,p_snapshot,
    coalesce(p_memory_version_refs,'[]'),p_policy_version
  ) RETURNING id INTO v_id;
  RETURN v_id;
END;
$fn$;

CREATE TRIGGER memory_events_set_actor
BEFORE INSERT ON memory.memory_events
FOR EACH ROW EXECUTE FUNCTION gneuro_private.set_memory_event_actor();

CREATE TRIGGER memory_events_immutable
BEFORE UPDATE OR DELETE ON memory.memory_events
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

CREATE TRIGGER memory_versions_immutable
BEFORE UPDATE OR DELETE ON memory.memory_item_versions
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

CREATE TRIGGER memory_reviews_immutable
BEFORE UPDATE OR DELETE ON memory.memory_item_reviews
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

CREATE TRIGGER memory_snapshots_immutable
BEFORE UPDATE OR DELETE ON memory.context_snapshots
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

CREATE TRIGGER memory_grants_revoke_only
BEFORE UPDATE OR DELETE ON memory.memory_grants
FOR EACH ROW EXECUTE FUNCTION gneuro_private.protect_memory_grant_revocation();

CREATE TRIGGER memory_snapshots_set_principal
BEFORE INSERT ON memory.context_snapshots
FOR EACH ROW EXECUTE FUNCTION gneuro_private.set_context_snapshot_principal();

ALTER TABLE memory.memory_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_items FORCE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_item_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_item_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_grants FORCE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_events FORCE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_item_reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_item_reviews FORCE ROW LEVEL SECURITY;
ALTER TABLE memory.context_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.context_snapshots FORCE ROW LEVEL SECURITY;

CREATE POLICY memory_items_runtime_select ON memory.memory_items
  FOR SELECT TO gpneuro_api
  USING (gneuro_private.api_can_access_memory_item(id,'read'));

CREATE POLICY memory_versions_runtime_select ON memory.memory_item_versions
  FOR SELECT TO gpneuro_api
  USING (gneuro_private.api_can_access_memory_item(memory_item_id,'read'));

CREATE POLICY memory_grants_runtime_select ON memory.memory_grants
  FOR SELECT TO gpneuro_api
  USING (
    tenant_id=gneuro_private.api_current_tenant_id()
    AND (
      principal_id=gneuro_private.api_current_principal_id()
      OR gneuro_private.api_has_tenant_role('admin')
    )
  );

CREATE POLICY memory_events_runtime_select ON memory.memory_events
  FOR SELECT TO gpneuro_api
  USING (
    tenant_id=gneuro_private.api_current_tenant_id()
    AND (
      (memory_item_id IS NOT NULL AND gneuro_private.api_can_access_memory_item(memory_item_id,'read'))
      OR (memory_item_id IS NULL AND scope_type='tenant' AND gneuro_private.api_has_tenant_role('viewer'))
      OR (memory_item_id IS NULL AND scope_type='project' AND gneuro_private.api_can_access_project(project_id,'viewer'))
      OR (memory_item_id IS NULL AND scope_type='principal' AND owner_principal_id=gneuro_private.api_current_principal_id())
      OR (memory_item_id IS NULL AND scope_type='system' AND gneuro_private.api_has_scope('memory:system:read'))
    )
  );

CREATE POLICY memory_reviews_runtime_select ON memory.memory_item_reviews
  FOR SELECT TO gpneuro_api
  USING (
    tenant_id=gneuro_private.api_current_tenant_id()
    AND gneuro_private.api_can_access_memory_item(memory_item_id,'read')
  );

CREATE POLICY context_snapshots_runtime_select ON memory.context_snapshots
  FOR SELECT TO gpneuro_api
  USING (
    tenant_id=gneuro_private.api_current_tenant_id()
    AND (
      principal_id=gneuro_private.api_current_principal_id()
      OR gneuro_private.api_has_tenant_role('admin')
    )
    AND (task_id IS NULL OR gneuro_private.api_can_access_task(task_id,'viewer'))
  );

REVOKE ALL ON ALL TABLES IN SCHEMA memory FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA memory FROM PUBLIC,anon,authenticated,service_role;
GRANT SELECT ON memory.memory_items,memory.memory_item_versions,memory.memory_grants,
  memory.memory_events,memory.memory_item_reviews,memory.context_snapshots TO gpneuro_api;

REVOKE ALL ON FUNCTION gneuro_private.api_can_access_memory_item(uuid,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.set_memory_event_actor() FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.set_context_snapshot_principal() FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.protect_memory_grant_revocation() FROM PUBLIC,anon,authenticated,service_role;
GRANT EXECUTE ON FUNCTION gneuro_private.api_can_access_memory_item(uuid,text) TO gpneuro_api;

REVOKE ALL ON FUNCTION memory.create_memory_item(text,uuid,uuid,text,text,numeric,text,text,jsonb) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION memory.append_memory_version(uuid,text,text,jsonb,numeric) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION memory.grant_memory_access(uuid,uuid,text,timestamptz) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION memory.revoke_memory_access(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION memory.review_memory_item(uuid,uuid,text,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION memory.create_context_snapshot(uuid,uuid,jsonb,jsonb,text) FROM PUBLIC,anon,authenticated,service_role;

GRANT EXECUTE ON FUNCTION memory.create_memory_item(text,uuid,uuid,text,text,numeric,text,text,jsonb) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION memory.append_memory_version(uuid,text,text,jsonb,numeric) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION memory.grant_memory_access(uuid,uuid,text,timestamptz) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION memory.revoke_memory_access(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION memory.review_memory_item(uuid,uuid,text,text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION memory.create_context_snapshot(uuid,uuid,jsonb,jsonb,text) TO gpneuro_api;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA memory
  REVOKE ALL ON TABLES FROM PUBLIC,anon,authenticated,service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA memory
  REVOKE ALL ON SEQUENCES FROM PUBLIC,anon,authenticated,service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA memory
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC,anon,authenticated,service_role;
