-- GP-neuro identity foundation v1
-- Test project only. Additive migration; no legacy objects are dropped or renamed.
-- Runtime DB roles are created NOLOGIN. A password is provisioned out-of-band later.

DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gpneuro_api') THEN
    EXECUTE 'CREATE ROLE gpneuro_api NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gpneuro_api_login') THEN
    EXECUTE 'CREATE ROLE gpneuro_api_login NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOREPLICATION NOBYPASSRLS';
  END IF;
END
$roles$;

DO $role_check$
DECLARE
  api_role record;
  login_role record;
BEGIN
  SELECT rolcanlogin,rolsuper,rolcreatedb,rolcreaterole,rolinherit,rolreplication,rolbypassrls
    INTO api_role FROM pg_roles WHERE rolname='gpneuro_api';
  SELECT rolcanlogin,rolsuper,rolcreatedb,rolcreaterole,rolinherit,rolreplication,rolbypassrls
    INTO login_role FROM pg_roles WHERE rolname='gpneuro_api_login';
  IF api_role.rolcanlogin OR api_role.rolsuper OR api_role.rolcreatedb OR api_role.rolcreaterole
     OR api_role.rolinherit OR api_role.rolreplication OR api_role.rolbypassrls THEN
    RAISE EXCEPTION 'gpneuro_api role exists with unsafe attributes';
  END IF;
  IF login_role.rolcanlogin OR login_role.rolsuper OR login_role.rolcreatedb OR login_role.rolcreaterole
     OR NOT login_role.rolinherit OR login_role.rolreplication OR login_role.rolbypassrls THEN
    RAISE EXCEPTION 'gpneuro_api_login role exists with unsafe attributes';
  END IF;
END
$role_check$;
GRANT gpneuro_api TO gpneuro_api_login;

CREATE SCHEMA core AUTHORIZATION postgres;
CREATE SCHEMA identity AUTHORIZATION postgres;

REVOKE ALL ON SCHEMA core, identity FROM PUBLIC, anon, authenticated, service_role;
GRANT USAGE ON SCHEMA core, identity, gneuro_private TO gpneuro_api;

CREATE TABLE core.tenants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_key text NOT NULL UNIQUE,
  display_name text NOT NULL,
  status text NOT NULL CHECK (status IN ('active','suspended','archived')),
  is_system boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE core.projects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES core.tenants(id) ON DELETE RESTRICT,
  project_key text NOT NULL,
  name text NOT NULL,
  description text,
  status text NOT NULL CHECK (status IN ('active','paused','archived')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,project_key)
);

CREATE TABLE identity.principals (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES core.tenants(id) ON DELETE RESTRICT,
  principal_key text NOT NULL,
  principal_type text NOT NULL CHECK (principal_type IN ('human','agent','service','node')),
  display_name text NOT NULL,
  status text NOT NULL CHECK (status IN ('active','suspended','revoked')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,principal_key)
);

CREATE TABLE identity.user_accounts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  principal_id uuid NOT NULL,
  auth_user_id uuid NOT NULL UNIQUE REFERENCES auth.users(id) ON DELETE RESTRICT,
  email text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,principal_id),
  FOREIGN KEY (tenant_id,principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX user_accounts_email_lower_uq ON identity.user_accounts (lower(email));

CREATE TABLE identity.role_bindings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  principal_id uuid NOT NULL,
  project_id uuid,
  role_key text NOT NULL CHECK (role_key IN ('owner','admin','viewer')),
  granted_by_principal_id uuid,
  granted_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz,
  revoked_at timestamptz,
  grant_source text NOT NULL DEFAULT 'api' CHECK (grant_source IN ('api','legacy_import','system')),
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (role_key <> 'owner' OR expires_at IS NULL),
  CHECK (grant_source <> 'api' OR granted_by_principal_id IS NOT NULL),
  FOREIGN KEY (tenant_id,principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,granted_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,project_id)
    REFERENCES core.projects(tenant_id,id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX role_bindings_tenant_active_uq
  ON identity.role_bindings (tenant_id,principal_id,role_key)
  WHERE project_id IS NULL AND revoked_at IS NULL;
CREATE UNIQUE INDEX role_bindings_project_active_uq
  ON identity.role_bindings (tenant_id,project_id,principal_id,role_key)
  WHERE project_id IS NOT NULL AND revoked_at IS NULL;
CREATE INDEX role_bindings_lookup_idx
  ON identity.role_bindings (tenant_id,principal_id,project_id)
  WHERE revoked_at IS NULL;

CREATE TABLE identity.credentials (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  principal_id uuid NOT NULL,
  credential_kind text NOT NULL CHECK (credential_kind IN ('agent_bearer','node_bearer','service_bearer')),
  token_prefix text NOT NULL,
  token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash)=32),
  scopes text[] NOT NULL DEFAULT '{}',
  issued_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz,
  revoked_at timestamptz,
  last_used_at timestamptz,
  created_by_principal_id uuid,
  FOREIGN KEY (tenant_id,principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,created_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX credentials_principal_active_idx
  ON identity.credentials (tenant_id,principal_id)
  WHERE revoked_at IS NULL;

CREATE TABLE identity.capability_grants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  principal_id uuid NOT NULL,
  project_id uuid,
  capability_key text NOT NULL,
  effect text NOT NULL CHECK (effect IN ('allow','deny')),
  conditions jsonb NOT NULL DEFAULT '{}',
  granted_by_principal_id uuid NOT NULL,
  expires_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id,principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,granted_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,project_id)
    REFERENCES core.projects(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX capability_grants_lookup_idx
  ON identity.capability_grants (tenant_id,principal_id,project_id,capability_key)
  WHERE revoked_at IS NULL;

CREATE TABLE identity.legacy_source_map (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  source_environment text NOT NULL,
  source_schema text NOT NULL,
  source_table text NOT NULL,
  source_pk text NOT NULL,
  target_schema text NOT NULL,
  target_table text NOT NULL,
  target_id uuid NOT NULL,
  source_checksum text NOT NULL,
  migrated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (source_environment,source_schema,source_table,source_pk),
  UNIQUE (target_schema,target_table,target_id)
);

CREATE OR REPLACE FUNCTION gneuro_private.api_current_tenant_id()
RETURNS uuid
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $fn$
DECLARE v text;
BEGIN
  v := nullif(current_setting('app.tenant_id', true),'');
  IF v IS NULL THEN RETURN NULL; END IF;
  RETURN v::uuid;
EXCEPTION WHEN invalid_text_representation THEN
  RETURN NULL;
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.api_current_principal_id()
RETURNS uuid
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $fn$
DECLARE v text;
BEGIN
  v := nullif(current_setting('app.principal_id', true),'');
  IF v IS NULL THEN RETURN NULL; END IF;
  RETURN v::uuid;
EXCEPTION WHEN invalid_text_representation THEN
  RETURN NULL;
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.api_has_tenant_role(p_min_role text)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $fn$
  SELECT CASE
    WHEN p_min_role NOT IN ('viewer','admin','owner') THEN false
    ELSE EXISTS (
      SELECT 1
      FROM identity.role_bindings rb
      WHERE rb.tenant_id = gneuro_private.api_current_tenant_id()
        AND rb.principal_id = gneuro_private.api_current_principal_id()
        AND rb.project_id IS NULL
        AND rb.revoked_at IS NULL
        AND (rb.expires_at IS NULL OR rb.expires_at > statement_timestamp())
        AND CASE p_min_role
          WHEN 'viewer' THEN rb.role_key IN ('viewer','admin','owner')
          WHEN 'admin' THEN rb.role_key IN ('admin','owner')
          WHEN 'owner' THEN rb.role_key = 'owner'
          ELSE false
        END
    )
  END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.api_can_access_project(p_project_id uuid,p_min_role text)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $fn$
  SELECT CASE
    WHEN p_project_id IS NULL OR p_min_role NOT IN ('viewer','admin','owner') THEN false
    ELSE EXISTS (
      SELECT 1
      FROM core.projects pr
      WHERE pr.id = p_project_id
        AND pr.tenant_id = gneuro_private.api_current_tenant_id()
    )
    AND EXISTS (
      SELECT 1
      FROM identity.role_bindings rb
      WHERE rb.tenant_id = gneuro_private.api_current_tenant_id()
        AND rb.principal_id = gneuro_private.api_current_principal_id()
        AND (rb.project_id IS NULL OR rb.project_id = p_project_id)
        AND rb.revoked_at IS NULL
        AND (rb.expires_at IS NULL OR rb.expires_at > statement_timestamp())
        AND CASE p_min_role
          WHEN 'viewer' THEN rb.role_key IN ('viewer','admin','owner')
          WHEN 'admin' THEN rb.role_key IN ('admin','owner')
          WHEN 'owner' THEN rb.role_key = 'owner'
          ELSE false
        END
    )
  END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.resolve_human_principal(p_auth_user_id uuid,p_session_id uuid)
RETURNS TABLE(principal_id uuid,tenant_id uuid,principal_type text,status text)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $fn$
  SELECT p.id,p.tenant_id,p.principal_type,p.status
  FROM auth.users u
  JOIN auth.sessions s
    ON s.id = p_session_id
   AND s.user_id = u.id
  JOIN identity.user_accounts ua
    ON ua.auth_user_id = u.id
  JOIN identity.principals p
    ON p.id = ua.principal_id
   AND p.tenant_id = ua.tenant_id
  WHERE u.id = p_auth_user_id
    AND u.deleted_at IS NULL
    AND (u.banned_until IS NULL OR u.banned_until <= statement_timestamp())
    AND (s.not_after IS NULL OR s.not_after > statement_timestamp())
    AND p.status = 'active';
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.resolve_agent_credential(p_token_hash bytea)
RETURNS TABLE(principal_id uuid,tenant_id uuid,principal_type text,status text)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
BEGIN
  RETURN QUERY
  UPDATE identity.credentials c
     SET last_used_at = statement_timestamp()
    FROM identity.principals p
   WHERE c.token_hash = p_token_hash
     AND octet_length(p_token_hash) = 32
     AND c.revoked_at IS NULL
     AND (c.expires_at IS NULL OR c.expires_at > statement_timestamp())
     AND p.id = c.principal_id
     AND p.tenant_id = c.tenant_id
     AND p.status = 'active'
  RETURNING p.id,p.tenant_id,p.principal_type,p.status;
END;
$fn$;

ALTER TABLE core.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.tenants FORCE ROW LEVEL SECURITY;
ALTER TABLE core.projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.projects FORCE ROW LEVEL SECURITY;
ALTER TABLE identity.principals ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity.principals FORCE ROW LEVEL SECURITY;
ALTER TABLE identity.user_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity.user_accounts FORCE ROW LEVEL SECURITY;
ALTER TABLE identity.role_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity.role_bindings FORCE ROW LEVEL SECURITY;
ALTER TABLE identity.credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity.credentials FORCE ROW LEVEL SECURITY;
ALTER TABLE identity.capability_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity.capability_grants FORCE ROW LEVEL SECURITY;
ALTER TABLE identity.legacy_source_map ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity.legacy_source_map FORCE ROW LEVEL SECURITY;

CREATE POLICY tenants_runtime_select ON core.tenants
  FOR SELECT TO gpneuro_api
  USING (
    id = gneuro_private.api_current_tenant_id()
    AND gneuro_private.api_has_tenant_role('viewer')
  );

CREATE POLICY projects_runtime_select ON core.projects
  FOR SELECT TO gpneuro_api
  USING (
    tenant_id = gneuro_private.api_current_tenant_id()
    AND gneuro_private.api_can_access_project(id,'viewer')
  );

CREATE POLICY principals_runtime_select ON identity.principals
  FOR SELECT TO gpneuro_api
  USING (
    tenant_id = gneuro_private.api_current_tenant_id()
    AND (
      id = gneuro_private.api_current_principal_id()
      OR gneuro_private.api_has_tenant_role('admin')
    )
  );

CREATE POLICY user_accounts_runtime_select ON identity.user_accounts
  FOR SELECT TO gpneuro_api
  USING (
    tenant_id = gneuro_private.api_current_tenant_id()
    AND (
      principal_id = gneuro_private.api_current_principal_id()
      OR gneuro_private.api_has_tenant_role('admin')
    )
  );

CREATE POLICY role_bindings_runtime_select ON identity.role_bindings
  FOR SELECT TO gpneuro_api
  USING (
    tenant_id = gneuro_private.api_current_tenant_id()
    AND (
      principal_id = gneuro_private.api_current_principal_id()
      OR gneuro_private.api_has_tenant_role('admin')
    )
  );

CREATE POLICY capability_grants_runtime_select ON identity.capability_grants
  FOR SELECT TO gpneuro_api
  USING (
    tenant_id = gneuro_private.api_current_tenant_id()
    AND gneuro_private.api_has_tenant_role('admin')
  );

REVOKE ALL ON ALL TABLES IN SCHEMA core, identity FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA core, identity FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT ON core.tenants, core.projects,
  identity.principals, identity.user_accounts,
  identity.role_bindings, identity.capability_grants
TO gpneuro_api;

REVOKE ALL ON FUNCTION gneuro_private.api_current_tenant_id() FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION gneuro_private.api_current_principal_id() FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION gneuro_private.api_has_tenant_role(text) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION gneuro_private.api_can_access_project(uuid,text) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION gneuro_private.resolve_human_principal(uuid,uuid) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION gneuro_private.resolve_agent_credential(bytea) FROM PUBLIC, anon, authenticated, service_role;

GRANT EXECUTE ON FUNCTION gneuro_private.api_current_tenant_id() TO gpneuro_api;
GRANT EXECUTE ON FUNCTION gneuro_private.api_current_principal_id() TO gpneuro_api;
GRANT EXECUTE ON FUNCTION gneuro_private.api_has_tenant_role(text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION gneuro_private.api_can_access_project(uuid,text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION gneuro_private.resolve_human_principal(uuid,uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION gneuro_private.resolve_agent_credential(bytea) TO gpneuro_api;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA core, identity
  REVOKE ALL ON TABLES FROM PUBLIC, anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA core, identity
  REVOKE ALL ON SEQUENCES FROM PUBLIC, anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA core, identity
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC, anon, authenticated, service_role;

INSERT INTO core.tenants (tenant_key,display_name,status,is_system)
VALUES ('gp-neuro','GP-neuro','active',false)
ON CONFLICT (tenant_key) DO NOTHING;

INSERT INTO identity.principals (tenant_id,principal_key,principal_type,display_name,status)
SELECT t.id,'human:' || u.id::text,'human','Human ' || left(u.id::text,8),
       CASE WHEN u.deleted_at IS NOT NULL THEN 'revoked' ELSE 'active' END
FROM auth.users u
CROSS JOIN core.tenants t
WHERE t.tenant_key='gp-neuro'
ON CONFLICT (tenant_id,principal_key) DO NOTHING;

INSERT INTO identity.user_accounts (tenant_id,principal_id,auth_user_id,email)
SELECT p.tenant_id,p.id,u.id,u.email::text
FROM auth.users u
JOIN identity.principals p ON p.principal_key='human:' || u.id::text
JOIN core.tenants t ON t.id=p.tenant_id AND t.tenant_key='gp-neuro'
WHERE u.email IS NOT NULL AND btrim(u.email) <> ''
ON CONFLICT (auth_user_id) DO NOTHING;

WITH src AS (
  SELECT ur.user_id,ur.role::text AS role_key,ur.granted_by,ur.expires_at,ur.created_at,
         md5(to_jsonb(ur)::text) AS source_checksum,
         ua.tenant_id,ua.principal_id,
         grantor.principal_id AS grantor_principal_id
  FROM public.user_roles ur
  JOIN identity.user_accounts ua ON ua.auth_user_id=ur.user_id
  LEFT JOIN identity.user_accounts grantor ON grantor.auth_user_id=ur.granted_by
  WHERE NOT EXISTS (
    SELECT 1 FROM identity.legacy_source_map m
    WHERE m.source_environment='qwommrrrgtxfkduzhwde'
      AND m.source_schema='public'
      AND m.source_table='user_roles'
      AND m.source_pk=ur.user_id::text
  )
),
ins AS (
  INSERT INTO identity.role_bindings (
    tenant_id,principal_id,project_id,role_key,granted_by_principal_id,
    granted_at,expires_at,grant_source,created_at
  )
  SELECT tenant_id,principal_id,NULL,role_key,grantor_principal_id,
         created_at,expires_at,'legacy_import',created_at
  FROM src
  RETURNING id,principal_id
)
INSERT INTO identity.legacy_source_map (
  source_environment,source_schema,source_table,source_pk,
  target_schema,target_table,target_id,source_checksum
)
SELECT 'qwommrrrgtxfkduzhwde','public','user_roles',src.user_id::text,
       'identity','role_bindings',ins.id,src.source_checksum
FROM ins
JOIN src ON src.principal_id=ins.principal_id
ON CONFLICT (source_environment,source_schema,source_table,source_pk) DO NOTHING;

DO $verify$
DECLARE
  source_roles bigint;
  target_roles bigint;
  owners bigint;
  principals bigint;
  users bigint;
BEGIN
  SELECT count(*) INTO source_roles FROM public.user_roles;
  SELECT count(*) INTO target_roles
    FROM identity.legacy_source_map
   WHERE source_environment='qwommrrrgtxfkduzhwde'
     AND source_schema='public'
     AND source_table='user_roles';
  SELECT count(*) INTO owners
    FROM identity.role_bindings
   WHERE tenant_id=(SELECT id FROM core.tenants WHERE tenant_key='gp-neuro')
     AND role_key='owner' AND revoked_at IS NULL;
  SELECT count(*) INTO principals
    FROM identity.principals
   WHERE tenant_id=(SELECT id FROM core.tenants WHERE tenant_key='gp-neuro')
     AND principal_type='human';
  SELECT count(*) INTO users
    FROM identity.user_accounts
   WHERE tenant_id=(SELECT id FROM core.tenants WHERE tenant_key='gp-neuro');
  IF source_roles <> target_roles THEN
    RAISE EXCEPTION 'role backfill mismatch: source %, mapped %',source_roles,target_roles;
  END IF;
  IF owners <> 1 THEN
    RAISE EXCEPTION 'expected exactly one active owner, found %',owners;
  END IF;
  IF principals <> (SELECT count(*) FROM auth.users) OR users <> principals THEN
    RAISE EXCEPTION 'Auth principal/account backfill mismatch: Auth %, principals %, accounts %',
      (SELECT count(*) FROM auth.users),principals,users;
  END IF;
END;
$verify$;
