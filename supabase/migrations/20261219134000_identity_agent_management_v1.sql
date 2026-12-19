-- GP-neuro identity, machine credentials, capabilities and Persona lifecycle APIs v1.
-- No credentials are issued and no new principals are created by this migration.

CREATE UNIQUE INDEX identity_capability_grants_tenant_active_uq
  ON identity.capability_grants(tenant_id,principal_id,capability_key,effect)
  WHERE project_id IS NULL AND revoked_at IS NULL;
CREATE UNIQUE INDEX identity_capability_grants_project_active_uq
  ON identity.capability_grants(tenant_id,principal_id,project_id,capability_key,effect)
  WHERE project_id IS NOT NULL AND revoked_at IS NULL;
CREATE INDEX identity_credentials_expiry_idx
  ON identity.credentials(tenant_id,expires_at)
  WHERE revoked_at IS NULL AND expires_at IS NOT NULL;

CREATE OR REPLACE FUNCTION identity.create_machine_principal(
  p_principal_key text,p_principal_type text,p_display_name text
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_id uuid; v_existing_type text; v_status text;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may create machine principals' USING ERRCODE='42501';
  END IF;
  IF p_principal_key IS NULL OR p_principal_key !~ '^[a-z0-9][a-z0-9:._-]{0,95}
     OR p_display_name IS NULL OR length(p_display_name) NOT BETWEEN 1 AND 128 THEN
    RAISE EXCEPTION 'invalid machine principal definition' USING ERRCODE='22023';
  END IF;
  INSERT INTO identity.principals (tenant_id,principal_key,principal_type,display_name,status)
  VALUES (gneuro_private.api_current_tenant_id(),p_principal_key,p_principal_type,p_display_name,'active')
  ON CONFLICT (tenant_id,principal_key) DO NOTHING
  RETURNING id INTO v_id;
  IF NOT FOUND THEN
    SELECT id,principal_type,status INTO v_id,v_existing_type,v_status
    FROM identity.principals
    WHERE tenant_id=gneuro_private.api_current_tenant_id() AND principal_key=p_principal_key
    FOR UPDATE;
    IF v_existing_type<>p_principal_type OR v_status<>'active' THEN
      RAISE EXCEPTION 'principal key already exists with incompatible type or status' USING ERRCODE='23505';
    END IF;
    RETURN v_id;
  END IF;
  PERFORM audit.record_event(NULL,NULL,'principal.created','principal',v_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_key',p_principal_key,'principal_type',p_principal_type));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.issue_credential(
  p_principal_id uuid,p_credential_kind text,p_scopes text[],p_ttl_seconds integer
)
RETURNS TABLE(credential_id uuid,token text,token_prefix text,expires_at timestamptz)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_principal record;
  v_scopes text[];
  v_token text;
  v_id uuid;
  v_expires timestamptz;
  v_allowed text[] := ARRAY[
    'tasks:read','tasks:write','memory:read','memory:write','models:call',
    'ops:command:read','ops:command:submit','ops:command:execute',
    'ops:node:telemetry','ops:node:outbox','audit:write'
  ];
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may issue credentials' USING ERRCODE='42501';
  END IF;
  IF p_credential_kind IS NULL OR p_credential_kind NOT IN ('agent_bearer','node_bearer','service_bearer')
     OR p_scopes IS NULL OR cardinality(p_scopes) NOT BETWEEN 1 AND 20
     OR p_ttl_seconds IS NULL OR p_ttl_seconds NOT BETWEEN 60 AND 31536000 THEN
    RAISE EXCEPTION 'invalid credential request' USING ERRCODE='22023';
  END IF;
  SELECT p.* INTO v_principal FROM identity.principals p
  WHERE p.tenant_id=gneuro_private.api_current_tenant_id()
    AND p.id=p_principal_id AND p.status='active'
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'active machine principal not found' USING ERRCODE='P0002'; END IF;

  IF (p_credential_kind='agent_bearer' AND v_principal.principal_type<>'agent')
     OR (p_credential_kind='node_bearer' AND v_principal.principal_type<>'node')
     OR (p_credential_kind='service_bearer' AND v_principal.principal_type<>'service') THEN
    RAISE EXCEPTION 'credential kind does not match principal type' USING ERRCODE='22023';
  END IF;

  SELECT array_agg(s ORDER BY s) INTO v_scopes
  FROM (SELECT DISTINCT unnest(p_scopes) AS s) q;
  IF cardinality(v_scopes)<>cardinality(p_scopes)
     OR EXISTS (SELECT 1 FROM unnest(v_scopes) s WHERE s IS NULL OR NOT (s=ANY(v_allowed))) THEN
    RAISE EXCEPTION 'unknown or duplicate credential scope' USING ERRCODE='22023';
  END IF;
  IF p_credential_kind='node_bearer'
     AND EXISTS (SELECT 1 FROM unnest(v_scopes) s
       WHERE s NOT IN ('ops:command:read','ops:command:execute','ops:node:telemetry','ops:node:outbox')) THEN
    RAISE EXCEPTION 'node credential contains non-node scope' USING ERRCODE='22023';
  END IF;
  IF p_credential_kind='agent_bearer'
     AND EXISTS (SELECT 1 FROM unnest(v_scopes) s
       WHERE s IN ('ops:command:execute','ops:node:telemetry','ops:node:outbox')) THEN
    RAISE EXCEPTION 'agent credential contains node-only scope' USING ERRCODE='22023';
  END IF;
  IF p_credential_kind='service_bearer'
     AND EXISTS (SELECT 1 FROM unnest(v_scopes) s
       WHERE s IN ('ops:command:execute','ops:node:telemetry','ops:node:outbox')) THEN
    RAISE EXCEPTION 'service credential contains node-only scope' USING ERRCODE='22023';
  END IF;

  IF p_credential_kind='agent_bearer' AND NOT EXISTS (
    SELECT 1 FROM agents.agent_instances ai
    WHERE ai.tenant_id=v_principal.tenant_id AND ai.principal_id=v_principal.id
  ) THEN RAISE EXCEPTION 'agent instance must be provisioned before credential issue' USING ERRCODE='55000'; END IF;
  IF p_credential_kind='node_bearer' AND NOT EXISTS (
    SELECT 1 FROM ops.nodes n
    WHERE n.tenant_id=v_principal.tenant_id AND n.principal_id=v_principal.id AND n.enabled
  ) THEN RAISE EXCEPTION 'node must be registered and enabled before credential issue' USING ERRCODE='55000'; END IF;

  v_token := 'gpn_' ||
    lower(replace(gen_random_uuid()::text,'-','')) ||
    lower(replace(gen_random_uuid()::text,'-',''));
  v_expires := clock_timestamp()+make_interval(secs=>p_ttl_seconds);
  INSERT INTO identity.credentials (
    tenant_id,principal_id,credential_kind,token_prefix,token_hash,scopes,
    expires_at,created_by_principal_id
  ) VALUES (
    v_principal.tenant_id,v_principal.id,p_credential_kind,left(v_token,12),
    extensions.digest(convert_to(v_token,'UTF8'),'sha256'),v_scopes,
    v_expires,gneuro_private.api_current_principal_id()
  ) RETURNING id INTO v_id;

  PERFORM audit.record_event(NULL,NULL,'credential.issued','credential',v_id,'recorded',NULL,NULL,
    jsonb_build_object('credential_kind',p_credential_kind,'token_prefix',left(v_token,12),
      'scopes',to_jsonb(v_scopes),'expires_at',v_expires));
  RETURN QUERY SELECT v_id,v_token,left(v_token,12),v_expires;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.resolve_agent_credential(p_token text)
RETURNS TABLE(
  credential_id uuid,tenant_id uuid,principal_id uuid,principal_type text,
  display_name text,scopes text[],expires_at timestamptz
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_credential record; v_hash bytea;
BEGIN
  IF p_token IS NULL OR p_token !~ '^gpn_[0-9a-f]{64}$' THEN RETURN; END IF;
  v_hash := extensions.digest(convert_to(p_token,'UTF8'),'sha256');
  SELECT c.id AS credential_id,c.tenant_id,c.principal_id,c.scopes,c.expires_at,
         p.principal_type,p.display_name
  INTO v_credential
  FROM identity.credentials c
  JOIN identity.principals p
    ON p.tenant_id=c.tenant_id AND p.id=c.principal_id
  LEFT JOIN agents.agent_instances ai
    ON ai.tenant_id=p.tenant_id AND ai.principal_id=p.id
  LEFT JOIN ops.nodes n
    ON n.tenant_id=p.tenant_id AND n.principal_id=p.id
  WHERE c.token_hash=v_hash AND c.revoked_at IS NULL
    AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())
    AND p.status='active'
    AND (
      (c.credential_kind='agent_bearer' AND p.principal_type='agent' AND ai.status='active')
      OR (c.credential_kind='node_bearer' AND p.principal_type='node' AND n.enabled)
      OR (c.credential_kind='service_bearer' AND p.principal_type='service')
    )
  FOR UPDATE OF c;
  IF NOT FOUND THEN RETURN; END IF;
  UPDATE identity.credentials SET last_used_at=clock_timestamp()
  WHERE id=v_credential.credential_id;
  RETURN QUERY SELECT v_credential.credential_id,v_credential.tenant_id,
    v_credential.principal_id,v_credential.principal_type,
    v_credential.display_name,v_credential.scopes,v_credential.expires_at;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.revoke_credential(p_credential_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_credential record;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may revoke credentials' USING ERRCODE='42501';
  END IF;
  SELECT c.* INTO v_credential FROM identity.credentials c
  WHERE c.tenant_id=gneuro_private.api_current_tenant_id() AND c.id=p_credential_id
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'credential not found' USING ERRCODE='P0002'; END IF;
  IF v_credential.revoked_at IS NOT NULL THEN RETURN; END IF;
  UPDATE identity.credentials SET revoked_at=clock_timestamp() WHERE id=p_credential_id;
  PERFORM audit.record_event(NULL,NULL,'credential.revoked','credential',p_credential_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',v_credential.principal_id,'credential_kind',v_credential.credential_kind));
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.revoke_principal_credentials(p_principal_id uuid)
RETURNS integer
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_count integer;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may revoke principal credentials' USING ERRCODE='42501';
  END IF;
  UPDATE identity.credentials SET revoked_at=clock_timestamp()
  WHERE tenant_id=gneuro_private.api_current_tenant_id()
    AND principal_id=p_principal_id AND revoked_at IS NULL;
  GET DIAGNOSTICS v_count=ROW_COUNT;
  IF v_count>0 THEN
    PERFORM audit.record_event(NULL,NULL,'credential.principal_revoked','principal',p_principal_id,'recorded',NULL,NULL,
      jsonb_build_object('revoked_credentials',v_count));
  END IF;
  RETURN v_count;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.link_human_account(p_auth_user_id uuid,p_display_name text)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_email text; v_id uuid; v_existing uuid;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may link human accounts' USING ERRCODE='42501';
  END IF;
  IF p_auth_user_id IS NULL OR (p_display_name IS NOT NULL AND length(p_display_name)>128) THEN
    RAISE EXCEPTION 'invalid Auth account mapping' USING ERRCODE='22023';
  END IF;
  SELECT u.email,u.email_confirmed_at INTO v_email,v_email_confirmed
  FROM auth.users u WHERE u.id=p_auth_user_id;
  IF NOT FOUND OR v_email IS NULL OR length(v_email)>320 OR v_email_confirmed IS NULL THEN
    RAISE EXCEPTION 'Auth user with confirmed email not found' USING ERRCODE='P0002';
  END IF;
  SELECT ua.principal_id INTO v_existing FROM identity.user_accounts ua
  WHERE ua.auth_user_id=p_auth_user_id;
  IF FOUND THEN
    IF NOT EXISTS (
      SELECT 1 FROM identity.user_accounts ua
      WHERE ua.auth_user_id=p_auth_user_id AND ua.tenant_id=gneuro_private.api_current_tenant_id()
    ) THEN RAISE EXCEPTION 'Auth user is mapped to another tenant' USING ERRCODE='23505'; END IF;
    RETURN v_existing;
  END IF;
  INSERT INTO identity.principals (tenant_id,principal_key,principal_type,display_name,status)
  VALUES (
    gneuro_private.api_current_tenant_id(),'human:'||p_auth_user_id::text,
    'human',coalesce(nullif(p_display_name,''),v_email),'active'
  ) RETURNING id INTO v_id;
  INSERT INTO identity.user_accounts (tenant_id,principal_id,auth_user_id,email)
  VALUES (gneuro_private.api_current_tenant_id(),v_id,p_auth_user_id,v_email);
  PERFORM audit.record_event(NULL,NULL,'human_account.linked','principal',v_id,'recorded',NULL,NULL,
    jsonb_build_object('auth_user_id',p_auth_user_id));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.resolve_human_principal(p_auth_user_id uuid)
RETURNS TABLE(
  tenant_id uuid,principal_id uuid,email text,principal_status text,
  role_key text,project_id uuid,expires_at timestamptz
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $fn$
  SELECT ua.tenant_id,ua.principal_id,ua.email,p.status,
         rb.role_key,rb.project_id,rb.expires_at
  FROM identity.user_accounts ua
  JOIN identity.principals p
    ON p.tenant_id=ua.tenant_id AND p.id=ua.principal_id
  LEFT JOIN identity.role_bindings rb
    ON rb.tenant_id=ua.tenant_id AND rb.principal_id=ua.principal_id
   AND rb.revoked_at IS NULL
   AND (rb.expires_at IS NULL OR rb.expires_at>statement_timestamp())
  WHERE ua.auth_user_id=p_auth_user_id AND p.status='active';
$fn$;

CREATE OR REPLACE FUNCTION identity.grant_role(
  p_principal_id uuid,p_role_key text,p_project_id uuid,p_expires_at timestamptz
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_id uuid; v_existing_expiry timestamptz;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may grant roles' USING ERRCODE='42501';
  END IF;
  IF p_role_key IS NULL OR p_role_key NOT IN ('owner','admin','viewer')
     OR (p_role_key='owner' AND (p_project_id IS NOT NULL OR p_expires_at IS NOT NULL))
     OR (p_expires_at IS NOT NULL AND p_expires_at<=clock_timestamp()) THEN
    RAISE EXCEPTION 'invalid role binding scope or expiry' USING ERRCODE='22023';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM identity.principals p
    WHERE p.tenant_id=gneuro_private.api_current_tenant_id()
      AND p.id=p_principal_id AND p.status='active'
  ) THEN RAISE EXCEPTION 'active principal not found' USING ERRCODE='P0002'; END IF;
  IF p_project_id IS NOT NULL AND NOT gneuro_private.api_can_access_project(p_project_id,'admin') THEN
    RAISE EXCEPTION 'project not accessible' USING ERRCODE='42501';
  END IF;

  SELECT rb.id,rb.expires_at INTO v_id,v_existing_expiry
  FROM identity.role_bindings rb
  WHERE rb.tenant_id=gneuro_private.api_current_tenant_id()
    AND rb.principal_id=p_principal_id AND rb.role_key=p_role_key
    AND rb.project_id IS NOT DISTINCT FROM p_project_id AND rb.revoked_at IS NULL
  FOR UPDATE;
  IF FOUND THEN
    IF v_existing_expiry IS NOT NULL AND v_existing_expiry<=clock_timestamp() THEN
      UPDATE identity.role_bindings
      SET expires_at=p_expires_at,granted_by_principal_id=gneuro_private.api_current_principal_id(),
          granted_at=clock_timestamp(),grant_source='api'
      WHERE id=v_id;
    ELSE
      RETURN v_id;
    END IF;
  ELSE
    INSERT INTO identity.role_bindings (
      tenant_id,principal_id,project_id,role_key,granted_by_principal_id,expires_at,grant_source
    ) VALUES (
      gneuro_private.api_current_tenant_id(),p_principal_id,p_project_id,p_role_key,
      gneuro_private.api_current_principal_id(),p_expires_at,'api'
    ) RETURNING id INTO v_id;
  END IF;
  PERFORM audit.record_event(p_project_id,NULL,'role.granted','role_binding',v_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',p_principal_id,'role_key',p_role_key,'expires_at',p_expires_at));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.revoke_role(p_role_binding_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_binding record; v_owner_count integer;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may revoke roles' USING ERRCODE='42501';
  END IF;
  SELECT rb.* INTO v_binding FROM identity.role_bindings rb
  WHERE rb.tenant_id=gneuro_private.api_current_tenant_id() AND rb.id=p_role_binding_id
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'role binding not found' USING ERRCODE='P0002'; END IF;
  IF v_binding.revoked_at IS NOT NULL THEN RETURN; END IF;
  IF v_binding.role_key='owner' AND v_binding.project_id IS NULL THEN
    SELECT count(*) INTO v_owner_count FROM identity.role_bindings rb
    WHERE rb.tenant_id=v_binding.tenant_id AND rb.role_key='owner' AND rb.project_id IS NULL
      AND rb.revoked_at IS NULL AND (rb.expires_at IS NULL OR rb.expires_at>clock_timestamp());
    IF v_owner_count<=1 THEN RAISE EXCEPTION 'cannot revoke the last tenant owner' USING ERRCODE='55000'; END IF;
  END IF;
  UPDATE identity.role_bindings SET revoked_at=clock_timestamp() WHERE id=p_role_binding_id;
  PERFORM audit.record_event(v_binding.project_id,NULL,'role.revoked','role_binding',p_role_binding_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',v_binding.principal_id,'role_key',v_binding.role_key));
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.grant_capability(
  p_principal_id uuid,p_project_id uuid,p_capability_key text,p_effect text,
  p_conditions jsonb,p_expires_at timestamptz
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_id uuid; v_existing_expiry timestamptz;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may grant capabilities' USING ERRCODE='42501';
  END IF;
  IF p_capability_key IS NULL OR p_capability_key !~ '^[a-z0-9][a-z0-9:._-]{0,127}
     OR coalesce(p_conditions,'{}'::jsonb)<>'{}'::jsonb
     OR (p_expires_at IS NOT NULL AND p_expires_at<=clock_timestamp()) THEN
    RAISE EXCEPTION 'invalid capability grant; conditional grants are not enabled' USING ERRCODE='22023';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM identity.principals p
    WHERE p.tenant_id=gneuro_private.api_current_tenant_id()
      AND p.id=p_principal_id AND p.status='active'
  ) THEN RAISE EXCEPTION 'active principal not found' USING ERRCODE='P0002'; END IF;
  IF p_project_id IS NOT NULL AND NOT gneuro_private.api_can_access_project(p_project_id,'admin') THEN
    RAISE EXCEPTION 'project not accessible' USING ERRCODE='42501';
  END IF;
  SELECT cg.id,cg.expires_at INTO v_id,v_existing_expiry FROM identity.capability_grants cg
  WHERE cg.tenant_id=gneuro_private.api_current_tenant_id()
    AND cg.principal_id=p_principal_id AND cg.project_id IS NOT DISTINCT FROM p_project_id
    AND cg.capability_key=p_capability_key AND cg.effect=p_effect AND cg.revoked_at IS NULL
  FOR UPDATE;
  IF FOUND THEN
    IF v_existing_expiry IS NULL OR v_existing_expiry>clock_timestamp() THEN RETURN v_id; END IF;
    UPDATE identity.capability_grants SET revoked_at=clock_timestamp() WHERE id=v_id;
  END IF;
  INSERT INTO identity.capability_grants (
    tenant_id,principal_id,project_id,capability_key,effect,conditions,
    granted_by_principal_id,expires_at
  ) VALUES (
    gneuro_private.api_current_tenant_id(),p_principal_id,p_project_id,p_capability_key,
    p_effect,'{}',gneuro_private.api_current_principal_id(),p_expires_at
  ) RETURNING id INTO v_id;
  PERFORM audit.record_event(p_project_id,NULL,'capability.granted','capability_grant',v_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',p_principal_id,'capability_key',p_capability_key,'effect',p_effect,'expires_at',p_expires_at));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.revoke_capability(p_capability_grant_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_grant record;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may revoke capabilities' USING ERRCODE='42501';
  END IF;
  SELECT cg.* INTO v_grant FROM identity.capability_grants cg
  WHERE cg.tenant_id=gneuro_private.api_current_tenant_id() AND cg.id=p_capability_grant_id
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'capability grant not found' USING ERRCODE='P0002'; END IF;
  IF v_grant.revoked_at IS NOT NULL THEN RETURN; END IF;
  UPDATE identity.capability_grants SET revoked_at=clock_timestamp() WHERE id=p_capability_grant_id;
  PERFORM audit.record_event(v_grant.project_id,NULL,'capability.revoked','capability_grant',p_capability_grant_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',v_grant.principal_id,'capability_key',v_grant.capability_key,'effect',v_grant.effect));
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.has_capability(p_capability_key text,p_project_id uuid)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_tenant uuid; v_actor uuid;
BEGIN
  v_tenant := gneuro_private.api_current_tenant_id();
  v_actor := gneuro_private.api_current_principal_id();
  IF v_tenant IS NULL OR v_actor IS NULL OR p_capability_key IS NULL THEN RETURN false; END IF;
  IF NOT EXISTS (SELECT 1 FROM identity.principals p
    WHERE p.tenant_id=v_tenant AND p.id=v_actor AND p.status='active') THEN RETURN false; END IF;
  IF p_project_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM core.projects p WHERE p.tenant_id=v_tenant AND p.id=p_project_id
  ) THEN RETURN false; END IF;
  IF EXISTS (
    SELECT 1 FROM identity.capability_grants cg
    WHERE cg.tenant_id=v_tenant AND cg.principal_id=v_actor
      AND cg.capability_key=p_capability_key AND cg.effect='deny'
      AND cg.revoked_at IS NULL AND (cg.expires_at IS NULL OR cg.expires_at>statement_timestamp())
      AND (cg.project_id IS NULL OR cg.project_id=p_project_id)
  ) THEN RETURN false; END IF;
  RETURN EXISTS (
    SELECT 1 FROM identity.capability_grants cg
    WHERE cg.tenant_id=v_tenant AND cg.principal_id=v_actor
      AND cg.capability_key=p_capability_key AND cg.effect='allow'
      AND cg.revoked_at IS NULL AND (cg.expires_at IS NULL OR cg.expires_at>statement_timestamp())
      AND (cg.project_id IS NULL OR cg.project_id=p_project_id)
  );
END;
$fn$;

CREATE OR REPLACE FUNCTION agents.create_persona(p_persona_key text,p_name text,p_description text)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_id uuid;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may create Personas' USING ERRCODE='42501';
  END IF;
  IF p_persona_key IS NULL OR p_persona_key !~ '^[a-z0-9][a-z0-9._-]{0,63}$'
     OR p_name IS NULL OR length(p_name) NOT BETWEEN 1 AND 128
     OR (p_description IS NOT NULL AND length(p_description)>2000) THEN
    RAISE EXCEPTION 'invalid Persona definition' USING ERRCODE='22023';
  END IF;
  INSERT INTO agents.personas (tenant_id,persona_key,name,description,status)
  VALUES (gneuro_private.api_current_tenant_id(),p_persona_key,p_name,p_description,'active')
  RETURNING id INTO v_id;
  PERFORM audit.record_event(NULL,NULL,'persona.created','persona',v_id,'recorded',NULL,NULL,
    jsonb_build_object('persona_key',p_persona_key,'name',p_name));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION agents.create_persona_version(
  p_persona_id uuid,p_prompt_ref text,p_config jsonb
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_persona record; v_version integer; v_checksum text; v_id uuid;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may create Persona versions' USING ERRCODE='42501';
  END IF;
  IF p_prompt_ref IS NULL OR length(p_prompt_ref) NOT BETWEEN 1 AND 512
     OR p_config IS NULL OR jsonb_typeof(p_config)<>'object'
     OR octet_length(p_config::text)>65536
     OR p_config ?| ARRAY['api_key','token','secret','password','authorization'] THEN
    RAISE EXCEPTION 'invalid or sensitive Persona version config' USING ERRCODE='22023';
  END IF;
  SELECT p.* INTO v_persona FROM agents.personas p
  WHERE p.tenant_id=gneuro_private.api_current_tenant_id()
    AND p.id=p_persona_id AND p.status='active'
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'active Persona not found' USING ERRCODE='P0002'; END IF;
  SELECT coalesce(max(pv.version),0)+1 INTO v_version
  FROM agents.persona_versions pv
  WHERE pv.tenant_id=v_persona.tenant_id AND pv.persona_id=p_persona_id;
  v_checksum := encode(extensions.digest(convert_to(
    jsonb_build_object('prompt_ref',p_prompt_ref,'config',p_config)::text,'UTF8'
  ),'sha256'),'hex');
  INSERT INTO agents.persona_versions (
    tenant_id,persona_id,version,prompt_ref,config,checksum,approval_state
  ) VALUES (
    v_persona.tenant_id,p_persona_id,v_version,p_prompt_ref,p_config,v_checksum,'draft'
  ) RETURNING id INTO v_id;
  PERFORM audit.record_event(NULL,NULL,'persona.version_created','persona_version',v_id,'recorded',NULL,NULL,
    jsonb_build_object('persona_id',p_persona_id,'version',v_version,'checksum',v_checksum,'prompt_ref',p_prompt_ref));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION agents.approve_persona_version(p_persona_version_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_version record;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may approve Persona versions' USING ERRCODE='42501';
  END IF;
  SELECT pv.* INTO v_version
  FROM agents.persona_versions pv
  JOIN agents.personas p ON p.tenant_id=pv.tenant_id AND p.id=pv.persona_id
  WHERE pv.tenant_id=gneuro_private.api_current_tenant_id()
    AND pv.id=p_persona_version_id AND pv.approval_state='draft' AND p.status='active'
  FOR UPDATE OF pv;
  IF NOT FOUND THEN RAISE EXCEPTION 'draft Persona version not found' USING ERRCODE='P0002'; END IF;
  UPDATE agents.persona_versions
     SET approval_state='approved',
         approved_by_principal_id=gneuro_private.api_current_principal_id(),
         approved_at=clock_timestamp()
   WHERE id=p_persona_version_id AND tenant_id=v_version.tenant_id;
  PERFORM audit.record_event(NULL,NULL,'persona.version_approved','persona_version',p_persona_version_id,'approved',NULL,NULL,
    jsonb_build_object('persona_id',v_version.persona_id,'version',v_version.version,'checksum',v_version.checksum));
END;
$fn$;

CREATE OR REPLACE FUNCTION agents.create_agent_instance(
  p_principal_id uuid,p_persona_version_id uuid,p_runtime_kind text,p_project_id uuid
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_principal record; v_version record; v_id uuid;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may create Agent Instances' USING ERRCODE='42501';
  END IF;
  IF p_runtime_kind IS NULL OR p_runtime_kind NOT IN ('local','cloud','service','node') THEN
    RAISE EXCEPTION 'invalid Agent Instance runtime kind' USING ERRCODE='22023';
  END IF;
  SELECT p.* INTO v_principal FROM identity.principals p
  WHERE p.tenant_id=gneuro_private.api_current_tenant_id()
    AND p.id=p_principal_id AND p.status='active';
  IF NOT FOUND THEN RAISE EXCEPTION 'active principal not found' USING ERRCODE='P0002'; END IF;
  IF (p_runtime_kind IN ('local','cloud') AND v_principal.principal_type<>'agent')
     OR (p_runtime_kind='service' AND v_principal.principal_type<>'service')
     OR (p_runtime_kind='node' AND v_principal.principal_type<>'node') THEN
    RAISE EXCEPTION 'runtime kind does not match principal type' USING ERRCODE='22023';
  END IF;
  SELECT pv.* INTO v_version FROM agents.persona_versions pv
  JOIN agents.personas persona ON persona.tenant_id=pv.tenant_id AND persona.id=pv.persona_id
  WHERE pv.tenant_id=gneuro_private.api_current_tenant_id()
    AND pv.id=p_persona_version_id AND pv.approval_state='approved'
    AND persona.status='active';
  IF NOT FOUND THEN RAISE EXCEPTION 'approved Persona version required' USING ERRCODE='55000'; END IF;
  IF p_project_id IS NOT NULL AND NOT gneuro_private.api_can_access_project(p_project_id,'admin') THEN
    RAISE EXCEPTION 'project not accessible' USING ERRCODE='42501';
  END IF;
  INSERT INTO agents.agent_instances (
    tenant_id,principal_id,project_id,persona_version_id,runtime_kind,status
  ) VALUES (
    gneuro_private.api_current_tenant_id(),p_principal_id,p_project_id,p_persona_version_id,p_runtime_kind,'provisioning'
  ) RETURNING id INTO v_id;
  PERFORM audit.record_event(p_project_id,NULL,'agent_instance.created','agent_instance',v_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',p_principal_id,'persona_version_id',p_persona_version_id,'runtime_kind',p_runtime_kind));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION agents.set_agent_instance_status(p_agent_instance_id uuid,p_status text)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_instance record;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may change Agent Instance status' USING ERRCODE='42501';
  END IF;
  IF p_status IS NULL OR p_status NOT IN ('provisioning','active','paused','revoked') THEN
    RAISE EXCEPTION 'invalid Agent Instance status' USING ERRCODE='22023';
  END IF;
  SELECT ai.* INTO v_instance FROM agents.agent_instances ai
  WHERE ai.tenant_id=gneuro_private.api_current_tenant_id() AND ai.id=p_agent_instance_id
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Agent Instance not found' USING ERRCODE='P0002'; END IF;
  IF v_instance.status='revoked' AND p_status<>'revoked' THEN
    RAISE EXCEPTION 'revoked Agent Instance is terminal' USING ERRCODE='55000';
  END IF;
  IF v_instance.status=p_status THEN RETURN; END IF;
  UPDATE agents.agent_instances SET status=p_status WHERE id=p_agent_instance_id;
  IF p_status='revoked' THEN
    UPDATE identity.principals SET status='revoked',updated_at=clock_timestamp()
    WHERE tenant_id=v_instance.tenant_id AND id=v_instance.principal_id;
    PERFORM identity.revoke_principal_credentials(v_instance.principal_id);
  END IF;
  PERFORM audit.record_event(v_instance.project_id,NULL,'agent_instance.status_changed','agent_instance',
    p_agent_instance_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',v_instance.principal_id,'old_status',v_instance.status,'new_status',p_status));
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.protect_persona_version()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
BEGIN
  IF TG_OP='DELETE' THEN
    RAISE EXCEPTION 'Persona versions are immutable and cannot be deleted' USING ERRCODE='55000';
  END IF;
  IF OLD.approval_state='draft'
     AND NEW.approval_state='approved'
     AND NEW.id=OLD.id
     AND NEW.tenant_id=OLD.tenant_id
     AND NEW.persona_id=OLD.persona_id
     AND NEW.version=OLD.version
     AND NEW.prompt_ref=OLD.prompt_ref
     AND NEW.config=OLD.config
     AND NEW.checksum=OLD.checksum
     AND NEW.created_at=OLD.created_at
     AND NEW.approved_by_principal_id=gneuro_private.api_current_principal_id()
     AND NEW.approved_at IS NOT NULL THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'Persona version content is immutable; create a new version' USING ERRCODE='55000';
END;
$fn$;

CREATE TRIGGER persona_versions_immutable
BEFORE UPDATE OR DELETE ON agents.persona_versions
FOR EACH ROW EXECUTE FUNCTION gneuro_private.protect_persona_version();

REVOKE ALL ON FUNCTION identity.create_machine_principal(text,text,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.issue_credential(uuid,text,text[],integer) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.resolve_agent_credential(text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.revoke_credential(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.revoke_principal_credentials(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.link_human_account(uuid,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.resolve_human_principal(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.grant_role(uuid,text,uuid,timestamptz) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.revoke_role(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.grant_capability(uuid,uuid,text,text,jsonb,timestamptz) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.revoke_capability(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.has_capability(text,uuid) FROM PUBLIC,anon,authenticated,service_role;

REVOKE ALL ON FUNCTION agents.create_persona(text,text,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION agents.create_persona_version(uuid,text,jsonb) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION agents.approve_persona_version(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION agents.create_agent_instance(uuid,uuid,text,uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION agents.set_agent_instance_status(uuid,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.protect_persona_version() FROM PUBLIC,anon,authenticated,service_role;

GRANT EXECUTE ON FUNCTION identity.create_machine_principal(text,text,text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.issue_credential(uuid,text,text[],integer) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.resolve_agent_credential(text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.revoke_credential(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.revoke_principal_credentials(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.link_human_account(uuid,text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.resolve_human_principal(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.grant_role(uuid,text,uuid,timestamptz) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.revoke_role(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.grant_capability(uuid,uuid,text,text,jsonb,timestamptz) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.revoke_capability(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.has_capability(text,uuid) TO gpneuro_api;

GRANT EXECUTE ON FUNCTION agents.create_persona(text,text,text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION agents.create_persona_version(uuid,text,jsonb) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION agents.approve_persona_version(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION agents.create_agent_instance(uuid,uuid,text,uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION agents.set_agent_instance_status(uuid,text) TO gpneuro_api;

     OR p_principal_type IS NULL OR p_principal_type NOT IN ('agent','service','node')
     OR p_display_name IS NULL OR length(p_display_name) NOT BETWEEN 1 AND 128 THEN
    RAISE EXCEPTION 'invalid machine principal definition' USING ERRCODE='22023';
  END IF;
  INSERT INTO identity.principals (tenant_id,principal_key,principal_type,display_name,status)
  VALUES (gneuro_private.api_current_tenant_id(),p_principal_key,p_principal_type,p_display_name,'active')
  ON CONFLICT (tenant_id,principal_key) DO NOTHING
  RETURNING id INTO v_id;
  IF NOT FOUND THEN
    SELECT id,principal_type,status INTO v_id,v_existing_type,v_status
    FROM identity.principals
    WHERE tenant_id=gneuro_private.api_current_tenant_id() AND principal_key=p_principal_key
    FOR UPDATE;
    IF v_existing_type<>p_principal_type OR v_status<>'active' THEN
      RAISE EXCEPTION 'principal key already exists with incompatible type or status' USING ERRCODE='23505';
    END IF;
    RETURN v_id;
  END IF;
  PERFORM audit.record_event(NULL,NULL,'principal.created','principal',v_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_key',p_principal_key,'principal_type',p_principal_type));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.issue_credential(
  p_principal_id uuid,p_credential_kind text,p_scopes text[],p_ttl_seconds integer
)
RETURNS TABLE(credential_id uuid,token text,token_prefix text,expires_at timestamptz)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_principal record;
  v_scopes text[];
  v_token text;
  v_id uuid;
  v_expires timestamptz;
  v_allowed text[] := ARRAY[
    'tasks:read','tasks:write','memory:read','memory:write','models:call',
    'ops:command:read','ops:command:submit','ops:command:execute',
    'ops:node:telemetry','ops:node:outbox','audit:write'
  ];
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may issue credentials' USING ERRCODE='42501';
  END IF;
  IF p_credential_kind NOT IN ('agent_bearer','node_bearer','service_bearer')
     OR p_scopes IS NULL OR cardinality(p_scopes) NOT BETWEEN 1 AND 20
     OR p_ttl_seconds NOT BETWEEN 60 AND 31536000 THEN
    RAISE EXCEPTION 'invalid credential request' USING ERRCODE='22023';
  END IF;
  SELECT p.* INTO v_principal FROM identity.principals p
  WHERE p.tenant_id=gneuro_private.api_current_tenant_id()
    AND p.id=p_principal_id AND p.status='active'
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'active machine principal not found' USING ERRCODE='P0002'; END IF;

  IF (p_credential_kind='agent_bearer' AND v_principal.principal_type<>'agent')
     OR (p_credential_kind='node_bearer' AND v_principal.principal_type<>'node')
     OR (p_credential_kind='service_bearer' AND v_principal.principal_type<>'service') THEN
    RAISE EXCEPTION 'credential kind does not match principal type' USING ERRCODE='22023';
  END IF;

  SELECT array_agg(s ORDER BY s) INTO v_scopes
  FROM (SELECT DISTINCT unnest(p_scopes) AS s) q;
  IF cardinality(v_scopes)<>cardinality(p_scopes)
     OR EXISTS (SELECT 1 FROM unnest(v_scopes) s WHERE s IS NULL OR NOT (s=ANY(v_allowed))) THEN
    RAISE EXCEPTION 'unknown or duplicate credential scope' USING ERRCODE='22023';
  END IF;
  IF p_credential_kind='node_bearer'
     AND EXISTS (SELECT 1 FROM unnest(v_scopes) s
       WHERE s NOT IN ('ops:command:read','ops:command:execute','ops:node:telemetry','ops:node:outbox')) THEN
    RAISE EXCEPTION 'node credential contains non-node scope' USING ERRCODE='22023';
  END IF;
  IF p_credential_kind='agent_bearer'
     AND EXISTS (SELECT 1 FROM unnest(v_scopes) s
       WHERE s IN ('ops:command:execute','ops:node:telemetry','ops:node:outbox')) THEN
    RAISE EXCEPTION 'agent credential contains node-only scope' USING ERRCODE='22023';
  END IF;
  IF p_credential_kind='service_bearer'
     AND EXISTS (SELECT 1 FROM unnest(v_scopes) s
       WHERE s IN ('ops:command:execute','ops:node:telemetry','ops:node:outbox')) THEN
    RAISE EXCEPTION 'service credential contains node-only scope' USING ERRCODE='22023';
  END IF;

  IF p_credential_kind='agent_bearer' AND NOT EXISTS (
    SELECT 1 FROM agents.agent_instances ai
    WHERE ai.tenant_id=v_principal.tenant_id AND ai.principal_id=v_principal.id
  ) THEN RAISE EXCEPTION 'agent instance must be provisioned before credential issue' USING ERRCODE='55000'; END IF;
  IF p_credential_kind='node_bearer' AND NOT EXISTS (
    SELECT 1 FROM ops.nodes n
    WHERE n.tenant_id=v_principal.tenant_id AND n.principal_id=v_principal.id AND n.enabled
  ) THEN RAISE EXCEPTION 'node must be registered and enabled before credential issue' USING ERRCODE='55000'; END IF;

  v_token := 'gpn_' ||
    lower(replace(gen_random_uuid()::text,'-','')) ||
    lower(replace(gen_random_uuid()::text,'-',''));
  v_expires := clock_timestamp()+make_interval(secs=>p_ttl_seconds);
  INSERT INTO identity.credentials (
    tenant_id,principal_id,credential_kind,token_prefix,token_hash,scopes,
    expires_at,created_by_principal_id
  ) VALUES (
    v_principal.tenant_id,v_principal.id,p_credential_kind,left(v_token,12),
    extensions.digest(convert_to(v_token,'UTF8'),'sha256'),v_scopes,
    v_expires,gneuro_private.api_current_principal_id()
  ) RETURNING id INTO v_id;

  PERFORM audit.record_event(NULL,NULL,'credential.issued','credential',v_id,'recorded',NULL,NULL,
    jsonb_build_object('credential_kind',p_credential_kind,'token_prefix',left(v_token,12),
      'scopes',to_jsonb(v_scopes),'expires_at',v_expires));
  RETURN QUERY SELECT v_id,v_token,left(v_token,12),v_expires;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.resolve_agent_credential(p_token text)
RETURNS TABLE(
  credential_id uuid,tenant_id uuid,principal_id uuid,principal_type text,
  display_name text,scopes text[],expires_at timestamptz
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_credential record; v_hash bytea;
BEGIN
  IF p_token IS NULL OR p_token !~ '^gpn_[0-9a-f]{64}$' THEN RETURN; END IF;
  v_hash := extensions.digest(convert_to(p_token,'UTF8'),'sha256');
  SELECT c.id AS credential_id,c.tenant_id,c.principal_id,c.scopes,c.expires_at,
         p.principal_type,p.display_name
  INTO v_credential
  FROM identity.credentials c
  JOIN identity.principals p
    ON p.tenant_id=c.tenant_id AND p.id=c.principal_id
  LEFT JOIN agents.agent_instances ai
    ON ai.tenant_id=p.tenant_id AND ai.principal_id=p.id
  LEFT JOIN ops.nodes n
    ON n.tenant_id=p.tenant_id AND n.principal_id=p.id
  WHERE c.token_hash=v_hash AND c.revoked_at IS NULL
    AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())
    AND p.status='active'
    AND (
      (c.credential_kind='agent_bearer' AND p.principal_type='agent' AND ai.status='active')
      OR (c.credential_kind='node_bearer' AND p.principal_type='node' AND n.enabled)
      OR (c.credential_kind='service_bearer' AND p.principal_type='service')
    )
  FOR UPDATE OF c;
  IF NOT FOUND THEN RETURN; END IF;
  UPDATE identity.credentials SET last_used_at=clock_timestamp()
  WHERE id=v_credential.credential_id;
  RETURN QUERY SELECT v_credential.credential_id,v_credential.tenant_id,
    v_credential.principal_id,v_credential.principal_type,
    v_credential.display_name,v_credential.scopes,v_credential.expires_at;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.revoke_credential(p_credential_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_credential record;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may revoke credentials' USING ERRCODE='42501';
  END IF;
  SELECT c.* INTO v_credential FROM identity.credentials c
  WHERE c.tenant_id=gneuro_private.api_current_tenant_id() AND c.id=p_credential_id
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'credential not found' USING ERRCODE='P0002'; END IF;
  IF v_credential.revoked_at IS NOT NULL THEN RETURN; END IF;
  UPDATE identity.credentials SET revoked_at=clock_timestamp() WHERE id=p_credential_id;
  PERFORM audit.record_event(NULL,NULL,'credential.revoked','credential',p_credential_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',v_credential.principal_id,'credential_kind',v_credential.credential_kind));
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.revoke_principal_credentials(p_principal_id uuid)
RETURNS integer
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_count integer;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may revoke principal credentials' USING ERRCODE='42501';
  END IF;
  UPDATE identity.credentials SET revoked_at=clock_timestamp()
  WHERE tenant_id=gneuro_private.api_current_tenant_id()
    AND principal_id=p_principal_id AND revoked_at IS NULL;
  GET DIAGNOSTICS v_count=ROW_COUNT;
  IF v_count>0 THEN
    PERFORM audit.record_event(NULL,NULL,'credential.principal_revoked','principal',p_principal_id,'recorded',NULL,NULL,
      jsonb_build_object('revoked_credentials',v_count));
  END IF;
  RETURN v_count;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.link_human_account(p_auth_user_id uuid,p_display_name text)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_email text; v_id uuid; v_existing uuid;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may link human accounts' USING ERRCODE='42501';
  END IF;
  IF p_auth_user_id IS NULL OR (p_display_name IS NOT NULL AND length(p_display_name)>128) THEN
    RAISE EXCEPTION 'invalid Auth account mapping' USING ERRCODE='22023';
  END IF;
  SELECT u.email INTO v_email FROM auth.users u WHERE u.id=p_auth_user_id;
  IF NOT FOUND OR v_email IS NULL OR length(v_email)>320 THEN
    RAISE EXCEPTION 'Auth user with verified email not found' USING ERRCODE='P0002';
  END IF;
  SELECT ua.principal_id INTO v_existing FROM identity.user_accounts ua
  WHERE ua.auth_user_id=p_auth_user_id;
  IF FOUND THEN
    IF NOT EXISTS (
      SELECT 1 FROM identity.user_accounts ua
      WHERE ua.auth_user_id=p_auth_user_id AND ua.tenant_id=gneuro_private.api_current_tenant_id()
    ) THEN RAISE EXCEPTION 'Auth user is mapped to another tenant' USING ERRCODE='23505'; END IF;
    RETURN v_existing;
  END IF;
  INSERT INTO identity.principals (tenant_id,principal_key,principal_type,display_name,status)
  VALUES (
    gneuro_private.api_current_tenant_id(),'human:'||p_auth_user_id::text,
    'human',coalesce(nullif(p_display_name,''),v_email),'active'
  ) RETURNING id INTO v_id;
  INSERT INTO identity.user_accounts (tenant_id,principal_id,auth_user_id,email)
  VALUES (gneuro_private.api_current_tenant_id(),v_id,p_auth_user_id,v_email);
  PERFORM audit.record_event(NULL,NULL,'human_account.linked','principal',v_id,'recorded',NULL,NULL,
    jsonb_build_object('auth_user_id',p_auth_user_id));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.resolve_human_principal(p_auth_user_id uuid)
RETURNS TABLE(
  tenant_id uuid,principal_id uuid,email text,principal_status text,
  role_key text,project_id uuid,expires_at timestamptz
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $fn$
  SELECT ua.tenant_id,ua.principal_id,ua.email,p.status,
         rb.role_key,rb.project_id,rb.expires_at
  FROM identity.user_accounts ua
  JOIN identity.principals p
    ON p.tenant_id=ua.tenant_id AND p.id=ua.principal_id
  LEFT JOIN identity.role_bindings rb
    ON rb.tenant_id=ua.tenant_id AND rb.principal_id=ua.principal_id
   AND rb.revoked_at IS NULL
   AND (rb.expires_at IS NULL OR rb.expires_at>statement_timestamp())
  WHERE ua.auth_user_id=p_auth_user_id AND p.status='active';
$fn$;

CREATE OR REPLACE FUNCTION identity.grant_role(
  p_principal_id uuid,p_role_key text,p_project_id uuid,p_expires_at timestamptz
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_id uuid; v_existing_expiry timestamptz;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may grant roles' USING ERRCODE='42501';
  END IF;
  IF p_role_key NOT IN ('owner','admin','viewer')
     OR (p_role_key='owner' AND (p_project_id IS NOT NULL OR p_expires_at IS NOT NULL))
     OR (p_expires_at IS NOT NULL AND p_expires_at<=clock_timestamp()) THEN
    RAISE EXCEPTION 'invalid role binding scope or expiry' USING ERRCODE='22023';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM identity.principals p
    WHERE p.tenant_id=gneuro_private.api_current_tenant_id()
      AND p.id=p_principal_id AND p.status='active'
  ) THEN RAISE EXCEPTION 'active principal not found' USING ERRCODE='P0002'; END IF;
  IF p_project_id IS NOT NULL AND NOT gneuro_private.api_can_access_project(p_project_id,'admin') THEN
    RAISE EXCEPTION 'project not accessible' USING ERRCODE='42501';
  END IF;

  SELECT rb.id,rb.expires_at INTO v_id,v_existing_expiry
  FROM identity.role_bindings rb
  WHERE rb.tenant_id=gneuro_private.api_current_tenant_id()
    AND rb.principal_id=p_principal_id AND rb.role_key=p_role_key
    AND rb.project_id IS NOT DISTINCT FROM p_project_id AND rb.revoked_at IS NULL
  FOR UPDATE;
  IF FOUND THEN
    IF v_existing_expiry IS NOT NULL AND v_existing_expiry<=clock_timestamp() THEN
      UPDATE identity.role_bindings
      SET expires_at=p_expires_at,granted_by_principal_id=gneuro_private.api_current_principal_id(),
          granted_at=clock_timestamp(),grant_source='api'
      WHERE id=v_id;
    ELSE
      RETURN v_id;
    END IF;
  ELSE
    INSERT INTO identity.role_bindings (
      tenant_id,principal_id,project_id,role_key,granted_by_principal_id,expires_at,grant_source
    ) VALUES (
      gneuro_private.api_current_tenant_id(),p_principal_id,p_project_id,p_role_key,
      gneuro_private.api_current_principal_id(),p_expires_at,'api'
    ) RETURNING id INTO v_id;
  END IF;
  PERFORM audit.record_event(p_project_id,NULL,'role.granted','role_binding',v_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',p_principal_id,'role_key',p_role_key,'expires_at',p_expires_at));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.revoke_role(p_role_binding_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_binding record; v_owner_count integer;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may revoke roles' USING ERRCODE='42501';
  END IF;
  SELECT rb.* INTO v_binding FROM identity.role_bindings rb
  WHERE rb.tenant_id=gneuro_private.api_current_tenant_id() AND rb.id=p_role_binding_id
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'role binding not found' USING ERRCODE='P0002'; END IF;
  IF v_binding.revoked_at IS NOT NULL THEN RETURN; END IF;
  IF v_binding.role_key='owner' AND v_binding.project_id IS NULL THEN
    SELECT count(*) INTO v_owner_count FROM identity.role_bindings rb
    WHERE rb.tenant_id=v_binding.tenant_id AND rb.role_key='owner' AND rb.project_id IS NULL
      AND rb.revoked_at IS NULL AND (rb.expires_at IS NULL OR rb.expires_at>clock_timestamp());
    IF v_owner_count<=1 THEN RAISE EXCEPTION 'cannot revoke the last tenant owner' USING ERRCODE='55000'; END IF;
  END IF;
  UPDATE identity.role_bindings SET revoked_at=clock_timestamp() WHERE id=p_role_binding_id;
  PERFORM audit.record_event(v_binding.project_id,NULL,'role.revoked','role_binding',p_role_binding_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',v_binding.principal_id,'role_key',v_binding.role_key));
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.grant_capability(
  p_principal_id uuid,p_project_id uuid,p_capability_key text,p_effect text,
  p_conditions jsonb,p_expires_at timestamptz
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
    RAISE EXCEPTION 'only tenant owner may grant capabilities' USING ERRCODE='42501';
  END IF;
  IF p_capability_key IS NULL OR p_capability_key !~ '^[a-z0-9][a-z0-9:._-]{0,127}$'
     OR p_effect NOT IN ('allow','deny')
     OR coalesce(p_conditions,'{}'::jsonb)<>'{}'::jsonb
     OR (p_expires_at IS NOT NULL AND p_expires_at<=clock_timestamp()) THEN
    RAISE EXCEPTION 'invalid capability grant; conditional grants are not enabled' USING ERRCODE='22023';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM identity.principals p
    WHERE p.tenant_id=gneuro_private.api_current_tenant_id()
      AND p.id=p_principal_id AND p.status='active'
  ) THEN RAISE EXCEPTION 'active principal not found' USING ERRCODE='P0002'; END IF;
  IF p_project_id IS NOT NULL AND NOT gneuro_private.api_can_access_project(p_project_id,'admin') THEN
    RAISE EXCEPTION 'project not accessible' USING ERRCODE='42501';
  END IF;
  INSERT INTO identity.capability_grants (
    tenant_id,principal_id,project_id,capability_key,effect,conditions,
    granted_by_principal_id,expires_at
  ) VALUES (
    gneuro_private.api_current_tenant_id(),p_principal_id,p_project_id,p_capability_key,
    p_effect,'{}',gneuro_private.api_current_principal_id(),p_expires_at
  ) RETURNING id INTO v_id;
  PERFORM audit.record_event(p_project_id,NULL,'capability.granted','capability_grant',v_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',p_principal_id,'capability_key',p_capability_key,'effect',p_effect,'expires_at',p_expires_at));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.revoke_capability(p_capability_grant_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_grant record;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may revoke capabilities' USING ERRCODE='42501';
  END IF;
  SELECT cg.* INTO v_grant FROM identity.capability_grants cg
  WHERE cg.tenant_id=gneuro_private.api_current_tenant_id() AND cg.id=p_capability_grant_id
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'capability grant not found' USING ERRCODE='P0002'; END IF;
  IF v_grant.revoked_at IS NOT NULL THEN RETURN; END IF;
  UPDATE identity.capability_grants SET revoked_at=clock_timestamp() WHERE id=p_capability_grant_id;
  PERFORM audit.record_event(v_grant.project_id,NULL,'capability.revoked','capability_grant',p_capability_grant_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',v_grant.principal_id,'capability_key',v_grant.capability_key,'effect',v_grant.effect));
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.has_capability(p_capability_key text,p_project_id uuid)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_tenant uuid; v_actor uuid;
BEGIN
  v_tenant := gneuro_private.api_current_tenant_id();
  v_actor := gneuro_private.api_current_principal_id();
  IF v_tenant IS NULL OR v_actor IS NULL OR p_capability_key IS NULL THEN RETURN false; END IF;
  IF p_project_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM core.projects p WHERE p.tenant_id=v_tenant AND p.id=p_project_id
  ) THEN RETURN false; END IF;
  IF EXISTS (
    SELECT 1 FROM identity.capability_grants cg
    WHERE cg.tenant_id=v_tenant AND cg.principal_id=v_actor
      AND cg.capability_key=p_capability_key AND cg.effect='deny'
      AND cg.revoked_at IS NULL AND (cg.expires_at IS NULL OR cg.expires_at>statement_timestamp())
      AND (cg.project_id IS NULL OR cg.project_id=p_project_id)
  ) THEN RETURN false; END IF;
  RETURN EXISTS (
    SELECT 1 FROM identity.capability_grants cg
    WHERE cg.tenant_id=v_tenant AND cg.principal_id=v_actor
      AND cg.capability_key=p_capability_key AND cg.effect='allow'
      AND cg.revoked_at IS NULL AND (cg.expires_at IS NULL OR cg.expires_at>statement_timestamp())
      AND (cg.project_id IS NULL OR cg.project_id=p_project_id)
  );
END;
$fn$;

CREATE OR REPLACE FUNCTION agents.create_persona(p_persona_key text,p_name text,p_description text)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_id uuid;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may create Personas' USING ERRCODE='42501';
  END IF;
  IF p_persona_key IS NULL OR p_persona_key !~ '^[a-z0-9][a-z0-9._-]{0,63}$'
     OR p_name IS NULL OR length(p_name) NOT BETWEEN 1 AND 128
     OR (p_description IS NOT NULL AND length(p_description)>2000) THEN
    RAISE EXCEPTION 'invalid Persona definition' USING ERRCODE='22023';
  END IF;
  INSERT INTO agents.personas (tenant_id,persona_key,name,description,status)
  VALUES (gneuro_private.api_current_tenant_id(),p_persona_key,p_name,p_description,'active')
  RETURNING id INTO v_id;
  PERFORM audit.record_event(NULL,NULL,'persona.created','persona',v_id,'recorded',NULL,NULL,
    jsonb_build_object('persona_key',p_persona_key,'name',p_name));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION agents.create_persona_version(
  p_persona_id uuid,p_prompt_ref text,p_config jsonb
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_persona record; v_version integer; v_checksum text; v_id uuid;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may create Persona versions' USING ERRCODE='42501';
  END IF;
  IF p_prompt_ref IS NULL OR length(p_prompt_ref) NOT BETWEEN 1 AND 512
     OR p_config IS NULL OR jsonb_typeof(p_config)<>'object'
     OR octet_length(p_config::text)>65536
     OR p_config ?| ARRAY['api_key','token','secret','password','authorization'] THEN
    RAISE EXCEPTION 'invalid or sensitive Persona version config' USING ERRCODE='22023';
  END IF;
  SELECT p.* INTO v_persona FROM agents.personas p
  WHERE p.tenant_id=gneuro_private.api_current_tenant_id()
    AND p.id=p_persona_id AND p.status='active'
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'active Persona not found' USING ERRCODE='P0002'; END IF;
  SELECT coalesce(max(pv.version),0)+1 INTO v_version
  FROM agents.persona_versions pv
  WHERE pv.tenant_id=v_persona.tenant_id AND pv.persona_id=p_persona_id;
  v_checksum := encode(extensions.digest(convert_to(
    jsonb_build_object('prompt_ref',p_prompt_ref,'config',p_config)::text,'UTF8'
  ),'sha256'),'hex');
  INSERT INTO agents.persona_versions (
    tenant_id,persona_id,version,prompt_ref,config,checksum,approval_state
  ) VALUES (
    v_persona.tenant_id,p_persona_id,v_version,p_prompt_ref,p_config,v_checksum,'draft'
  ) RETURNING id INTO v_id;
  PERFORM audit.record_event(NULL,NULL,'persona.version_created','persona_version',v_id,'recorded',NULL,NULL,
    jsonb_build_object('persona_id',p_persona_id,'version',v_version,'checksum',v_checksum,'prompt_ref',p_prompt_ref));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION agents.approve_persona_version(p_persona_version_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_version record;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may approve Persona versions' USING ERRCODE='42501';
  END IF;
  SELECT pv.* INTO v_version
  FROM agents.persona_versions pv
  JOIN agents.personas p ON p.tenant_id=pv.tenant_id AND p.id=pv.persona_id
  WHERE pv.tenant_id=gneuro_private.api_current_tenant_id()
    AND pv.id=p_persona_version_id AND pv.approval_state='draft' AND p.status='active'
  FOR UPDATE OF pv;
  IF NOT FOUND THEN RAISE EXCEPTION 'draft Persona version not found' USING ERRCODE='P0002'; END IF;
  UPDATE agents.persona_versions
     SET approval_state='approved',
         approved_by_principal_id=gneuro_private.api_current_principal_id(),
         approved_at=clock_timestamp()
   WHERE id=p_persona_version_id AND tenant_id=v_version.tenant_id;
  PERFORM audit.record_event(NULL,NULL,'persona.version_approved','persona_version',p_persona_version_id,'approved',NULL,NULL,
    jsonb_build_object('persona_id',v_version.persona_id,'version',v_version.version,'checksum',v_version.checksum));
END;
$fn$;

CREATE OR REPLACE FUNCTION agents.create_agent_instance(
  p_principal_id uuid,p_persona_version_id uuid,p_runtime_kind text,p_project_id uuid
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_principal record; v_version record; v_id uuid;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may create Agent Instances' USING ERRCODE='42501';
  END IF;
  IF p_runtime_kind NOT IN ('local','cloud','service','node') THEN
    RAISE EXCEPTION 'invalid Agent Instance runtime kind' USING ERRCODE='22023';
  END IF;
  SELECT p.* INTO v_principal FROM identity.principals p
  WHERE p.tenant_id=gneuro_private.api_current_tenant_id()
    AND p.id=p_principal_id AND p.status='active';
  IF NOT FOUND THEN RAISE EXCEPTION 'active principal not found' USING ERRCODE='P0002'; END IF;
  IF (p_runtime_kind IN ('local','cloud') AND v_principal.principal_type<>'agent')
     OR (p_runtime_kind='service' AND v_principal.principal_type<>'service')
     OR (p_runtime_kind='node' AND v_principal.principal_type<>'node') THEN
    RAISE EXCEPTION 'runtime kind does not match principal type' USING ERRCODE='22023';
  END IF;
  SELECT pv.* INTO v_version FROM agents.persona_versions pv
  WHERE pv.tenant_id=gneuro_private.api_current_tenant_id()
    AND pv.id=p_persona_version_id AND pv.approval_state='approved';
  IF NOT FOUND THEN RAISE EXCEPTION 'approved Persona version required' USING ERRCODE='55000'; END IF;
  IF p_project_id IS NOT NULL AND NOT gneuro_private.api_can_access_project(p_project_id,'admin') THEN
    RAISE EXCEPTION 'project not accessible' USING ERRCODE='42501';
  END IF;
  INSERT INTO agents.agent_instances (
    tenant_id,principal_id,project_id,persona_version_id,runtime_kind,status
  ) VALUES (
    gneuro_private.api_current_tenant_id(),p_principal_id,p_project_id,p_persona_version_id,p_runtime_kind,'provisioning'
  ) RETURNING id INTO v_id;
  PERFORM audit.record_event(p_project_id,NULL,'agent_instance.created','agent_instance',v_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',p_principal_id,'persona_version_id',p_persona_version_id,'runtime_kind',p_runtime_kind));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION agents.set_agent_instance_status(p_agent_instance_id uuid,p_status text)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_instance record;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may change Agent Instance status' USING ERRCODE='42501';
  END IF;
  IF p_status NOT IN ('provisioning','active','paused','revoked') THEN
    RAISE EXCEPTION 'invalid Agent Instance status' USING ERRCODE='22023';
  END IF;
  SELECT ai.* INTO v_instance FROM agents.agent_instances ai
  WHERE ai.tenant_id=gneuro_private.api_current_tenant_id() AND ai.id=p_agent_instance_id
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Agent Instance not found' USING ERRCODE='P0002'; END IF;
  IF v_instance.status='revoked' AND p_status<>'revoked' THEN
    RAISE EXCEPTION 'revoked Agent Instance is terminal' USING ERRCODE='55000';
  END IF;
  IF v_instance.status=p_status THEN RETURN; END IF;
  UPDATE agents.agent_instances SET status=p_status WHERE id=p_agent_instance_id;
  IF p_status='revoked' THEN
    UPDATE identity.principals SET status='revoked',updated_at=clock_timestamp()
    WHERE tenant_id=v_instance.tenant_id AND id=v_instance.principal_id;
    PERFORM identity.revoke_principal_credentials(v_instance.principal_id);
  END IF;
  PERFORM audit.record_event(v_instance.project_id,NULL,'agent_instance.status_changed','agent_instance',
    p_agent_instance_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',v_instance.principal_id,'old_status',v_instance.status,'new_status',p_status));
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.protect_persona_version()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
BEGIN
  IF TG_OP='DELETE' THEN
    RAISE EXCEPTION 'Persona versions are immutable and cannot be deleted' USING ERRCODE='55000';
  END IF;
  IF OLD.approval_state='draft'
     AND NEW.approval_state='approved'
     AND NEW.id=OLD.id
     AND NEW.tenant_id=OLD.tenant_id
     AND NEW.persona_id=OLD.persona_id
     AND NEW.version=OLD.version
     AND NEW.prompt_ref=OLD.prompt_ref
     AND NEW.config=OLD.config
     AND NEW.checksum=OLD.checksum
     AND NEW.created_at=OLD.created_at
     AND NEW.approved_by_principal_id=gneuro_private.api_current_principal_id()
     AND NEW.approved_at IS NOT NULL THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'Persona version content is immutable; create a new version' USING ERRCODE='55000';
END;
$fn$;

CREATE TRIGGER persona_versions_immutable
BEFORE UPDATE OR DELETE ON agents.persona_versions
FOR EACH ROW EXECUTE FUNCTION gneuro_private.protect_persona_version();

REVOKE ALL ON FUNCTION identity.create_machine_principal(text,text,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.issue_credential(uuid,text,text[],integer) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.resolve_agent_credential(text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.revoke_credential(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.revoke_principal_credentials(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.link_human_account(uuid,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.resolve_human_principal(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.grant_role(uuid,text,uuid,timestamptz) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.revoke_role(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.grant_capability(uuid,uuid,text,text,jsonb,timestamptz) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.revoke_capability(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.has_capability(text,uuid) FROM PUBLIC,anon,authenticated,service_role;

REVOKE ALL ON FUNCTION agents.create_persona(text,text,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION agents.create_persona_version(uuid,text,jsonb) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION agents.approve_persona_version(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION agents.create_agent_instance(uuid,uuid,text,uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION agents.set_agent_instance_status(uuid,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.protect_persona_version() FROM PUBLIC,anon,authenticated,service_role;

GRANT EXECUTE ON FUNCTION identity.create_machine_principal(text,text,text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.issue_credential(uuid,text,text[],integer) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.resolve_agent_credential(text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.revoke_credential(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.revoke_principal_credentials(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.link_human_account(uuid,text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.resolve_human_principal(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.grant_role(uuid,text,uuid,timestamptz) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.revoke_role(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.grant_capability(uuid,uuid,text,text,jsonb,timestamptz) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.revoke_capability(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.has_capability(text,uuid) TO gpneuro_api;

GRANT EXECUTE ON FUNCTION agents.create_persona(text,text,text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION agents.create_persona_version(uuid,text,jsonb) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION agents.approve_persona_version(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION agents.create_agent_instance(uuid,uuid,text,uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION agents.set_agent_instance_status(uuid,text) TO gpneuro_api;

     OR p_effect IS NULL OR p_effect NOT IN ('allow','deny')
     OR coalesce(p_conditions,'{}'::jsonb)<>'{}'::jsonb
     OR (p_expires_at IS NOT NULL AND p_expires_at<=clock_timestamp()) THEN
    RAISE EXCEPTION 'invalid capability grant; conditional grants are not enabled' USING ERRCODE='22023';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM identity.principals p
    WHERE p.tenant_id=gneuro_private.api_current_tenant_id()
      AND p.id=p_principal_id AND p.status='active'
  ) THEN RAISE EXCEPTION 'active principal not found' USING ERRCODE='P0002'; END IF;
  IF p_project_id IS NOT NULL AND NOT gneuro_private.api_can_access_project(p_project_id,'admin') THEN
    RAISE EXCEPTION 'project not accessible' USING ERRCODE='42501';
  END IF;
  INSERT INTO identity.capability_grants (
    tenant_id,principal_id,project_id,capability_key,effect,conditions,
    granted_by_principal_id,expires_at
  ) VALUES (
    gneuro_private.api_current_tenant_id(),p_principal_id,p_project_id,p_capability_key,
    p_effect,'{}',gneuro_private.api_current_principal_id(),p_expires_at
  ) RETURNING id INTO v_id;
  PERFORM audit.record_event(p_project_id,NULL,'capability.granted','capability_grant',v_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',p_principal_id,'capability_key',p_capability_key,'effect',p_effect,'expires_at',p_expires_at));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.revoke_capability(p_capability_grant_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_grant record;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may revoke capabilities' USING ERRCODE='42501';
  END IF;
  SELECT cg.* INTO v_grant FROM identity.capability_grants cg
  WHERE cg.tenant_id=gneuro_private.api_current_tenant_id() AND cg.id=p_capability_grant_id
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'capability grant not found' USING ERRCODE='P0002'; END IF;
  IF v_grant.revoked_at IS NOT NULL THEN RETURN; END IF;
  UPDATE identity.capability_grants SET revoked_at=clock_timestamp() WHERE id=p_capability_grant_id;
  PERFORM audit.record_event(v_grant.project_id,NULL,'capability.revoked','capability_grant',p_capability_grant_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',v_grant.principal_id,'capability_key',v_grant.capability_key,'effect',v_grant.effect));
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.has_capability(p_capability_key text,p_project_id uuid)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_tenant uuid; v_actor uuid;
BEGIN
  v_tenant := gneuro_private.api_current_tenant_id();
  v_actor := gneuro_private.api_current_principal_id();
  IF v_tenant IS NULL OR v_actor IS NULL OR p_capability_key IS NULL THEN RETURN false; END IF;
  IF p_project_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM core.projects p WHERE p.tenant_id=v_tenant AND p.id=p_project_id
  ) THEN RETURN false; END IF;
  IF EXISTS (
    SELECT 1 FROM identity.capability_grants cg
    WHERE cg.tenant_id=v_tenant AND cg.principal_id=v_actor
      AND cg.capability_key=p_capability_key AND cg.effect='deny'
      AND cg.revoked_at IS NULL AND (cg.expires_at IS NULL OR cg.expires_at>statement_timestamp())
      AND (cg.project_id IS NULL OR cg.project_id=p_project_id)
  ) THEN RETURN false; END IF;
  RETURN EXISTS (
    SELECT 1 FROM identity.capability_grants cg
    WHERE cg.tenant_id=v_tenant AND cg.principal_id=v_actor
      AND cg.capability_key=p_capability_key AND cg.effect='allow'
      AND cg.revoked_at IS NULL AND (cg.expires_at IS NULL OR cg.expires_at>statement_timestamp())
      AND (cg.project_id IS NULL OR cg.project_id=p_project_id)
  );
END;
$fn$;

CREATE OR REPLACE FUNCTION agents.create_persona(p_persona_key text,p_name text,p_description text)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_id uuid;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may create Personas' USING ERRCODE='42501';
  END IF;
  IF p_persona_key IS NULL OR p_persona_key !~ '^[a-z0-9][a-z0-9._-]{0,63}$'
     OR p_name IS NULL OR length(p_name) NOT BETWEEN 1 AND 128
     OR (p_description IS NOT NULL AND length(p_description)>2000) THEN
    RAISE EXCEPTION 'invalid Persona definition' USING ERRCODE='22023';
  END IF;
  INSERT INTO agents.personas (tenant_id,persona_key,name,description,status)
  VALUES (gneuro_private.api_current_tenant_id(),p_persona_key,p_name,p_description,'active')
  RETURNING id INTO v_id;
  PERFORM audit.record_event(NULL,NULL,'persona.created','persona',v_id,'recorded',NULL,NULL,
    jsonb_build_object('persona_key',p_persona_key,'name',p_name));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION agents.create_persona_version(
  p_persona_id uuid,p_prompt_ref text,p_config jsonb
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_persona record; v_version integer; v_checksum text; v_id uuid;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may create Persona versions' USING ERRCODE='42501';
  END IF;
  IF p_prompt_ref IS NULL OR length(p_prompt_ref) NOT BETWEEN 1 AND 512
     OR p_config IS NULL OR jsonb_typeof(p_config)<>'object'
     OR octet_length(p_config::text)>65536
     OR p_config ?| ARRAY['api_key','token','secret','password','authorization'] THEN
    RAISE EXCEPTION 'invalid or sensitive Persona version config' USING ERRCODE='22023';
  END IF;
  SELECT p.* INTO v_persona FROM agents.personas p
  WHERE p.tenant_id=gneuro_private.api_current_tenant_id()
    AND p.id=p_persona_id AND p.status='active'
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'active Persona not found' USING ERRCODE='P0002'; END IF;
  SELECT coalesce(max(pv.version),0)+1 INTO v_version
  FROM agents.persona_versions pv
  WHERE pv.tenant_id=v_persona.tenant_id AND pv.persona_id=p_persona_id;
  v_checksum := encode(extensions.digest(convert_to(
    jsonb_build_object('prompt_ref',p_prompt_ref,'config',p_config)::text,'UTF8'
  ),'sha256'),'hex');
  INSERT INTO agents.persona_versions (
    tenant_id,persona_id,version,prompt_ref,config,checksum,approval_state
  ) VALUES (
    v_persona.tenant_id,p_persona_id,v_version,p_prompt_ref,p_config,v_checksum,'draft'
  ) RETURNING id INTO v_id;
  PERFORM audit.record_event(NULL,NULL,'persona.version_created','persona_version',v_id,'recorded',NULL,NULL,
    jsonb_build_object('persona_id',p_persona_id,'version',v_version,'checksum',v_checksum,'prompt_ref',p_prompt_ref));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION agents.approve_persona_version(p_persona_version_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_version record;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may approve Persona versions' USING ERRCODE='42501';
  END IF;
  SELECT pv.* INTO v_version
  FROM agents.persona_versions pv
  JOIN agents.personas p ON p.tenant_id=pv.tenant_id AND p.id=pv.persona_id
  WHERE pv.tenant_id=gneuro_private.api_current_tenant_id()
    AND pv.id=p_persona_version_id AND pv.approval_state='draft' AND p.status='active'
  FOR UPDATE OF pv;
  IF NOT FOUND THEN RAISE EXCEPTION 'draft Persona version not found' USING ERRCODE='P0002'; END IF;
  UPDATE agents.persona_versions
     SET approval_state='approved',
         approved_by_principal_id=gneuro_private.api_current_principal_id(),
         approved_at=clock_timestamp()
   WHERE id=p_persona_version_id AND tenant_id=v_version.tenant_id;
  PERFORM audit.record_event(NULL,NULL,'persona.version_approved','persona_version',p_persona_version_id,'approved',NULL,NULL,
    jsonb_build_object('persona_id',v_version.persona_id,'version',v_version.version,'checksum',v_version.checksum));
END;
$fn$;

CREATE OR REPLACE FUNCTION agents.create_agent_instance(
  p_principal_id uuid,p_persona_version_id uuid,p_runtime_kind text,p_project_id uuid
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_principal record; v_version record; v_id uuid;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may create Agent Instances' USING ERRCODE='42501';
  END IF;
  IF p_runtime_kind NOT IN ('local','cloud','service','node') THEN
    RAISE EXCEPTION 'invalid Agent Instance runtime kind' USING ERRCODE='22023';
  END IF;
  SELECT p.* INTO v_principal FROM identity.principals p
  WHERE p.tenant_id=gneuro_private.api_current_tenant_id()
    AND p.id=p_principal_id AND p.status='active';
  IF NOT FOUND THEN RAISE EXCEPTION 'active principal not found' USING ERRCODE='P0002'; END IF;
  IF (p_runtime_kind IN ('local','cloud') AND v_principal.principal_type<>'agent')
     OR (p_runtime_kind='service' AND v_principal.principal_type<>'service')
     OR (p_runtime_kind='node' AND v_principal.principal_type<>'node') THEN
    RAISE EXCEPTION 'runtime kind does not match principal type' USING ERRCODE='22023';
  END IF;
  SELECT pv.* INTO v_version FROM agents.persona_versions pv
  WHERE pv.tenant_id=gneuro_private.api_current_tenant_id()
    AND pv.id=p_persona_version_id AND pv.approval_state='approved';
  IF NOT FOUND THEN RAISE EXCEPTION 'approved Persona version required' USING ERRCODE='55000'; END IF;
  IF p_project_id IS NOT NULL AND NOT gneuro_private.api_can_access_project(p_project_id,'admin') THEN
    RAISE EXCEPTION 'project not accessible' USING ERRCODE='42501';
  END IF;
  INSERT INTO agents.agent_instances (
    tenant_id,principal_id,project_id,persona_version_id,runtime_kind,status
  ) VALUES (
    gneuro_private.api_current_tenant_id(),p_principal_id,p_project_id,p_persona_version_id,p_runtime_kind,'provisioning'
  ) RETURNING id INTO v_id;
  PERFORM audit.record_event(p_project_id,NULL,'agent_instance.created','agent_instance',v_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',p_principal_id,'persona_version_id',p_persona_version_id,'runtime_kind',p_runtime_kind));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION agents.set_agent_instance_status(p_agent_instance_id uuid,p_status text)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_instance record;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may change Agent Instance status' USING ERRCODE='42501';
  END IF;
  IF p_status NOT IN ('provisioning','active','paused','revoked') THEN
    RAISE EXCEPTION 'invalid Agent Instance status' USING ERRCODE='22023';
  END IF;
  SELECT ai.* INTO v_instance FROM agents.agent_instances ai
  WHERE ai.tenant_id=gneuro_private.api_current_tenant_id() AND ai.id=p_agent_instance_id
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Agent Instance not found' USING ERRCODE='P0002'; END IF;
  IF v_instance.status='revoked' AND p_status<>'revoked' THEN
    RAISE EXCEPTION 'revoked Agent Instance is terminal' USING ERRCODE='55000';
  END IF;
  IF v_instance.status=p_status THEN RETURN; END IF;
  UPDATE agents.agent_instances SET status=p_status WHERE id=p_agent_instance_id;
  IF p_status='revoked' THEN
    UPDATE identity.principals SET status='revoked',updated_at=clock_timestamp()
    WHERE tenant_id=v_instance.tenant_id AND id=v_instance.principal_id;
    PERFORM identity.revoke_principal_credentials(v_instance.principal_id);
  END IF;
  PERFORM audit.record_event(v_instance.project_id,NULL,'agent_instance.status_changed','agent_instance',
    p_agent_instance_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',v_instance.principal_id,'old_status',v_instance.status,'new_status',p_status));
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.protect_persona_version()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
BEGIN
  IF TG_OP='DELETE' THEN
    RAISE EXCEPTION 'Persona versions are immutable and cannot be deleted' USING ERRCODE='55000';
  END IF;
  IF OLD.approval_state='draft'
     AND NEW.approval_state='approved'
     AND NEW.id=OLD.id
     AND NEW.tenant_id=OLD.tenant_id
     AND NEW.persona_id=OLD.persona_id
     AND NEW.version=OLD.version
     AND NEW.prompt_ref=OLD.prompt_ref
     AND NEW.config=OLD.config
     AND NEW.checksum=OLD.checksum
     AND NEW.created_at=OLD.created_at
     AND NEW.approved_by_principal_id=gneuro_private.api_current_principal_id()
     AND NEW.approved_at IS NOT NULL THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'Persona version content is immutable; create a new version' USING ERRCODE='55000';
END;
$fn$;

CREATE TRIGGER persona_versions_immutable
BEFORE UPDATE OR DELETE ON agents.persona_versions
FOR EACH ROW EXECUTE FUNCTION gneuro_private.protect_persona_version();

REVOKE ALL ON FUNCTION identity.create_machine_principal(text,text,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.issue_credential(uuid,text,text[],integer) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.resolve_agent_credential(text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.revoke_credential(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.revoke_principal_credentials(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.link_human_account(uuid,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.resolve_human_principal(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.grant_role(uuid,text,uuid,timestamptz) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.revoke_role(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.grant_capability(uuid,uuid,text,text,jsonb,timestamptz) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.revoke_capability(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.has_capability(text,uuid) FROM PUBLIC,anon,authenticated,service_role;

REVOKE ALL ON FUNCTION agents.create_persona(text,text,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION agents.create_persona_version(uuid,text,jsonb) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION agents.approve_persona_version(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION agents.create_agent_instance(uuid,uuid,text,uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION agents.set_agent_instance_status(uuid,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.protect_persona_version() FROM PUBLIC,anon,authenticated,service_role;

GRANT EXECUTE ON FUNCTION identity.create_machine_principal(text,text,text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.issue_credential(uuid,text,text[],integer) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.resolve_agent_credential(text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.revoke_credential(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.revoke_principal_credentials(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.link_human_account(uuid,text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.resolve_human_principal(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.grant_role(uuid,text,uuid,timestamptz) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.revoke_role(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.grant_capability(uuid,uuid,text,text,jsonb,timestamptz) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.revoke_capability(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.has_capability(text,uuid) TO gpneuro_api;

GRANT EXECUTE ON FUNCTION agents.create_persona(text,text,text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION agents.create_persona_version(uuid,text,jsonb) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION agents.approve_persona_version(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION agents.create_agent_instance(uuid,uuid,text,uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION agents.set_agent_instance_status(uuid,text) TO gpneuro_api;

     OR p_principal_type IS NULL OR p_principal_type NOT IN ('agent','service','node')
     OR p_display_name IS NULL OR length(p_display_name) NOT BETWEEN 1 AND 128 THEN
    RAISE EXCEPTION 'invalid machine principal definition' USING ERRCODE='22023';
  END IF;
  INSERT INTO identity.principals (tenant_id,principal_key,principal_type,display_name,status)
  VALUES (gneuro_private.api_current_tenant_id(),p_principal_key,p_principal_type,p_display_name,'active')
  ON CONFLICT (tenant_id,principal_key) DO NOTHING
  RETURNING id INTO v_id;
  IF NOT FOUND THEN
    SELECT id,principal_type,status INTO v_id,v_existing_type,v_status
    FROM identity.principals
    WHERE tenant_id=gneuro_private.api_current_tenant_id() AND principal_key=p_principal_key
    FOR UPDATE;
    IF v_existing_type<>p_principal_type OR v_status<>'active' THEN
      RAISE EXCEPTION 'principal key already exists with incompatible type or status' USING ERRCODE='23505';
    END IF;
    RETURN v_id;
  END IF;
  PERFORM audit.record_event(NULL,NULL,'principal.created','principal',v_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_key',p_principal_key,'principal_type',p_principal_type));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.issue_credential(
  p_principal_id uuid,p_credential_kind text,p_scopes text[],p_ttl_seconds integer
)
RETURNS TABLE(credential_id uuid,token text,token_prefix text,expires_at timestamptz)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_principal record;
  v_scopes text[];
  v_token text;
  v_id uuid;
  v_expires timestamptz;
  v_allowed text[] := ARRAY[
    'tasks:read','tasks:write','memory:read','memory:write','models:call',
    'ops:command:read','ops:command:submit','ops:command:execute',
    'ops:node:telemetry','ops:node:outbox','audit:write'
  ];
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may issue credentials' USING ERRCODE='42501';
  END IF;
  IF p_credential_kind NOT IN ('agent_bearer','node_bearer','service_bearer')
     OR p_scopes IS NULL OR cardinality(p_scopes) NOT BETWEEN 1 AND 20
     OR p_ttl_seconds NOT BETWEEN 60 AND 31536000 THEN
    RAISE EXCEPTION 'invalid credential request' USING ERRCODE='22023';
  END IF;
  SELECT p.* INTO v_principal FROM identity.principals p
  WHERE p.tenant_id=gneuro_private.api_current_tenant_id()
    AND p.id=p_principal_id AND p.status='active'
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'active machine principal not found' USING ERRCODE='P0002'; END IF;

  IF (p_credential_kind='agent_bearer' AND v_principal.principal_type<>'agent')
     OR (p_credential_kind='node_bearer' AND v_principal.principal_type<>'node')
     OR (p_credential_kind='service_bearer' AND v_principal.principal_type<>'service') THEN
    RAISE EXCEPTION 'credential kind does not match principal type' USING ERRCODE='22023';
  END IF;

  SELECT array_agg(s ORDER BY s) INTO v_scopes
  FROM (SELECT DISTINCT unnest(p_scopes) AS s) q;
  IF cardinality(v_scopes)<>cardinality(p_scopes)
     OR EXISTS (SELECT 1 FROM unnest(v_scopes) s WHERE s IS NULL OR NOT (s=ANY(v_allowed))) THEN
    RAISE EXCEPTION 'unknown or duplicate credential scope' USING ERRCODE='22023';
  END IF;
  IF p_credential_kind='node_bearer'
     AND EXISTS (SELECT 1 FROM unnest(v_scopes) s
       WHERE s NOT IN ('ops:command:read','ops:command:execute','ops:node:telemetry','ops:node:outbox')) THEN
    RAISE EXCEPTION 'node credential contains non-node scope' USING ERRCODE='22023';
  END IF;
  IF p_credential_kind='agent_bearer'
     AND EXISTS (SELECT 1 FROM unnest(v_scopes) s
       WHERE s IN ('ops:command:execute','ops:node:telemetry','ops:node:outbox')) THEN
    RAISE EXCEPTION 'agent credential contains node-only scope' USING ERRCODE='22023';
  END IF;
  IF p_credential_kind='service_bearer'
     AND EXISTS (SELECT 1 FROM unnest(v_scopes) s
       WHERE s IN ('ops:command:execute','ops:node:telemetry','ops:node:outbox')) THEN
    RAISE EXCEPTION 'service credential contains node-only scope' USING ERRCODE='22023';
  END IF;

  IF p_credential_kind='agent_bearer' AND NOT EXISTS (
    SELECT 1 FROM agents.agent_instances ai
    WHERE ai.tenant_id=v_principal.tenant_id AND ai.principal_id=v_principal.id
  ) THEN RAISE EXCEPTION 'agent instance must be provisioned before credential issue' USING ERRCODE='55000'; END IF;
  IF p_credential_kind='node_bearer' AND NOT EXISTS (
    SELECT 1 FROM ops.nodes n
    WHERE n.tenant_id=v_principal.tenant_id AND n.principal_id=v_principal.id AND n.enabled
  ) THEN RAISE EXCEPTION 'node must be registered and enabled before credential issue' USING ERRCODE='55000'; END IF;

  v_token := 'gpn_' ||
    lower(replace(gen_random_uuid()::text,'-','')) ||
    lower(replace(gen_random_uuid()::text,'-',''));
  v_expires := clock_timestamp()+make_interval(secs=>p_ttl_seconds);
  INSERT INTO identity.credentials (
    tenant_id,principal_id,credential_kind,token_prefix,token_hash,scopes,
    expires_at,created_by_principal_id
  ) VALUES (
    v_principal.tenant_id,v_principal.id,p_credential_kind,left(v_token,12),
    extensions.digest(convert_to(v_token,'UTF8'),'sha256'),v_scopes,
    v_expires,gneuro_private.api_current_principal_id()
  ) RETURNING id INTO v_id;

  PERFORM audit.record_event(NULL,NULL,'credential.issued','credential',v_id,'recorded',NULL,NULL,
    jsonb_build_object('credential_kind',p_credential_kind,'token_prefix',left(v_token,12),
      'scopes',to_jsonb(v_scopes),'expires_at',v_expires));
  RETURN QUERY SELECT v_id,v_token,left(v_token,12),v_expires;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.resolve_agent_credential(p_token text)
RETURNS TABLE(
  credential_id uuid,tenant_id uuid,principal_id uuid,principal_type text,
  display_name text,scopes text[],expires_at timestamptz
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_credential record; v_hash bytea;
BEGIN
  IF p_token IS NULL OR p_token !~ '^gpn_[0-9a-f]{64}$' THEN RETURN; END IF;
  v_hash := extensions.digest(convert_to(p_token,'UTF8'),'sha256');
  SELECT c.id AS credential_id,c.tenant_id,c.principal_id,c.scopes,c.expires_at,
         p.principal_type,p.display_name
  INTO v_credential
  FROM identity.credentials c
  JOIN identity.principals p
    ON p.tenant_id=c.tenant_id AND p.id=c.principal_id
  LEFT JOIN agents.agent_instances ai
    ON ai.tenant_id=p.tenant_id AND ai.principal_id=p.id
  LEFT JOIN ops.nodes n
    ON n.tenant_id=p.tenant_id AND n.principal_id=p.id
  WHERE c.token_hash=v_hash AND c.revoked_at IS NULL
    AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())
    AND p.status='active'
    AND (
      (c.credential_kind='agent_bearer' AND p.principal_type='agent' AND ai.status='active')
      OR (c.credential_kind='node_bearer' AND p.principal_type='node' AND n.enabled)
      OR (c.credential_kind='service_bearer' AND p.principal_type='service')
    )
  FOR UPDATE OF c;
  IF NOT FOUND THEN RETURN; END IF;
  UPDATE identity.credentials SET last_used_at=clock_timestamp()
  WHERE id=v_credential.credential_id;
  RETURN QUERY SELECT v_credential.credential_id,v_credential.tenant_id,
    v_credential.principal_id,v_credential.principal_type,
    v_credential.display_name,v_credential.scopes,v_credential.expires_at;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.revoke_credential(p_credential_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_credential record;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may revoke credentials' USING ERRCODE='42501';
  END IF;
  SELECT c.* INTO v_credential FROM identity.credentials c
  WHERE c.tenant_id=gneuro_private.api_current_tenant_id() AND c.id=p_credential_id
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'credential not found' USING ERRCODE='P0002'; END IF;
  IF v_credential.revoked_at IS NOT NULL THEN RETURN; END IF;
  UPDATE identity.credentials SET revoked_at=clock_timestamp() WHERE id=p_credential_id;
  PERFORM audit.record_event(NULL,NULL,'credential.revoked','credential',p_credential_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',v_credential.principal_id,'credential_kind',v_credential.credential_kind));
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.revoke_principal_credentials(p_principal_id uuid)
RETURNS integer
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_count integer;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may revoke principal credentials' USING ERRCODE='42501';
  END IF;
  UPDATE identity.credentials SET revoked_at=clock_timestamp()
  WHERE tenant_id=gneuro_private.api_current_tenant_id()
    AND principal_id=p_principal_id AND revoked_at IS NULL;
  GET DIAGNOSTICS v_count=ROW_COUNT;
  IF v_count>0 THEN
    PERFORM audit.record_event(NULL,NULL,'credential.principal_revoked','principal',p_principal_id,'recorded',NULL,NULL,
      jsonb_build_object('revoked_credentials',v_count));
  END IF;
  RETURN v_count;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.link_human_account(p_auth_user_id uuid,p_display_name text)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_email text; v_id uuid; v_existing uuid;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may link human accounts' USING ERRCODE='42501';
  END IF;
  IF p_auth_user_id IS NULL OR (p_display_name IS NOT NULL AND length(p_display_name)>128) THEN
    RAISE EXCEPTION 'invalid Auth account mapping' USING ERRCODE='22023';
  END IF;
  SELECT u.email INTO v_email FROM auth.users u WHERE u.id=p_auth_user_id;
  IF NOT FOUND OR v_email IS NULL OR length(v_email)>320 THEN
    RAISE EXCEPTION 'Auth user with verified email not found' USING ERRCODE='P0002';
  END IF;
  SELECT ua.principal_id INTO v_existing FROM identity.user_accounts ua
  WHERE ua.auth_user_id=p_auth_user_id;
  IF FOUND THEN
    IF NOT EXISTS (
      SELECT 1 FROM identity.user_accounts ua
      WHERE ua.auth_user_id=p_auth_user_id AND ua.tenant_id=gneuro_private.api_current_tenant_id()
    ) THEN RAISE EXCEPTION 'Auth user is mapped to another tenant' USING ERRCODE='23505'; END IF;
    RETURN v_existing;
  END IF;
  INSERT INTO identity.principals (tenant_id,principal_key,principal_type,display_name,status)
  VALUES (
    gneuro_private.api_current_tenant_id(),'human:'||p_auth_user_id::text,
    'human',coalesce(nullif(p_display_name,''),v_email),'active'
  ) RETURNING id INTO v_id;
  INSERT INTO identity.user_accounts (tenant_id,principal_id,auth_user_id,email)
  VALUES (gneuro_private.api_current_tenant_id(),v_id,p_auth_user_id,v_email);
  PERFORM audit.record_event(NULL,NULL,'human_account.linked','principal',v_id,'recorded',NULL,NULL,
    jsonb_build_object('auth_user_id',p_auth_user_id));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.resolve_human_principal(p_auth_user_id uuid)
RETURNS TABLE(
  tenant_id uuid,principal_id uuid,email text,principal_status text,
  role_key text,project_id uuid,expires_at timestamptz
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $fn$
  SELECT ua.tenant_id,ua.principal_id,ua.email,p.status,
         rb.role_key,rb.project_id,rb.expires_at
  FROM identity.user_accounts ua
  JOIN identity.principals p
    ON p.tenant_id=ua.tenant_id AND p.id=ua.principal_id
  LEFT JOIN identity.role_bindings rb
    ON rb.tenant_id=ua.tenant_id AND rb.principal_id=ua.principal_id
   AND rb.revoked_at IS NULL
   AND (rb.expires_at IS NULL OR rb.expires_at>statement_timestamp())
  WHERE ua.auth_user_id=p_auth_user_id AND p.status='active';
$fn$;

CREATE OR REPLACE FUNCTION identity.grant_role(
  p_principal_id uuid,p_role_key text,p_project_id uuid,p_expires_at timestamptz
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_id uuid; v_existing_expiry timestamptz;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may grant roles' USING ERRCODE='42501';
  END IF;
  IF p_role_key NOT IN ('owner','admin','viewer')
     OR (p_role_key='owner' AND (p_project_id IS NOT NULL OR p_expires_at IS NOT NULL))
     OR (p_expires_at IS NOT NULL AND p_expires_at<=clock_timestamp()) THEN
    RAISE EXCEPTION 'invalid role binding scope or expiry' USING ERRCODE='22023';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM identity.principals p
    WHERE p.tenant_id=gneuro_private.api_current_tenant_id()
      AND p.id=p_principal_id AND p.status='active'
  ) THEN RAISE EXCEPTION 'active principal not found' USING ERRCODE='P0002'; END IF;
  IF p_project_id IS NOT NULL AND NOT gneuro_private.api_can_access_project(p_project_id,'admin') THEN
    RAISE EXCEPTION 'project not accessible' USING ERRCODE='42501';
  END IF;

  SELECT rb.id,rb.expires_at INTO v_id,v_existing_expiry
  FROM identity.role_bindings rb
  WHERE rb.tenant_id=gneuro_private.api_current_tenant_id()
    AND rb.principal_id=p_principal_id AND rb.role_key=p_role_key
    AND rb.project_id IS NOT DISTINCT FROM p_project_id AND rb.revoked_at IS NULL
  FOR UPDATE;
  IF FOUND THEN
    IF v_existing_expiry IS NOT NULL AND v_existing_expiry<=clock_timestamp() THEN
      UPDATE identity.role_bindings
      SET expires_at=p_expires_at,granted_by_principal_id=gneuro_private.api_current_principal_id(),
          granted_at=clock_timestamp(),grant_source='api'
      WHERE id=v_id;
    ELSE
      RETURN v_id;
    END IF;
  ELSE
    INSERT INTO identity.role_bindings (
      tenant_id,principal_id,project_id,role_key,granted_by_principal_id,expires_at,grant_source
    ) VALUES (
      gneuro_private.api_current_tenant_id(),p_principal_id,p_project_id,p_role_key,
      gneuro_private.api_current_principal_id(),p_expires_at,'api'
    ) RETURNING id INTO v_id;
  END IF;
  PERFORM audit.record_event(p_project_id,NULL,'role.granted','role_binding',v_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',p_principal_id,'role_key',p_role_key,'expires_at',p_expires_at));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.revoke_role(p_role_binding_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_binding record; v_owner_count integer;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may revoke roles' USING ERRCODE='42501';
  END IF;
  SELECT rb.* INTO v_binding FROM identity.role_bindings rb
  WHERE rb.tenant_id=gneuro_private.api_current_tenant_id() AND rb.id=p_role_binding_id
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'role binding not found' USING ERRCODE='P0002'; END IF;
  IF v_binding.revoked_at IS NOT NULL THEN RETURN; END IF;
  IF v_binding.role_key='owner' AND v_binding.project_id IS NULL THEN
    SELECT count(*) INTO v_owner_count FROM identity.role_bindings rb
    WHERE rb.tenant_id=v_binding.tenant_id AND rb.role_key='owner' AND rb.project_id IS NULL
      AND rb.revoked_at IS NULL AND (rb.expires_at IS NULL OR rb.expires_at>clock_timestamp());
    IF v_owner_count<=1 THEN RAISE EXCEPTION 'cannot revoke the last tenant owner' USING ERRCODE='55000'; END IF;
  END IF;
  UPDATE identity.role_bindings SET revoked_at=clock_timestamp() WHERE id=p_role_binding_id;
  PERFORM audit.record_event(v_binding.project_id,NULL,'role.revoked','role_binding',p_role_binding_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',v_binding.principal_id,'role_key',v_binding.role_key));
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.grant_capability(
  p_principal_id uuid,p_project_id uuid,p_capability_key text,p_effect text,
  p_conditions jsonb,p_expires_at timestamptz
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
    RAISE EXCEPTION 'only tenant owner may grant capabilities' USING ERRCODE='42501';
  END IF;
  IF p_capability_key IS NULL OR p_capability_key !~ '^[a-z0-9][a-z0-9:._-]{0,127}$'
     OR p_effect NOT IN ('allow','deny')
     OR coalesce(p_conditions,'{}'::jsonb)<>'{}'::jsonb
     OR (p_expires_at IS NOT NULL AND p_expires_at<=clock_timestamp()) THEN
    RAISE EXCEPTION 'invalid capability grant; conditional grants are not enabled' USING ERRCODE='22023';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM identity.principals p
    WHERE p.tenant_id=gneuro_private.api_current_tenant_id()
      AND p.id=p_principal_id AND p.status='active'
  ) THEN RAISE EXCEPTION 'active principal not found' USING ERRCODE='P0002'; END IF;
  IF p_project_id IS NOT NULL AND NOT gneuro_private.api_can_access_project(p_project_id,'admin') THEN
    RAISE EXCEPTION 'project not accessible' USING ERRCODE='42501';
  END IF;
  INSERT INTO identity.capability_grants (
    tenant_id,principal_id,project_id,capability_key,effect,conditions,
    granted_by_principal_id,expires_at
  ) VALUES (
    gneuro_private.api_current_tenant_id(),p_principal_id,p_project_id,p_capability_key,
    p_effect,'{}',gneuro_private.api_current_principal_id(),p_expires_at
  ) RETURNING id INTO v_id;
  PERFORM audit.record_event(p_project_id,NULL,'capability.granted','capability_grant',v_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',p_principal_id,'capability_key',p_capability_key,'effect',p_effect,'expires_at',p_expires_at));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.revoke_capability(p_capability_grant_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_grant record;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may revoke capabilities' USING ERRCODE='42501';
  END IF;
  SELECT cg.* INTO v_grant FROM identity.capability_grants cg
  WHERE cg.tenant_id=gneuro_private.api_current_tenant_id() AND cg.id=p_capability_grant_id
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'capability grant not found' USING ERRCODE='P0002'; END IF;
  IF v_grant.revoked_at IS NOT NULL THEN RETURN; END IF;
  UPDATE identity.capability_grants SET revoked_at=clock_timestamp() WHERE id=p_capability_grant_id;
  PERFORM audit.record_event(v_grant.project_id,NULL,'capability.revoked','capability_grant',p_capability_grant_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',v_grant.principal_id,'capability_key',v_grant.capability_key,'effect',v_grant.effect));
END;
$fn$;

CREATE OR REPLACE FUNCTION identity.has_capability(p_capability_key text,p_project_id uuid)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_tenant uuid; v_actor uuid;
BEGIN
  v_tenant := gneuro_private.api_current_tenant_id();
  v_actor := gneuro_private.api_current_principal_id();
  IF v_tenant IS NULL OR v_actor IS NULL OR p_capability_key IS NULL THEN RETURN false; END IF;
  IF p_project_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM core.projects p WHERE p.tenant_id=v_tenant AND p.id=p_project_id
  ) THEN RETURN false; END IF;
  IF EXISTS (
    SELECT 1 FROM identity.capability_grants cg
    WHERE cg.tenant_id=v_tenant AND cg.principal_id=v_actor
      AND cg.capability_key=p_capability_key AND cg.effect='deny'
      AND cg.revoked_at IS NULL AND (cg.expires_at IS NULL OR cg.expires_at>statement_timestamp())
      AND (cg.project_id IS NULL OR cg.project_id=p_project_id)
  ) THEN RETURN false; END IF;
  RETURN EXISTS (
    SELECT 1 FROM identity.capability_grants cg
    WHERE cg.tenant_id=v_tenant AND cg.principal_id=v_actor
      AND cg.capability_key=p_capability_key AND cg.effect='allow'
      AND cg.revoked_at IS NULL AND (cg.expires_at IS NULL OR cg.expires_at>statement_timestamp())
      AND (cg.project_id IS NULL OR cg.project_id=p_project_id)
  );
END;
$fn$;

CREATE OR REPLACE FUNCTION agents.create_persona(p_persona_key text,p_name text,p_description text)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_id uuid;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may create Personas' USING ERRCODE='42501';
  END IF;
  IF p_persona_key IS NULL OR p_persona_key !~ '^[a-z0-9][a-z0-9._-]{0,63}$'
     OR p_name IS NULL OR length(p_name) NOT BETWEEN 1 AND 128
     OR (p_description IS NOT NULL AND length(p_description)>2000) THEN
    RAISE EXCEPTION 'invalid Persona definition' USING ERRCODE='22023';
  END IF;
  INSERT INTO agents.personas (tenant_id,persona_key,name,description,status)
  VALUES (gneuro_private.api_current_tenant_id(),p_persona_key,p_name,p_description,'active')
  RETURNING id INTO v_id;
  PERFORM audit.record_event(NULL,NULL,'persona.created','persona',v_id,'recorded',NULL,NULL,
    jsonb_build_object('persona_key',p_persona_key,'name',p_name));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION agents.create_persona_version(
  p_persona_id uuid,p_prompt_ref text,p_config jsonb
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_persona record; v_version integer; v_checksum text; v_id uuid;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may create Persona versions' USING ERRCODE='42501';
  END IF;
  IF p_prompt_ref IS NULL OR length(p_prompt_ref) NOT BETWEEN 1 AND 512
     OR p_config IS NULL OR jsonb_typeof(p_config)<>'object'
     OR octet_length(p_config::text)>65536
     OR p_config ?| ARRAY['api_key','token','secret','password','authorization'] THEN
    RAISE EXCEPTION 'invalid or sensitive Persona version config' USING ERRCODE='22023';
  END IF;
  SELECT p.* INTO v_persona FROM agents.personas p
  WHERE p.tenant_id=gneuro_private.api_current_tenant_id()
    AND p.id=p_persona_id AND p.status='active'
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'active Persona not found' USING ERRCODE='P0002'; END IF;
  SELECT coalesce(max(pv.version),0)+1 INTO v_version
  FROM agents.persona_versions pv
  WHERE pv.tenant_id=v_persona.tenant_id AND pv.persona_id=p_persona_id;
  v_checksum := encode(extensions.digest(convert_to(
    jsonb_build_object('prompt_ref',p_prompt_ref,'config',p_config)::text,'UTF8'
  ),'sha256'),'hex');
  INSERT INTO agents.persona_versions (
    tenant_id,persona_id,version,prompt_ref,config,checksum,approval_state
  ) VALUES (
    v_persona.tenant_id,p_persona_id,v_version,p_prompt_ref,p_config,v_checksum,'draft'
  ) RETURNING id INTO v_id;
  PERFORM audit.record_event(NULL,NULL,'persona.version_created','persona_version',v_id,'recorded',NULL,NULL,
    jsonb_build_object('persona_id',p_persona_id,'version',v_version,'checksum',v_checksum,'prompt_ref',p_prompt_ref));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION agents.approve_persona_version(p_persona_version_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_version record;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may approve Persona versions' USING ERRCODE='42501';
  END IF;
  SELECT pv.* INTO v_version
  FROM agents.persona_versions pv
  JOIN agents.personas p ON p.tenant_id=pv.tenant_id AND p.id=pv.persona_id
  WHERE pv.tenant_id=gneuro_private.api_current_tenant_id()
    AND pv.id=p_persona_version_id AND pv.approval_state='draft' AND p.status='active'
  FOR UPDATE OF pv;
  IF NOT FOUND THEN RAISE EXCEPTION 'draft Persona version not found' USING ERRCODE='P0002'; END IF;
  UPDATE agents.persona_versions
     SET approval_state='approved',
         approved_by_principal_id=gneuro_private.api_current_principal_id(),
         approved_at=clock_timestamp()
   WHERE id=p_persona_version_id AND tenant_id=v_version.tenant_id;
  PERFORM audit.record_event(NULL,NULL,'persona.version_approved','persona_version',p_persona_version_id,'approved',NULL,NULL,
    jsonb_build_object('persona_id',v_version.persona_id,'version',v_version.version,'checksum',v_version.checksum));
END;
$fn$;

CREATE OR REPLACE FUNCTION agents.create_agent_instance(
  p_principal_id uuid,p_persona_version_id uuid,p_runtime_kind text,p_project_id uuid
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_principal record; v_version record; v_id uuid;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may create Agent Instances' USING ERRCODE='42501';
  END IF;
  IF p_runtime_kind NOT IN ('local','cloud','service','node') THEN
    RAISE EXCEPTION 'invalid Agent Instance runtime kind' USING ERRCODE='22023';
  END IF;
  SELECT p.* INTO v_principal FROM identity.principals p
  WHERE p.tenant_id=gneuro_private.api_current_tenant_id()
    AND p.id=p_principal_id AND p.status='active';
  IF NOT FOUND THEN RAISE EXCEPTION 'active principal not found' USING ERRCODE='P0002'; END IF;
  IF (p_runtime_kind IN ('local','cloud') AND v_principal.principal_type<>'agent')
     OR (p_runtime_kind='service' AND v_principal.principal_type<>'service')
     OR (p_runtime_kind='node' AND v_principal.principal_type<>'node') THEN
    RAISE EXCEPTION 'runtime kind does not match principal type' USING ERRCODE='22023';
  END IF;
  SELECT pv.* INTO v_version FROM agents.persona_versions pv
  WHERE pv.tenant_id=gneuro_private.api_current_tenant_id()
    AND pv.id=p_persona_version_id AND pv.approval_state='approved';
  IF NOT FOUND THEN RAISE EXCEPTION 'approved Persona version required' USING ERRCODE='55000'; END IF;
  IF p_project_id IS NOT NULL AND NOT gneuro_private.api_can_access_project(p_project_id,'admin') THEN
    RAISE EXCEPTION 'project not accessible' USING ERRCODE='42501';
  END IF;
  INSERT INTO agents.agent_instances (
    tenant_id,principal_id,project_id,persona_version_id,runtime_kind,status
  ) VALUES (
    gneuro_private.api_current_tenant_id(),p_principal_id,p_project_id,p_persona_version_id,p_runtime_kind,'provisioning'
  ) RETURNING id INTO v_id;
  PERFORM audit.record_event(p_project_id,NULL,'agent_instance.created','agent_instance',v_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',p_principal_id,'persona_version_id',p_persona_version_id,'runtime_kind',p_runtime_kind));
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION agents.set_agent_instance_status(p_agent_instance_id uuid,p_status text)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_instance record;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may change Agent Instance status' USING ERRCODE='42501';
  END IF;
  IF p_status NOT IN ('provisioning','active','paused','revoked') THEN
    RAISE EXCEPTION 'invalid Agent Instance status' USING ERRCODE='22023';
  END IF;
  SELECT ai.* INTO v_instance FROM agents.agent_instances ai
  WHERE ai.tenant_id=gneuro_private.api_current_tenant_id() AND ai.id=p_agent_instance_id
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Agent Instance not found' USING ERRCODE='P0002'; END IF;
  IF v_instance.status='revoked' AND p_status<>'revoked' THEN
    RAISE EXCEPTION 'revoked Agent Instance is terminal' USING ERRCODE='55000';
  END IF;
  IF v_instance.status=p_status THEN RETURN; END IF;
  UPDATE agents.agent_instances SET status=p_status WHERE id=p_agent_instance_id;
  IF p_status='revoked' THEN
    UPDATE identity.principals SET status='revoked',updated_at=clock_timestamp()
    WHERE tenant_id=v_instance.tenant_id AND id=v_instance.principal_id;
    PERFORM identity.revoke_principal_credentials(v_instance.principal_id);
  END IF;
  PERFORM audit.record_event(v_instance.project_id,NULL,'agent_instance.status_changed','agent_instance',
    p_agent_instance_id,'recorded',NULL,NULL,
    jsonb_build_object('principal_id',v_instance.principal_id,'old_status',v_instance.status,'new_status',p_status));
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.protect_persona_version()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $fn$
BEGIN
  IF TG_OP='DELETE' THEN
    RAISE EXCEPTION 'Persona versions are immutable and cannot be deleted' USING ERRCODE='55000';
  END IF;
  IF OLD.approval_state='draft'
     AND NEW.approval_state='approved'
     AND NEW.id=OLD.id
     AND NEW.tenant_id=OLD.tenant_id
     AND NEW.persona_id=OLD.persona_id
     AND NEW.version=OLD.version
     AND NEW.prompt_ref=OLD.prompt_ref
     AND NEW.config=OLD.config
     AND NEW.checksum=OLD.checksum
     AND NEW.created_at=OLD.created_at
     AND NEW.approved_by_principal_id=gneuro_private.api_current_principal_id()
     AND NEW.approved_at IS NOT NULL THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'Persona version content is immutable; create a new version' USING ERRCODE='55000';
END;
$fn$;

CREATE TRIGGER persona_versions_immutable
BEFORE UPDATE OR DELETE ON agents.persona_versions
FOR EACH ROW EXECUTE FUNCTION gneuro_private.protect_persona_version();

REVOKE ALL ON FUNCTION identity.create_machine_principal(text,text,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.issue_credential(uuid,text,text[],integer) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.resolve_agent_credential(text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.revoke_credential(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.revoke_principal_credentials(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.link_human_account(uuid,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.resolve_human_principal(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.grant_role(uuid,text,uuid,timestamptz) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.revoke_role(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.grant_capability(uuid,uuid,text,text,jsonb,timestamptz) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.revoke_capability(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.has_capability(text,uuid) FROM PUBLIC,anon,authenticated,service_role;

REVOKE ALL ON FUNCTION agents.create_persona(text,text,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION agents.create_persona_version(uuid,text,jsonb) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION agents.approve_persona_version(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION agents.create_agent_instance(uuid,uuid,text,uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION agents.set_agent_instance_status(uuid,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.protect_persona_version() FROM PUBLIC,anon,authenticated,service_role;

GRANT EXECUTE ON FUNCTION identity.create_machine_principal(text,text,text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.issue_credential(uuid,text,text[],integer) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.resolve_agent_credential(text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.revoke_credential(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.revoke_principal_credentials(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.link_human_account(uuid,text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.resolve_human_principal(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.grant_role(uuid,text,uuid,timestamptz) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.revoke_role(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.grant_capability(uuid,uuid,text,text,jsonb,timestamptz) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.revoke_capability(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION identity.has_capability(text,uuid) TO gpneuro_api;

GRANT EXECUTE ON FUNCTION agents.create_persona(text,text,text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION agents.create_persona_version(uuid,text,jsonb) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION agents.approve_persona_version(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION agents.create_agent_instance(uuid,uuid,text,uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION agents.set_agent_instance_status(uuid,text) TO gpneuro_api;
