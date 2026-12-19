-- Rollback-only acceptance test for machine credentials, human roles, capabilities and Persona lifecycle.
-- Run as database administrator on isolated Test project only.

BEGIN;

INSERT INTO identity.principals (tenant_id,principal_key,principal_type,display_name,status)
SELECT id,'human:identity-role-target','human','Identity role target','active'
FROM core.tenants WHERE tenant_key='gp-neuro';
INSERT INTO identity.principals (tenant_id,principal_key,principal_type,display_name,status)
SELECT id,'human:identity-owner-two','human','Second owner test','active'
FROM core.tenants WHERE tenant_key='gp-neuro';

GRANT gpneuro_api_login TO postgres;
SELECT set_config('test.tenant_id',(SELECT id::text FROM core.tenants WHERE tenant_key='gp-neuro'),true);
SELECT set_config('test.owner_id',(SELECT principal_id::text FROM identity.role_bindings WHERE role_key='owner' AND revoked_at IS NULL LIMIT 1),true);
SELECT set_config('test.role_target_id',(SELECT id::text FROM identity.principals WHERE principal_key='human:identity-role-target'),true);
SELECT set_config('test.owner_two_id',(SELECT id::text FROM identity.principals WHERE principal_key='human:identity-owner-two'),true);
SELECT set_config('test.auth_user_id',(SELECT ua.auth_user_id::text
  FROM identity.user_accounts ua JOIN auth.sessions s ON s.user_id=ua.auth_user_id
  WHERE s.not_after IS NULL OR s.not_after>now()
  ORDER BY s.created_at DESC LIMIT 1),true);
SELECT set_config('test.session_id',(SELECT s.id::text FROM auth.sessions s
  WHERE s.user_id=current_setting('test.auth_user_id')::uuid
    AND (s.not_after IS NULL OR s.not_after>now())
  ORDER BY s.created_at DESC LIMIT 1),true);

SET LOCAL ROLE gpneuro_api_login;
SELECT set_config('app.tenant_id',current_setting('test.tenant_id'),true);
SELECT set_config('app.principal_id',current_setting('test.owner_id'),true);
SELECT set_config('app.scopes','[]',true);

DO $human_resolution$
DECLARE v_principal uuid; v_rows integer; v_session record;
BEGIN
  SELECT * INTO v_session FROM gneuro_private.resolve_human_principal(
    current_setting('test.auth_user_id')::uuid,current_setting('test.session_id')::uuid
  );
  IF NOT FOUND OR v_session.principal_type<>'human' OR v_session.status<>'active' THEN
    RAISE EXCEPTION 'Go API human session resolver rejected active mapped session';
  END IF;
  v_principal := identity.link_human_account(current_setting('test.auth_user_id')::uuid,NULL);
  IF v_principal IS NULL THEN RAISE EXCEPTION 'existing human mapping was not returned'; END IF;
END
$human_resolution$;

DO $role_management$
DECLARE v_viewer uuid; v_owner_two uuid; v_owner_one_binding uuid; v_owner_two_binding uuid;
BEGIN
  v_viewer := identity.grant_role(current_setting('test.role_target_id')::uuid,'viewer',NULL,NULL);
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN RAISE EXCEPTION 'owner role unexpectedly missing'; END IF;
  IF v_viewer IS NULL THEN RAISE EXCEPTION 'viewer role was not granted'; END IF;
  PERFORM identity.revoke_role(v_viewer);

  v_owner_two := identity.grant_role(current_setting('test.owner_two_id')::uuid,'owner',NULL,NULL);
  SELECT id INTO v_owner_one_binding FROM identity.role_bindings
  WHERE tenant_id=current_setting('test.tenant_id')::uuid
    AND principal_id=current_setting('test.owner_id')::uuid
    AND role_key='owner' AND revoked_at IS NULL LIMIT 1;
  v_owner_two_binding := v_owner_two;
  PERFORM set_config('test.owner_one_binding',v_owner_one_binding::text,true);
  PERFORM set_config('test.owner_two_binding',v_owner_two_binding::text,true);

  PERFORM set_config('app.principal_id',current_setting('test.owner_two_id'),true);
  PERFORM identity.revoke_role(current_setting('test.owner_one_binding')::uuid);
  BEGIN
    PERFORM identity.revoke_role(current_setting('test.owner_two_binding')::uuid);
    RAISE EXCEPTION 'last owner revocation unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
  PERFORM identity.grant_role(current_setting('test.owner_id')::uuid,'owner',NULL,NULL);
  PERFORM set_config('app.principal_id',current_setting('test.owner_id'),true);
  PERFORM identity.revoke_role(current_setting('test.owner_two_binding')::uuid);
END
$role_management$;

DO $machine_and_persona$
DECLARE
  v_agent uuid; v_node uuid; v_service uuid;
  v_persona uuid; v_draft uuid; v_approved uuid;
  v_agent_instance uuid; v_service_instance uuid; v_node_id uuid;
  v_resolver_agent uuid; v_resolver_instance uuid;
  v_credential uuid; v_token text; v_agent_token text; v_resolver_token text; v_prefix text; v_expiry timestamptz;
  v_res record; v_capability uuid; v_deny uuid; v_second uuid;
BEGIN
  v_agent := identity.create_machine_principal('agent:identity-test-local','agent','Identity Test Local');
  v_node := identity.create_machine_principal('node:identity-test','node','Identity Test Node');
  v_service := identity.create_machine_principal('service:identity-test','service','Identity Test Service');
  BEGIN
    PERFORM identity.grant_role(v_agent,'admin',NULL,NULL);
    RAISE EXCEPTION 'machine principal unexpectedly received human role';
  EXCEPTION WHEN no_data_found THEN NULL;
  END;
  PERFORM set_config('test.agent_id',v_agent::text,true);
  PERFORM set_config('test.node_id',v_node::text,true);
  PERFORM set_config('test.service_id',v_service::text,true);

  PERFORM set_config('app.principal_id',v_agent::text,true);
  PERFORM set_config('app.scopes','["audit:write"]',true);
  PERFORM audit.record_event(NULL,NULL,'test.agent.audit','agent_test',v_agent,
    'recorded',gen_random_uuid(),NULL,'{"source":"identity_test"}'::jsonb);
  PERFORM set_config('app.principal_id',current_setting('test.owner_id'),true);
  PERFORM set_config('app.scopes','[]',true);

  v_persona := agents.create_persona('identity-test-persona','Identity Test Persona','Acceptance fixture');
  v_draft := agents.create_persona_version(v_persona,'prompt://identity-test/v1','{"tone":"precise","language":"ru"}'::jsonb);
  BEGIN
    PERFORM agents.create_agent_instance(v_agent,v_draft,'local',NULL);
    RAISE EXCEPTION 'draft Persona version unexpectedly accepted for Agent Instance';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
  PERFORM agents.approve_persona_version(v_draft);
  v_approved := v_draft;

  PERFORM set_config('test.approved_persona_version_id',v_approved::text,true);

  v_agent_instance := agents.create_agent_instance(v_agent,v_approved,'local',NULL);
  SELECT credential_id,token,token_prefix,expires_at
    INTO v_credential,v_token,v_prefix,v_expiry
  FROM identity.issue_credential(
    v_agent,'agent_bearer',
    ARRAY['models:call','tasks:read','tasks:write','memory:read','memory:write','audit:write','ops:command:submit','knowledge:read','knowledge:write'],
    3600
  );
  v_agent_token := v_token;
  IF length(v_token)<>47 OR left(v_token,4)<>'gpn_' OR v_prefix<>left(v_token,12) THEN
    RAISE EXCEPTION 'issued machine token format/prefix invalid';
  END IF;
  IF EXISTS (SELECT 1 FROM identity.resolve_agent_credential(v_token)) THEN
    RAISE EXCEPTION 'provisioning Agent Instance credential resolved before activation';
  END IF;
  SELECT * INTO v_res FROM identity.resolve_agent_credential('gpn_'||repeat('0',64));
  IF FOUND THEN RAISE EXCEPTION 'invalid credential unexpectedly resolved'; END IF;

  BEGIN
    PERFORM identity.issue_credential(v_agent,'agent_bearer',ARRAY['ops:node:telemetry'],3600);
    RAISE EXCEPTION 'agent credential unexpectedly accepted node-only scope';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;
  PERFORM agents.set_agent_instance_status(v_agent_instance,'active');
  SELECT * INTO v_res FROM identity.resolve_agent_credential(v_token);
  IF NOT FOUND OR v_res.principal_id<>v_agent OR v_res.principal_type<>'agent'
     OR NOT ('models:call'=ANY(v_res.scopes)) THEN
    RAISE EXCEPTION 'active agent credential did not resolve correctly';
  END IF;
  PERFORM agents.set_agent_instance_status(v_agent_instance,'paused');
  IF EXISTS (SELECT 1 FROM identity.resolve_agent_credential(v_token)) THEN
    RAISE EXCEPTION 'paused Agent Instance credential still resolved';
  END IF;
  PERFORM agents.set_agent_instance_status(v_agent_instance,'active');

  v_node_id := ops.register_node(v_node,'identity-test-node','Identity Test Node','android',NULL);
  SELECT credential_id,token INTO v_credential,v_token
  FROM identity.issue_credential(
    v_node,'node_bearer',
    ARRAY['ops:command:read','ops:command:execute','ops:node:telemetry','ops:node:outbox'],
    3600
  );
  IF NOT EXISTS (SELECT 1 FROM identity.resolve_agent_credential(v_token)) THEN
    RAISE EXCEPTION 'enabled node credential did not resolve';
  END IF;
  BEGIN
    PERFORM identity.issue_credential(v_node,'node_bearer',ARRAY['tasks:write'],3600);
    RAISE EXCEPTION 'node credential unexpectedly accepted non-node scope';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;
  PERFORM ops.set_node_enabled(v_node_id,false);
  IF EXISTS (SELECT 1 FROM identity.resolve_agent_credential(v_token)) THEN
    RAISE EXCEPTION 'disabled node credential still resolved';
  END IF;
  PERFORM ops.set_node_enabled(v_node_id,true);
  IF NOT EXISTS (SELECT 1 FROM identity.resolve_agent_credential(v_token)) THEN
    RAISE EXCEPTION 're-enabled node credential did not resolve';
  END IF;
  PERFORM identity.revoke_credential(v_credential);
  IF EXISTS (SELECT 1 FROM identity.resolve_agent_credential(v_token)) THEN
    RAISE EXCEPTION 'revoked node credential still resolved';
  END IF;

  v_service_instance := agents.create_agent_instance(v_service,v_approved,'service',NULL);
  SELECT credential_id,token INTO v_credential,v_token
  FROM identity.issue_credential(v_service,'service_bearer',ARRAY['tasks:read','models:call','audit:write'],3600);
  IF EXISTS (SELECT 1 FROM identity.resolve_agent_credential(v_token)) THEN
    RAISE EXCEPTION 'provisioning service credential resolved before activation';
  END IF;
  PERFORM agents.set_agent_instance_status(v_service_instance,'active');
  IF NOT EXISTS (SELECT 1 FROM identity.resolve_agent_credential(v_token)) THEN
    RAISE EXCEPTION 'active service credential did not resolve';
  END IF;
  PERFORM agents.set_agent_instance_status(v_service_instance,'paused');
  IF EXISTS (SELECT 1 FROM identity.resolve_agent_credential(v_token)) THEN
    RAISE EXCEPTION 'paused service credential still resolved';
  END IF;
  PERFORM agents.set_agent_instance_status(v_service_instance,'revoked');
  IF EXISTS (SELECT 1 FROM identity.resolve_agent_credential(v_token)) THEN
    RAISE EXCEPTION 'revoked service credential still resolved';
  END IF;

  v_resolver_agent := identity.create_machine_principal('agent:identity-resolver-test','agent','Identity Resolver Test');
  v_resolver_instance := agents.create_agent_instance(v_resolver_agent,v_approved,'cloud',NULL);
  SELECT token INTO v_resolver_token FROM identity.issue_credential(
    v_resolver_agent,'agent_bearer',ARRAY['models:call','tasks:read','audit:write'],3600
  );
  PERFORM agents.set_agent_instance_status(v_resolver_instance,'active');
  PERFORM set_config('test.resolver_token',v_resolver_token,true);
  PERFORM set_config('test.resolver_agent_id',v_resolver_agent::text,true);

  v_capability := identity.grant_capability(v_agent,NULL,'models:call','allow','{}'::jsonb,NULL);
  v_second := identity.grant_capability(v_agent,NULL,'models:call','allow','{}'::jsonb,NULL);
  IF v_capability<>v_second THEN RAISE EXCEPTION 'capability grant is not idempotent'; END IF;
  PERFORM set_config('app.principal_id',v_agent::text,true);
  IF NOT identity.has_capability('models:call',NULL) THEN RAISE EXCEPTION 'explicit capability allow not recognized'; END IF;
  PERFORM set_config('app.principal_id',current_setting('test.owner_id'),true);
  v_deny := identity.grant_capability(v_agent,NULL,'models:call','deny','{}'::jsonb,NULL);
  PERFORM set_config('app.principal_id',v_agent::text,true);
  IF identity.has_capability('models:call',NULL) THEN RAISE EXCEPTION 'explicit deny did not override allow'; END IF;
  PERFORM set_config('app.principal_id',current_setting('test.owner_id'),true);
  PERFORM identity.revoke_capability(v_deny);
  PERFORM set_config('app.principal_id',v_agent::text,true);
  IF NOT identity.has_capability('models:call',NULL) THEN RAISE EXCEPTION 'allow did not resume after deny revocation'; END IF;
  PERFORM set_config('app.principal_id',current_setting('test.owner_id'),true);
  PERFORM identity.revoke_capability(v_capability);

  PERFORM agents.set_agent_instance_status(v_agent_instance,'revoked');
  IF EXISTS (SELECT 1 FROM identity.resolve_agent_credential(v_agent_token)) THEN
    RAISE EXCEPTION 'revoked agent credential unexpectedly resolved';
  END IF;

END
$machine_and_persona$;

DO $audit_and_privileges$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM audit.audit_events WHERE action='principal.created') THEN
    RAISE EXCEPTION 'principal creation was not audited';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM audit.audit_events WHERE action='test.agent.audit' AND actor_type='agent') THEN
    RAISE EXCEPTION 'audit.record_event did not derive agent actor_type';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM audit.audit_events WHERE action='credential.issued') THEN
    RAISE EXCEPTION 'credential issuance was not audited';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM audit.audit_events WHERE action='persona.version_approved') THEN
    RAISE EXCEPTION 'Persona approval was not audited';
  END IF;
  IF has_table_privilege('gpneuro_api_login','identity.credentials','INSERT')
     OR has_table_privilege('gpneuro_api_login','identity.credentials','UPDATE')
     OR has_table_privilege('gpneuro_api_login','identity.credentials','DELETE')
     OR has_table_privilege('gpneuro_api_login','identity.credentials','TRUNCATE') THEN
    RAISE EXCEPTION 'runtime role has direct credential DML/TRUNCATE privilege';
  END IF;
END
$audit_and_privileges$;

RESET ROLE;
SELECT set_config('app.tenant_id',current_setting('test.tenant_id'),true);
SELECT set_config('app.principal_id',current_setting('test.resolver_agent_id'),true);
DO $source_audit$
BEGIN
  PERFORM gneuro_private.append_audit_source_event(
    current_setting('test.tenant_id')::uuid,NULL,NULL,current_setting('test.resolver_agent_id')::uuid,
    'test.agent.source_audit','agent_test',current_setting('test.resolver_agent_id')::uuid,'recorded',gen_random_uuid(),NULL,
    'knowledge','ingestion_jobs',gen_random_uuid(),'{"source":"identity_test"}'::jsonb,clock_timestamp()
  );
END
$source_audit$;
SELECT set_config('app.principal_id',current_setting('test.owner_id'),true);
SELECT set_config('test.resolver_token_hash',encode(
  extensions.digest(convert_to(current_setting('test.resolver_token'),'UTF8'),'sha256'),'hex'
),true);

DO $go_agent_resolver$
DECLARE v_principal record;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM audit.audit_events WHERE action='test.agent.source_audit' AND actor_type='agent') THEN
    RAISE EXCEPTION 'source audit helper did not derive agent actor_type';
  END IF;
  SELECT * INTO v_principal FROM gneuro_private.resolve_agent_credential(
    decode(current_setting('test.resolver_token_hash'),'hex')
  );
  IF NOT FOUND OR v_principal.principal_id<>current_setting('test.resolver_agent_id')::uuid
     OR v_principal.principal_type<>'agent' OR v_principal.status<>'active'
     OR v_principal.credential_kind<>'agent_bearer'
     OR NOT ('models:call'=ANY(v_principal.scopes)) THEN
    RAISE EXCEPTION 'Go API hashed agent credential resolver contract failed';
  END IF;
  IF NOT has_function_privilege('gpneuro_api_login','gneuro_private.resolve_agent_credential(bytea)','EXECUTE')
     OR NOT has_function_privilege('gpneuro_api_login','gneuro_private.resolve_human_principal(uuid,uuid)','EXECUTE') THEN
    RAISE EXCEPTION 'Go API identity resolver execute grants missing';
  END IF;
  IF has_function_privilege('gpneuro_api_login','identity.resolve_human_principal(uuid)','EXECUTE') THEN
    RAISE EXCEPTION 'sessionless human resolver must not be executable by API role';
  END IF;
END
$go_agent_resolver$;

REVOKE gpneuro_api_login FROM postgres;

DO $credential_storage$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM identity.credentials WHERE principal_id=current_setting('test.agent_id')::uuid
      AND octet_length(token_hash)=32 AND revoked_at IS NOT NULL) THEN
    RAISE EXCEPTION 'agent credential hash/revocation record missing';
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.columns
      WHERE table_schema='identity' AND table_name='credentials'
        AND column_name IN ('token','raw_token')) THEN
    RAISE EXCEPTION 'raw credential token column must never be stored';
  END IF;
END
$credential_storage$;

DO $persona_immutable$
BEGIN
  BEGIN
    UPDATE agents.persona_versions
    SET config='{"tampered":true}'::jsonb
    WHERE id=current_setting('test.approved_persona_version_id')::uuid;
    RAISE EXCEPTION 'approved Persona version content unexpectedly mutable';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
  BEGIN
    DELETE FROM agents.persona_versions
    WHERE id=current_setting('test.approved_persona_version_id')::uuid;
    RAISE EXCEPTION 'Persona version unexpectedly deletable';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
END
$persona_immutable$;

ROLLBACK;
