-- Repeatable rollback-only RLS acceptance test for the Test identity foundation.
-- Run as database administrator on the isolated Test project only.
-- Every synthetic row and temporary grant is rolled back.

BEGIN;

INSERT INTO core.tenants (tenant_key,display_name,status,is_system)
VALUES ('test-tenant-b-rls','Test tenant B','active',false);

INSERT INTO core.projects (tenant_id,project_key,name,status)
SELECT id,'project-a-rls','Project A','active'
FROM core.tenants WHERE tenant_key='gp-neuro';

INSERT INTO core.projects (tenant_id,project_key,name,status)
SELECT id,'project-b-rls','Project B','active'
FROM core.tenants WHERE tenant_key='test-tenant-b-rls';

INSERT INTO identity.principals (tenant_id,principal_key,principal_type,display_name,status)
SELECT id,'agent:rls-test','agent','RLS test agent','active'
FROM core.tenants WHERE tenant_key='gp-neuro';

INSERT INTO identity.credentials (tenant_id,principal_id,credential_kind,token_prefix,token_hash,scopes)
SELECT p.tenant_id,p.id,'agent_bearer','gpn_',decode(repeat('ef',32),'hex'),ARRAY['tasks:read','memory:read']
FROM identity.principals p WHERE p.principal_key='agent:rls-test';

-- Temporary grants permit this SQL admin session to SET ROLE to the NOLOGIN runtime role.
GRANT gpneuro_api_login TO postgres;
GRANT SELECT ON identity.credentials TO gpneuro_api;

SELECT set_config('test.tenant_id',(SELECT id::text FROM core.tenants WHERE tenant_key='gp-neuro'),true);
SELECT set_config('test.tenant_b_id',(SELECT id::text FROM core.tenants WHERE tenant_key='test-tenant-b-rls'),true);
SELECT set_config('test.project_a',(SELECT id::text FROM core.projects WHERE project_key='project-a-rls'),true);
SELECT set_config('test.project_b',(SELECT id::text FROM core.projects WHERE project_key='project-b-rls'),true);
SELECT set_config('test.owner_principal',(
  SELECT p.id::text FROM identity.principals p
  JOIN identity.role_bindings rb ON rb.principal_id=p.id AND rb.tenant_id=p.tenant_id
  WHERE rb.role_key='owner' AND rb.revoked_at IS NULL LIMIT 1
),true);
SELECT set_config('test.viewer_principal',(
  SELECT p.id::text FROM identity.principals p
  JOIN identity.role_bindings rb ON rb.principal_id=p.id AND rb.tenant_id=p.tenant_id
  WHERE rb.role_key='viewer' AND rb.revoked_at IS NULL LIMIT 1
),true);
SELECT set_config('test.auth_user_id',(
  SELECT u.id::text FROM auth.users u JOIN auth.sessions s ON s.user_id=u.id LIMIT 1
),true);
SELECT set_config('test.session_id',(
  SELECT s.id::text FROM auth.sessions s JOIN auth.users u ON u.id=s.user_id LIMIT 1
),true);

SET LOCAL ROLE gpneuro_api_login;
SELECT set_config('app.tenant_id',current_setting('test.tenant_id'),true);
SELECT set_config('app.principal_id',current_setting('test.owner_principal'),true);

DO $owner_test$
BEGIN
  IF (SELECT count(*) FROM core.tenants) <> 1 THEN RAISE EXCEPTION 'owner tenant RLS failed'; END IF;
  IF (SELECT count(*) FROM core.projects) <> 1 THEN RAISE EXCEPTION 'owner project RLS failed'; END IF;
  IF (SELECT count(*) FROM identity.principals) <> 4 THEN RAISE EXCEPTION 'owner principals RLS failed'; END IF;
  IF (SELECT count(*) FROM identity.user_accounts) <> 3 THEN RAISE EXCEPTION 'owner user_accounts RLS failed'; END IF;
  IF (SELECT count(*) FROM identity.role_bindings) <> 3 THEN RAISE EXCEPTION 'owner role_bindings RLS failed'; END IF;
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN RAISE EXCEPTION 'owner role helper failed'; END IF;
  IF NOT gneuro_private.api_can_access_project(current_setting('test.project_a')::uuid,'viewer') THEN RAISE EXCEPTION 'valid tenant project denied'; END IF;
  IF gneuro_private.api_can_access_project(current_setting('test.project_b')::uuid,'viewer') THEN RAISE EXCEPTION 'cross-tenant project allowed'; END IF;
  IF gneuro_private.api_can_access_project(gen_random_uuid(),'viewer') THEN RAISE EXCEPTION 'nonexistent project allowed'; END IF;
  IF (SELECT count(*) FROM gneuro_private.resolve_human_principal(
    current_setting('test.auth_user_id')::uuid,current_setting('test.session_id')::uuid
  )) <> 1 THEN RAISE EXCEPTION 'human session resolver failed'; END IF;
  IF (SELECT count(*) FROM gneuro_private.resolve_agent_credential(decode(repeat('ef',32),'hex'))) <> 1 THEN
    RAISE EXCEPTION 'agent credential resolver failed';
  END IF;
  IF (SELECT count(*) FROM identity.credentials) <> 0 THEN
    RAISE EXCEPTION 'credentials default-deny policy failed';
  END IF;
  BEGIN
    PERFORM count(*) FROM identity.legacy_source_map;
    RAISE EXCEPTION 'legacy source map direct read unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END
$owner_test$;

SELECT set_config('app.principal_id',current_setting('test.viewer_principal'),true);
DO $viewer_test$
BEGIN
  IF (SELECT count(*) FROM identity.principals) <> 1 THEN RAISE EXCEPTION 'viewer saw principals outside self'; END IF;
  IF (SELECT count(*) FROM identity.user_accounts) <> 1 THEN RAISE EXCEPTION 'viewer saw user_accounts outside self'; END IF;
  IF (SELECT count(*) FROM identity.role_bindings) <> 1 THEN RAISE EXCEPTION 'viewer saw role_bindings outside self'; END IF;
  IF (SELECT count(*) FROM core.projects) <> 1 THEN RAISE EXCEPTION 'viewer cannot read tenant project'; END IF;
  IF gneuro_private.api_has_tenant_role('owner') THEN RAISE EXCEPTION 'viewer passed owner check'; END IF;
END
$viewer_test$;

SELECT set_config('app.tenant_id',current_setting('test.tenant_b_id'),true);
DO $cross_tenant_test$
BEGIN
  IF (SELECT count(*) FROM core.tenants) <> 0 THEN RAISE EXCEPTION 'cross-tenant tenant row visible without membership'; END IF;
  IF (SELECT count(*) FROM core.projects) <> 0 THEN RAISE EXCEPTION 'cross-tenant project visible'; END IF;
  IF (SELECT count(*) FROM identity.principals) <> 0 THEN RAISE EXCEPTION 'cross-tenant principal row visible'; END IF;
END
$cross_tenant_test$;

RESET ROLE;
REVOKE gpneuro_api_login FROM postgres;

DO $credential_usage$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM identity.credentials
    WHERE token_hash=decode(repeat('ef',32),'hex') AND last_used_at IS NOT NULL
  ) THEN RAISE EXCEPTION 'agent credential last_used_at not updated'; END IF;
END
$credential_usage$;

ROLLBACK;
