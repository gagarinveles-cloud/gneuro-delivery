-- Rollback-only acceptance test for centralized audit API, actor derivation and immutability.
-- Run as database administrator on isolated Test project only.

BEGIN;

INSERT INTO core.tenants (tenant_key,display_name,status)
VALUES ('test-tenant-b-audit','Audit test tenant B','active');

INSERT INTO identity.principals (tenant_id,principal_key,principal_type,display_name,status)
SELECT id,'agent:audit-test','agent','Audit test agent','active'
FROM core.tenants WHERE tenant_key='gp-neuro';

GRANT gpneuro_api_login TO postgres;
SELECT set_config('test.tenant_id',(SELECT id::text FROM core.tenants WHERE tenant_key='gp-neuro'),true);
SELECT set_config('test.tenant_b_id',(SELECT id::text FROM core.tenants WHERE tenant_key='test-tenant-b-audit'),true);
SELECT set_config('test.owner_id',(SELECT principal_id::text FROM identity.role_bindings WHERE role_key='owner' AND revoked_at IS NULL LIMIT 1),true);
SELECT set_config('test.agent_id',(SELECT id::text FROM identity.principals WHERE principal_key='agent:audit-test'),true);

SET LOCAL ROLE gpneuro_api_login;
SELECT set_config('app.tenant_id',current_setting('test.tenant_id'),true);
SELECT set_config('app.principal_id',current_setting('test.owner_id'),true);
SELECT set_config('app.scopes','["audit:write"]',true);

DO $owner_audit$
DECLARE v_id uuid;
BEGIN
  v_id := audit.record_event(
    NULL,NULL,'test.audit.created','test_resource',gen_random_uuid(),
    'recorded',gen_random_uuid(),NULL,'{"source":"acceptance-test"}'::jsonb
  );
  PERFORM set_config('test.owner_event_id',v_id::text,true);
  IF (SELECT actor_type FROM audit.audit_events WHERE id=v_id)<>'human' THEN
    RAISE EXCEPTION 'audit actor type was not derived from principal';
  END IF;

  BEGIN
    PERFORM audit.record_event(
      NULL,NULL,'test.audit.secret','test_resource',NULL,
      'recorded',NULL,NULL,'{"token":"should-not-be-stored"}'::jsonb
    );
    RAISE EXCEPTION 'sensitive audit metadata unexpectedly accepted';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;
END
$owner_audit$;

SELECT set_config('app.principal_id',current_setting('test.agent_id'),true);
SELECT set_config('app.scopes','["audit:write"]',true);
DO $agent_audit$
DECLARE v_id uuid;
BEGIN
  v_id := audit.record_event(
    NULL,NULL,'test.audit.agent','test_resource',NULL,
    'recorded',NULL,NULL,'{"source":"agent-test"}'::jsonb
  );
  PERFORM set_config('test.agent_event_id',v_id::text,true);
  IF (SELECT count(*) FROM audit.audit_events)<>1 THEN
    RAISE EXCEPTION 'agent should see only its own audit event';
  END IF;
  IF EXISTS (
    SELECT 1 FROM audit.audit_events WHERE actor_principal_id<>current_setting('test.agent_id')::uuid
  ) THEN RAISE EXCEPTION 'agent can read another principal audit event'; END IF;
END
$agent_audit$;

SELECT set_config('app.tenant_id',current_setting('test.tenant_b_id'),true);
DO $cross_tenant$
BEGIN
  IF (SELECT count(*) FROM audit.audit_events)<>0 THEN
    RAISE EXCEPTION 'cross-tenant audit events visible';
  END IF;
END
$cross_tenant$;

RESET ROLE;
REVOKE gpneuro_api_login FROM postgres;

DO $immutable_test$
BEGIN
  BEGIN
    UPDATE audit.audit_events SET action='tampered';
    RAISE EXCEPTION 'audit event update unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
  BEGIN
    DELETE FROM audit.audit_events;
    RAISE EXCEPTION 'audit event delete unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
  IF has_table_privilege('gpneuro_api_login','audit.audit_events','INSERT')
     OR has_table_privilege('gpneuro_api_login','audit.audit_events','UPDATE')
     OR has_table_privilege('gpneuro_api_login','audit.audit_events','DELETE')
     OR has_table_privilege('gpneuro_api_login','audit.audit_events','TRUNCATE') THEN
    RAISE EXCEPTION 'runtime role has direct audit table DML/TRUNCATE privilege';
  END IF;
END
$immutable_test$;

ROLLBACK;
