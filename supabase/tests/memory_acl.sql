-- Rollback-only acceptance test for provenance-aware memory ACL and immutable history.
-- Run as database administrator on isolated Test project only.

BEGIN;

INSERT INTO core.tenants (tenant_key,display_name,status)
VALUES ('test-tenant-b-memory','Memory test tenant B','active');

INSERT INTO core.projects (tenant_id,project_key,name,status)
SELECT id,'memory-test-project','Memory test project','active'
FROM core.tenants WHERE tenant_key='gp-neuro';

INSERT INTO identity.principals (tenant_id,principal_key,principal_type,display_name,status)
SELECT id,'agent:memory-test','agent','Memory test agent','active'
FROM core.tenants WHERE tenant_key='gp-neuro';

INSERT INTO identity.principals (tenant_id,principal_key,principal_type,display_name,status)
SELECT id,'human:memory-reviewer','human','Memory reviewer','active'
FROM core.tenants WHERE tenant_key='gp-neuro';

INSERT INTO identity.role_bindings (
  tenant_id,principal_id,role_key,project_id,granted_by_principal_id,grant_source
)
SELECT p.tenant_id,p.id,'admin',NULL,owner.principal_id,'memory_acl_test'
FROM identity.principals p
JOIN identity.role_bindings owner ON owner.role_key='owner' AND owner.revoked_at IS NULL
WHERE p.principal_key='human:memory-reviewer';

GRANT gpneuro_api_login TO postgres;
SELECT set_config('test.tenant_id',(SELECT id::text FROM core.tenants WHERE tenant_key='gp-neuro'),true);
SELECT set_config('test.tenant_b_id',(SELECT id::text FROM core.tenants WHERE tenant_key='test-tenant-b-memory'),true);
SELECT set_config('test.project_id',(SELECT id::text FROM core.projects WHERE project_key='memory-test-project'),true);
SELECT set_config('test.owner_id',(SELECT principal_id::text FROM identity.role_bindings WHERE role_key='owner' AND revoked_at IS NULL LIMIT 1),true);
SELECT set_config('test.agent_id',(SELECT id::text FROM identity.principals WHERE principal_key='agent:memory-test'),true);
SELECT set_config('test.reviewer_id',(SELECT id::text FROM identity.principals WHERE principal_key='human:memory-reviewer'),true);

SET LOCAL ROLE gpneuro_api_login;
SELECT set_config('app.tenant_id',current_setting('test.tenant_id'),true);
SELECT set_config('app.principal_id',current_setting('test.owner_id'),true);
SELECT set_config('app.scopes','["memory:system:write","memory:system:grant","memory:system:review"]',true);

DO $create_items$
DECLARE
  v_item uuid;
  v_version uuid;
  v_grant uuid;
BEGIN
  SELECT memory_item_id,memory_version_id INTO v_item,v_version
  FROM memory.create_memory_item('tenant',NULL,NULL,'tenant-memory','internal',0.900,
    'tenant shared memory','plain_text','[]'::jsonb);
  PERFORM set_config('test.tenant_item_id',v_item::text,true);
  PERFORM set_config('test.tenant_version_id',v_version::text,true);

  SELECT memory_item_id,memory_version_id INTO v_item,v_version
  FROM memory.create_memory_item('project',current_setting('test.project_id')::uuid,NULL,'project-memory','internal',0.800,
    'project memory','markdown','[]'::jsonb);
  PERFORM set_config('test.project_item_id',v_item::text,true);
  PERFORM set_config('test.project_version_id',v_version::text,true);

  SELECT memory_item_id,memory_version_id INTO v_item,v_version
  FROM memory.create_memory_item('tenant',NULL,NULL,'restricted-memory','restricted',0.950,
    'restricted content','plain_text','[]'::jsonb);
  PERFORM set_config('test.restricted_item_id',v_item::text,true);
  PERFORM set_config('test.restricted_version_id',v_version::text,true);

  SELECT memory_item_id,memory_version_id INTO v_item,v_version
  FROM memory.create_memory_item('principal',NULL,current_setting('test.agent_id')::uuid,'agent-private-memory','internal',0.700,
    'agent private memory','plain_text','[]'::jsonb);
  PERFORM set_config('test.principal_item_id',v_item::text,true);
  PERFORM set_config('test.principal_version_id',v_version::text,true);

  SELECT memory_item_id,memory_version_id INTO v_item,v_version
  FROM memory.create_memory_item('system',NULL,NULL,'system-memory','restricted',0.990,
    'system-level memory','markdown','[]'::jsonb);
  PERFORM set_config('test.system_item_id',v_item::text,true);
  PERFORM set_config('test.system_version_id',v_version::text,true);

  SELECT memory.grant_memory_access(
    current_setting('test.restricted_item_id')::uuid,
    current_setting('test.agent_id')::uuid,'read',NULL
  ) INTO v_grant;
  PERFORM set_config('test.restricted_grant_id',v_grant::text,true);

  SELECT memory.grant_memory_access(
    current_setting('test.system_item_id')::uuid,
    current_setting('test.agent_id')::uuid,'read',NULL
  ) INTO v_grant;
  PERFORM set_config('test.system_grant_id',v_grant::text,true);

  BEGIN
    PERFORM memory.grant_memory_access(
      current_setting('test.tenant_item_id')::uuid,
      current_setting('test.owner_id')::uuid,'read',NULL
    );
    RAISE EXCEPTION 'self-grant unexpectedly succeeded';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;
END
$create_items$;

DO $owner_read$
BEGIN
  IF (SELECT count(*) FROM memory.memory_items) <> 4 THEN
    RAISE EXCEPTION 'owner should see tenant, project, restricted and system items, but not agent-private item';
  END IF;
  IF NOT gneuro_private.api_can_access_memory_item(current_setting('test.system_item_id')::uuid,'read') THEN
    RAISE EXCEPTION 'system memory creator cannot read own item';
  END IF;
END
$owner_read$;

SELECT set_config('app.principal_id',current_setting('test.agent_id'),true);
SELECT set_config('app.scopes','["memory:write"]',true);

DO $agent_read$
DECLARE v_new_version uuid;
DECLARE v_snapshot uuid;
BEGIN
  IF (SELECT count(*) FROM memory.memory_items) <> 3 THEN
    RAISE EXCEPTION 'agent must see only granted restricted/system and own principal memory';
  END IF;
  IF gneuro_private.api_can_access_memory_item(current_setting('test.tenant_item_id')::uuid,'read') THEN
    RAISE EXCEPTION 'agent can read ungranted tenant memory';
  END IF;
  IF gneuro_private.api_can_access_memory_item(current_setting('test.project_item_id')::uuid,'read') THEN
    RAISE EXCEPTION 'agent can read ungranted project memory';
  END IF;
  IF NOT gneuro_private.api_can_access_memory_item(current_setting('test.principal_item_id')::uuid,'read') THEN
    RAISE EXCEPTION 'agent cannot read own principal memory';
  END IF;
  IF (SELECT count(*) FROM memory.memory_grants) <> 2 THEN
    RAISE EXCEPTION 'agent cannot see its two explicit memory grants';
  END IF;

  v_new_version := memory.append_memory_version(
    current_setting('test.principal_item_id')::uuid,
    'agent private memory v2','plain_text','[]'::jsonb,0.750
  );
  PERFORM set_config('test.agent_version_v2',v_new_version::text,true);

  v_snapshot := memory.create_context_snapshot(
    NULL,NULL,
    '{"purpose":"acl-test","included":["system","principal"]}'::jsonb,
    jsonb_build_array(
      jsonb_build_object('memory_item_id',current_setting('test.system_item_id'),'memory_version_id',current_setting('test.system_version_id')),
      jsonb_build_object('memory_item_id',current_setting('test.principal_item_id'),'memory_version_id',v_new_version::text)
    ),
    'test-policy-v1'
  );
  PERFORM set_config('test.snapshot_id',v_snapshot::text,true);
  IF (SELECT count(*) FROM memory.context_snapshots WHERE id=v_snapshot) <> 1 THEN
    RAISE EXCEPTION 'agent cannot read its own context snapshot';
  END IF;

  BEGIN
    PERFORM memory.create_context_snapshot(
      NULL,NULL,'{"purpose":"should-fail"}'::jsonb,
      jsonb_build_array(jsonb_build_object(
        'memory_item_id',current_setting('test.tenant_item_id'),
        'memory_version_id',current_setting('test.tenant_version_id')
      )),
      'test-policy-v1'
    );
    RAISE EXCEPTION 'snapshot accepted inaccessible memory reference';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END
$agent_read$;

SELECT set_config('app.principal_id',current_setting('test.owner_id'),true);
SELECT set_config('app.scopes','["memory:system:write","memory:system:grant","memory:system:review"]',true);

DO $owner_mutations$
DECLARE v_new_version uuid;
BEGIN
  v_new_version := memory.append_memory_version(
    current_setting('test.tenant_item_id')::uuid,
    'tenant shared memory v2','plain_text','[]'::jsonb,0.910
  );
  PERFORM set_config('test.tenant_version_v2',v_new_version::text,true);

  BEGIN
    PERFORM memory.review_memory_item(
      current_setting('test.tenant_item_id')::uuid,
      v_new_version,'approved','self review attempt'
    );
    RAISE EXCEPTION 'memory author reviewed own version';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  PERFORM memory.revoke_memory_access(current_setting('test.system_grant_id')::uuid);
  IF EXISTS (
    SELECT 1 FROM memory.memory_grants
    WHERE id=current_setting('test.system_grant_id')::uuid AND revoked_at IS NULL
  ) THEN RAISE EXCEPTION 'memory grant revocation failed'; END IF;

END
$owner_mutations$;

SELECT set_config('app.principal_id',current_setting('test.reviewer_id'),true);
SELECT set_config('app.scopes','[]',true);
DO $review_test$
BEGIN
  PERFORM memory.review_memory_item(
    current_setting('test.tenant_item_id')::uuid,
    current_setting('test.tenant_version_v2')::uuid,
    'approved','independent reviewer approval'
  );
  IF (SELECT review_state FROM memory.memory_items
      WHERE id=current_setting('test.tenant_item_id')::uuid) <> 'approved' THEN
    RAISE EXCEPTION 'memory review state was not updated';
  END IF;
END
$review_test$;

SELECT set_config('app.principal_id',current_setting('test.agent_id'),true);
SELECT set_config('app.scopes','["memory:write"]',true);
DO $revoked_test$
BEGIN
  IF gneuro_private.api_can_access_memory_item(current_setting('test.system_item_id')::uuid,'read') THEN
    RAISE EXCEPTION 'revoked system memory grant still allows access';
  END IF;
  IF NOT gneuro_private.api_can_access_memory_item(current_setting('test.restricted_item_id')::uuid,'read') THEN
    RAISE EXCEPTION 'unrevoked restricted memory grant was lost';
  END IF;
END
$revoked_test$;

SELECT set_config('app.principal_id',current_setting('test.owner_id'),true);
SELECT set_config('app.scopes','["memory:system:write","memory:system:grant","memory:system:review"]',true);
SELECT set_config('test.system_grant_new',
  memory.grant_memory_access(
    current_setting('test.system_item_id')::uuid,
    current_setting('test.agent_id')::uuid,'read',NULL
  )::text,true);
SELECT set_config('app.principal_id',current_setting('test.agent_id'),true);
SELECT set_config('app.scopes','["memory:write"]',true);
DO $regrant_test$
BEGIN
  IF NOT gneuro_private.api_can_access_memory_item(current_setting('test.system_item_id')::uuid,'read') THEN
    RAISE EXCEPTION 'regrant after revocation did not restore memory access';
  END IF;
END
$regrant_test$;

SELECT set_config('app.tenant_id',current_setting('test.tenant_b_id'),true);
DO $cross_tenant$
BEGIN
  IF (SELECT count(*) FROM memory.memory_items) <> 0 THEN
    RAISE EXCEPTION 'cross-tenant memory items visible';
  END IF;
END
$cross_tenant$;

RESET ROLE;
REVOKE gpneuro_api_login FROM postgres;

DO $immutable_test$
BEGIN
  BEGIN
    UPDATE memory.memory_events SET event_type='tampered' WHERE memory_item_id=current_setting('test.tenant_item_id')::uuid;
    RAISE EXCEPTION 'memory event update unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
  BEGIN
    DELETE FROM memory.memory_item_versions WHERE memory_item_id=current_setting('test.tenant_item_id')::uuid;
    RAISE EXCEPTION 'memory version delete unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
  BEGIN
    UPDATE memory.memory_item_reviews SET notes='tampered';
    RAISE EXCEPTION 'memory review update unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
  BEGIN
    UPDATE memory.context_snapshots SET policy_version='tampered';
    RAISE EXCEPTION 'context snapshot update unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
  BEGIN
    UPDATE memory.memory_grants SET permission='update'
    WHERE id=current_setting('test.restricted_grant_id')::uuid;
    RAISE EXCEPTION 'memory grant mutation beyond revocation unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
  BEGIN
    DELETE FROM memory.memory_grants WHERE id=current_setting('test.restricted_grant_id')::uuid;
    RAISE EXCEPTION 'memory grant delete unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
END
$immutable_test$;

ROLLBACK;
