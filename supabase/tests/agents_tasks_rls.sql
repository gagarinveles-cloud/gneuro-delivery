-- Rollback-only acceptance test for agent registry, task leases and conversation ACL.
-- Run as database administrator on isolated Test project only.

BEGIN;

INSERT INTO core.tenants (tenant_key,display_name,status)
VALUES ('test-tenant-b-tasks','Test tenant B','active');

INSERT INTO core.projects (tenant_id,project_key,name,status)
SELECT id,'task-project-a','Task test project A','active' FROM core.tenants WHERE tenant_key='gp-neuro';
INSERT INTO core.projects (tenant_id,project_key,name,status)
SELECT id,'task-project-b','Task test project B','active' FROM core.tenants WHERE tenant_key='test-tenant-b-tasks';

INSERT INTO identity.principals (tenant_id,principal_key,principal_type,display_name,status)
SELECT id,'agent:task-rls-test','agent','Task test agent','active' FROM core.tenants WHERE tenant_key='gp-neuro';

INSERT INTO agents.personas (tenant_id,persona_key,name,status)
SELECT id,'task-test-persona','Task test persona','active' FROM core.tenants WHERE tenant_key='gp-neuro';

INSERT INTO agents.persona_versions (
  tenant_id,persona_id,version,prompt_ref,config,checksum,approval_state,approved_by_principal_id,approved_at
)
SELECT p.tenant_id,p.id,1,'test://persona/v1','{}','test-checksum','approved',
       (SELECT principal_id FROM identity.role_bindings WHERE role_key='owner' AND revoked_at IS NULL LIMIT 1),
       statement_timestamp()
FROM agents.personas p WHERE p.persona_key='task-test-persona';

INSERT INTO agents.agent_instances (tenant_id,principal_id,project_id,persona_version_id,runtime_kind,status)
SELECT p.tenant_id,p.id,pr.id,pv.id,'local','active'
FROM identity.principals p
JOIN core.projects pr ON pr.project_key='task-project-a'
JOIN agents.persona_versions pv ON pv.tenant_id=p.tenant_id
JOIN agents.personas ps ON ps.id=pv.persona_id AND ps.persona_key='task-test-persona'
WHERE p.principal_key='agent:task-rls-test';

INSERT INTO tasks.tasks (
  tenant_id,project_id,created_by_principal_id,assigned_principal_id,title,status
)
SELECT pr.tenant_id,pr.id,
       (SELECT principal_id FROM identity.role_bindings WHERE role_key='owner' AND revoked_at IS NULL LIMIT 1),
       p.id,'Assigned test task','queued'
FROM core.projects pr
JOIN identity.principals p ON p.principal_key='agent:task-rls-test'
WHERE pr.project_key='task-project-a';

INSERT INTO tasks.tasks (
  tenant_id,project_id,created_by_principal_id,title,status
)
SELECT pr.tenant_id,pr.id,
       (SELECT principal_id FROM identity.role_bindings WHERE role_key='owner' AND revoked_at IS NULL LIMIT 1),
       'Unassigned test task','queued'
FROM core.projects pr WHERE pr.project_key='task-project-a';

INSERT INTO tasks.task_steps (tenant_id,project_id,task_id,ordinal,step_key,status,assigned_principal_id)
SELECT t.tenant_id,t.project_id,t.id,1,'first','queued',t.assigned_principal_id
FROM tasks.tasks t WHERE t.title='Assigned test task';

INSERT INTO tasks.conversations (tenant_id,project_id,conversation_key,created_by_principal_id)
SELECT pr.tenant_id,pr.id,'task-test-conversation',
       (SELECT principal_id FROM identity.role_bindings WHERE role_key='owner' AND revoked_at IS NULL LIMIT 1)
FROM core.projects pr WHERE pr.project_key='task-project-a';

INSERT INTO tasks.conversation_members (tenant_id,conversation_id,principal_id,member_role)
SELECT c.tenant_id,c.id,rb.principal_id,'owner'
FROM tasks.conversations c
JOIN identity.role_bindings rb ON rb.role_key='owner' AND rb.revoked_at IS NULL
WHERE c.conversation_key='task-test-conversation';

INSERT INTO tasks.conversation_members (tenant_id,conversation_id,principal_id,member_role)
SELECT c.tenant_id,c.id,p.id,'participant'
FROM tasks.conversations c
JOIN identity.principals p ON p.principal_key='agent:task-rls-test'
WHERE c.conversation_key='task-test-conversation';

GRANT gpneuro_api_login TO postgres;
SELECT set_config('test.tenant_id',(SELECT id::text FROM core.tenants WHERE tenant_key='gp-neuro'),true);
SELECT set_config('test.tenant_b_id',(SELECT id::text FROM core.tenants WHERE tenant_key='test-tenant-b-tasks'),true);
SELECT set_config('test.project_id',(SELECT id::text FROM core.projects WHERE project_key='task-project-a'),true);
SELECT set_config('test.project_b_id',(SELECT id::text FROM core.projects WHERE project_key='task-project-b'),true);
SELECT set_config('test.owner_id',(SELECT principal_id::text FROM identity.role_bindings WHERE role_key='owner' AND revoked_at IS NULL LIMIT 1),true);
SELECT set_config('test.viewer_id',(SELECT principal_id::text FROM identity.role_bindings WHERE role_key='viewer' AND revoked_at IS NULL LIMIT 1),true);
SELECT set_config('test.agent_id',(SELECT id::text FROM identity.principals WHERE principal_key='agent:task-rls-test'),true);
SELECT set_config('test.task_id',(SELECT id::text FROM tasks.tasks WHERE title='Assigned test task'),true);
SELECT set_config('test.unassigned_task_id',(SELECT id::text FROM tasks.tasks WHERE title='Unassigned test task'),true);
SELECT set_config('test.step_id',(SELECT id::text FROM tasks.task_steps WHERE step_key='first'),true);
SELECT set_config('test.conversation_id',(SELECT id::text FROM tasks.conversations WHERE conversation_key='task-test-conversation'),true);
SELECT set_config('test.persona_version_id',(SELECT id::text FROM agents.persona_versions WHERE checksum='test-checksum'),true);

SET LOCAL ROLE gpneuro_api_login;
SELECT set_config('app.tenant_id',current_setting('test.tenant_id'),true);
SELECT set_config('app.principal_id',current_setting('test.owner_id'),true);

DO $owner_test$
BEGIN
  IF (SELECT count(*) FROM tasks.tasks) <> 2 THEN RAISE EXCEPTION 'owner task visibility failed'; END IF;
  IF (SELECT count(*) FROM agents.agent_instances) <> 1 THEN RAISE EXCEPTION 'owner agent instance visibility failed'; END IF;
  IF (SELECT count(*) FROM agents.persona_versions) <> 1 THEN RAISE EXCEPTION 'owner persona version visibility failed'; END IF;
END
$owner_test$;

SELECT set_config('app.principal_id',current_setting('test.agent_id'),true);
DO $agent_test$
DECLARE
  n integer;
  v_token bigint;
  v_expiry timestamptz;
BEGIN
  IF (SELECT count(*) FROM tasks.tasks) <> 1 THEN RAISE EXCEPTION 'agent saw unassigned task'; END IF;
  IF (SELECT count(*) FROM tasks.task_steps) <> 1 THEN RAISE EXCEPTION 'agent cannot read assigned task step'; END IF;
  IF (SELECT count(*) FROM agents.agent_instances) <> 1 THEN RAISE EXCEPTION 'agent cannot read own instance'; END IF;
  IF (SELECT count(*) FROM agents.persona_versions WHERE id=current_setting('test.persona_version_id')::uuid) <> 1 THEN
    RAISE EXCEPTION 'agent cannot read its pinned persona version';
  END IF;
  IF (SELECT count(*) FROM agents.personas WHERE persona_key='task-test-persona') <> 1 THEN
    RAISE EXCEPTION 'agent cannot read its pinned persona';
  END IF;
  IF gneuro_private.api_can_access_task(current_setting('test.unassigned_task_id')::uuid,'viewer') THEN
    RAISE EXCEPTION 'agent can access unassigned task';
  END IF;

  PERFORM set_config('app.scopes','[]',true);
  BEGIN
    PERFORM tasks.claim_task(current_setting('test.task_id')::uuid,60);
    RAISE EXCEPTION 'task claim without scope unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO tasks.task_artifacts (
      tenant_id,project_id,task_id,created_by_principal_id,artifact_type,object_key,sha256
    ) VALUES (
      current_setting('test.tenant_id')::uuid,
      current_setting('test.project_id')::uuid,
      current_setting('test.task_id')::uuid,
      current_setting('test.agent_id')::uuid,
      'test','test-artifact-denied','test-sha256'
    );
    RAISE EXCEPTION 'artifact insert without scope unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO tasks.conversation_messages (
      tenant_id,project_id,conversation_id,sender_principal_id,message_type,body
    ) VALUES (
      current_setting('test.tenant_id')::uuid,
      current_setting('test.project_id')::uuid,
      current_setting('test.conversation_id')::uuid,
      NULL,'message','message without scope'
    );
    RAISE EXCEPTION 'conversation message insert without scope unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO tasks.task_events (
      tenant_id,project_id,task_id,actor_principal_id,event_type
    ) VALUES (
      current_setting('test.tenant_id')::uuid,
      current_setting('test.project_id')::uuid,
      current_setting('test.task_id')::uuid,
      current_setting('test.agent_id')::uuid,'forbidden_direct_event'
    );
    RAISE EXCEPTION 'direct task event insert unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  PERFORM set_config('app.scopes','["tasks:claim","tasks:renew","tasks:complete","tasks:artifact:write","conversations:write"]',true);

  UPDATE tasks.tasks SET title='agent direct update' WHERE id=current_setting('test.task_id')::uuid;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 0 THEN RAISE EXCEPTION 'agent direct task update was not denied'; END IF;

  UPDATE tasks.task_steps SET status='running' WHERE id=current_setting('test.step_id')::uuid;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 0 THEN RAISE EXCEPTION 'agent direct step update was not denied'; END IF;

  SELECT fencing_token,lease_expires_at INTO v_token,v_expiry
  FROM tasks.claim_task(current_setting('test.task_id')::uuid,60);
  IF v_token <> 1 OR v_expiry <= statement_timestamp() THEN RAISE EXCEPTION 'task lease claim failed'; END IF;
  IF (SELECT count(*) FROM tasks.task_leases WHERE task_id=current_setting('test.task_id')::uuid) <> 1 THEN
    RAISE EXCEPTION 'task lease row missing';
  END IF;

  BEGIN
    PERFORM tasks.complete_task(current_setting('test.task_id')::uuid,v_token+1,'succeeded','{}');
    RAISE EXCEPTION 'stale fencing token was accepted';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;

  PERFORM set_config('app.scopes','["tasks:claim"]',true);
  BEGIN
    PERFORM tasks.renew_task_lease(current_setting('test.task_id')::uuid,v_token,60);
    RAISE EXCEPTION 'lease renewal without scope unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  PERFORM set_config('app.scopes','["tasks:claim","tasks:renew","tasks:complete","tasks:artifact:write","conversations:write"]',true);
  PERFORM tasks.renew_task_lease(current_setting('test.task_id')::uuid,v_token,60);

  PERFORM set_config('app.scopes','["tasks:claim","tasks:renew"]',true);
  BEGIN
    PERFORM tasks.complete_task(current_setting('test.task_id')::uuid,v_token,'succeeded','{"ok":true}');
    RAISE EXCEPTION 'task completion without scope unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  PERFORM set_config('app.scopes','["tasks:claim","tasks:renew","tasks:complete","tasks:artifact:write","conversations:write"]',true);
  PERFORM tasks.complete_task(current_setting('test.task_id')::uuid,v_token,'succeeded','{"ok":true}');

  IF (SELECT status FROM tasks.tasks WHERE id=current_setting('test.task_id')::uuid) <> 'succeeded' THEN
    RAISE EXCEPTION 'task completion status was not persisted';
  END IF;
  IF (SELECT count(*) FROM tasks.task_events WHERE task_id=current_setting('test.task_id')::uuid) <> 2 THEN
    RAISE EXCEPTION 'claim/complete task events missing';
  END IF;
  IF (SELECT count(*) FROM tasks.task_events
      WHERE task_id=current_setting('test.task_id')::uuid
        AND actor_principal_id=current_setting('test.agent_id')::uuid
        AND sequence IN (1,2)) <> 2 THEN
    RAISE EXCEPTION 'task event actor/sequence invariant failed';
  END IF;

  BEGIN
    PERFORM tasks.claim_task(current_setting('test.unassigned_task_id')::uuid,60);
    RAISE EXCEPTION 'agent claimed unassigned task';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  INSERT INTO tasks.task_artifacts (
    tenant_id,project_id,task_id,created_by_principal_id,artifact_type,object_key,sha256
  ) VALUES (
    current_setting('test.tenant_id')::uuid,
    current_setting('test.project_id')::uuid,
    current_setting('test.task_id')::uuid,
    current_setting('test.agent_id')::uuid,
    'test','test-artifact-key','test-sha256'
  );
  IF (SELECT count(*) FROM tasks.task_artifacts WHERE object_key='test-artifact-key') <> 1 THEN
    RAISE EXCEPTION 'assigned agent cannot create/read task artifact';
  END IF;

  INSERT INTO tasks.conversation_messages (
    tenant_id,project_id,conversation_id,sender_principal_id,message_type,body
  ) VALUES (
    current_setting('test.tenant_id')::uuid,
    current_setting('test.project_id')::uuid,
    current_setting('test.conversation_id')::uuid,
    NULL,'message','agent message'
  );
  IF (SELECT count(*) FROM tasks.conversation_messages
      WHERE conversation_id=current_setting('test.conversation_id')::uuid
        AND sender_principal_id=current_setting('test.agent_id')::uuid) <> 1 THEN
    RAISE EXCEPTION 'conversation sender was not derived from principal';
  END IF;

  BEGIN
    INSERT INTO tasks.conversation_messages (
      tenant_id,project_id,conversation_id,sender_principal_id,message_type,body
    ) VALUES (
      current_setting('test.tenant_id')::uuid,
      current_setting('test.project_id')::uuid,
      current_setting('test.conversation_id')::uuid,
      current_setting('test.owner_id')::uuid,'message','spoofed sender'
    );
    RAISE EXCEPTION 'spoofed conversation sender was accepted';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END
$agent_test$;

SELECT set_config('app.tenant_id',current_setting('test.tenant_b_id'),true);
DO $cross_tenant_test$
BEGIN
  IF (SELECT count(*) FROM tasks.tasks) <> 0 THEN RAISE EXCEPTION 'cross-tenant tasks visible'; END IF;
  IF (SELECT count(*) FROM agents.agent_instances) <> 0 THEN RAISE EXCEPTION 'cross-tenant agent instances visible'; END IF;
  IF (SELECT count(*) FROM tasks.conversations) <> 0 THEN RAISE EXCEPTION 'cross-tenant conversations visible'; END IF;
END
$cross_tenant_test$;

RESET ROLE;
REVOKE gpneuro_api_login FROM postgres;

DO $immutable_test$
BEGIN
  BEGIN
    UPDATE tasks.task_events SET event_type='tampered' WHERE task_id=current_setting('test.task_id')::uuid;
    RAISE EXCEPTION 'task event update unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
  BEGIN
    DELETE FROM tasks.conversation_messages WHERE conversation_id=current_setting('test.conversation_id')::uuid;
    RAISE EXCEPTION 'conversation message delete unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
  BEGIN
    UPDATE agents.persona_versions SET checksum='tampered' WHERE id=current_setting('test.persona_version_id')::uuid;
    RAISE EXCEPTION 'approved persona version update unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
END
$immutable_test$;

ROLLBACK;
