-- Rollback-only acceptance test for node identity, command approval/execution and offline sync.
-- Run as database administrator on isolated Test project only.

BEGIN;

INSERT INTO core.tenants (tenant_key,display_name,status)
VALUES ('test-tenant-b-ops','Ops test tenant B','active');

INSERT INTO identity.principals (tenant_id,principal_key,principal_type,display_name,status)
SELECT id,'human:ops-requester','human','Ops requester','active'
FROM core.tenants WHERE tenant_key='gp-neuro';
INSERT INTO identity.principals (tenant_id,principal_key,principal_type,display_name,status)
SELECT id,'human:ops-approver','human','Ops approver','active'
FROM core.tenants WHERE tenant_key='gp-neuro';
INSERT INTO identity.principals (tenant_id,principal_key,principal_type,display_name,status)
SELECT id,'human:ops-viewer','human','Ops viewer','active'
FROM core.tenants WHERE tenant_key='gp-neuro';
INSERT INTO identity.principals (tenant_id,principal_key,principal_type,display_name,status)
SELECT id,'node:ops-test','node','Ops test node','active'
FROM core.tenants WHERE tenant_key='gp-neuro';

INSERT INTO identity.role_bindings (
  tenant_id,principal_id,role_key,project_id,granted_by_principal_id,grant_source
)
SELECT p.tenant_id,p.id,'admin',NULL,owner.principal_id,'system'
FROM identity.principals p
JOIN identity.role_bindings owner ON owner.role_key='owner' AND owner.revoked_at IS NULL
WHERE p.principal_key IN ('human:ops-requester','human:ops-approver');

INSERT INTO identity.role_bindings (
  tenant_id,principal_id,role_key,project_id,granted_by_principal_id,grant_source
)
SELECT p.tenant_id,p.id,'viewer',NULL,owner.principal_id,'system'
FROM identity.principals p
JOIN identity.role_bindings owner ON owner.role_key='owner' AND owner.revoked_at IS NULL
WHERE p.principal_key='human:ops-viewer';

GRANT gpneuro_api_login TO postgres;
SELECT set_config('test.tenant_id',(SELECT id::text FROM core.tenants WHERE tenant_key='gp-neuro'),true);
SELECT set_config('test.tenant_b_id',(SELECT id::text FROM core.tenants WHERE tenant_key='test-tenant-b-ops'),true);
SELECT set_config('test.owner_id',(SELECT principal_id::text FROM identity.role_bindings WHERE role_key='owner' AND revoked_at IS NULL LIMIT 1),true);
SELECT set_config('test.requester_id',(SELECT id::text FROM identity.principals WHERE principal_key='human:ops-requester'),true);
SELECT set_config('test.approver_id',(SELECT id::text FROM identity.principals WHERE principal_key='human:ops-approver'),true);
SELECT set_config('test.viewer_id',(SELECT id::text FROM identity.principals WHERE principal_key='human:ops-viewer'),true);
SELECT set_config('test.node_principal_id',(SELECT id::text FROM identity.principals WHERE principal_key='node:ops-test'),true);

SET LOCAL ROLE gpneuro_api_login;
SELECT set_config('app.tenant_id',current_setting('test.tenant_id'),true);
SELECT set_config('app.principal_id',current_setting('test.owner_id'),true);
SELECT set_config('app.scopes','[]',true);

DO $setup$
DECLARE v_node uuid; v_cmd uuid; v_allow uuid;
BEGIN
  v_node := ops.register_node(
    current_setting('test.node_principal_id')::uuid,'ops-test-node','Ops Test Node','android',NULL
  );
  PERFORM set_config('test.node_id',v_node::text,true);
  v_allow := ops.set_node_service_allowlist(v_node,'app-server',true);
  PERFORM set_config('test.allowlist_id',v_allow::text,true);
  v_cmd := ops.register_command(
    'test_mutate','admin','high','admin_confirm',true,
    '{"type":"object","properties":{"target":{"type":"string","maxLength":20}},"required":["target"],"additionalProperties":false}'::jsonb,
    60
  );
  PERFORM set_config('test.command_catalog_id',v_cmd::text,true);
END
$setup$;

SELECT set_config('app.principal_id',current_setting('test.requester_id'),true);
SELECT set_config('app.scopes','[]',true);

DO $submit_and_approve$
DECLARE v_command uuid; v_duplicate uuid;
BEGIN
  BEGIN
    PERFORM ops.submit_command(
      current_setting('test.node_id')::uuid,NULL,'test_mutate',
      '{"target":"service-a","extra":true}'::jsonb,'bad-args',NULL
    );
    RAISE EXCEPTION 'invalid command arguments unexpectedly accepted';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;

  v_command := ops.submit_command(
    current_setting('test.node_id')::uuid,NULL,'test_mutate',
    '{"target":"service-a"}'::jsonb,'ops-command-001',NULL
  );
  v_duplicate := ops.submit_command(
    current_setting('test.node_id')::uuid,NULL,'test_mutate',
    '{"target":"service-a"}'::jsonb,'ops-command-001',NULL
  );
  IF v_command<>v_duplicate THEN RAISE EXCEPTION 'command submission idempotency failed'; END IF;
  PERFORM set_config('test.command_1',v_command::text,true);

  BEGIN
    PERFORM ops.confirm_command(v_command,
      (SELECT fingerprint FROM ops.commands WHERE id=v_command));
    RAISE EXCEPTION 'requester self-confirmation unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END
$submit_and_approve$;

SELECT set_config('app.principal_id',current_setting('test.approver_id'),true);
DO $approve$
BEGIN
  PERFORM ops.confirm_command(
    current_setting('test.command_1')::uuid,
    (SELECT fingerprint FROM ops.commands WHERE id=current_setting('test.command_1')::uuid)
  );
  IF (SELECT status FROM ops.commands WHERE id=current_setting('test.command_1')::uuid)<>'pending' THEN
    RAISE EXCEPTION 'independent approval did not queue command';
  END IF;
END
$approve$;

SELECT set_config('app.principal_id',current_setting('test.node_principal_id'),true);
SELECT set_config('app.scopes','["ops:command:read","ops:command:execute","ops:node:telemetry","ops:node:outbox"]',true);

DO $node_execution$
DECLARE
  v_command record;
  v_expires timestamptz;
  v_receipt uuid;
  v_receipt_duplicate uuid;
BEGIN
  SELECT * INTO v_command FROM ops.claim_next_command(current_setting('test.node_id')::uuid,60);
  IF v_command.command_id IS NULL THEN RAISE EXCEPTION 'node did not claim pending command'; END IF;
  PERFORM set_config('test.claim_token_1',v_command.claim_token::text,true);
  PERFORM set_config('test.fencing_1',v_command.fencing_token::text,true);

  BEGIN
    PERFORM ops.heartbeat_command(
      v_command.command_id,v_command.claim_token,v_command.fencing_token+1,60
    );
    RAISE EXCEPTION 'stale fencing token unexpectedly renewed lease';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
  BEGIN
    PERFORM ops.finish_command(
      v_command.command_id,gen_random_uuid(),v_command.fencing_token,'succeeded','{"ok":true}'::jsonb,NULL
    );
    RAISE EXCEPTION 'wrong claim token unexpectedly finished command';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;

  v_expires := ops.heartbeat_command(
    v_command.command_id,v_command.claim_token,v_command.fencing_token,60
  );
  IF v_expires<=clock_timestamp() THEN RAISE EXCEPTION 'heartbeat did not extend lease'; END IF;

  PERFORM ops.report_node_telemetry(
    '{"health_state":"healthy","cpu_percent":12,"memory_percent":44}'::jsonb,clock_timestamp()
  );
  IF ops.report_service_status(
    '[{"service_key":"app-server","status":"active","pid":123,"version":"test"}]'::jsonb
  )<>1 THEN RAISE EXCEPTION 'service status was not recorded'; END IF;

  v_receipt := ops.record_node_outbox_receipt(
    'receipt-001','command_result',repeat('a',64)
  );
  v_receipt_duplicate := ops.record_node_outbox_receipt(
    'receipt-001','command_result',repeat('a',64)
  );
  IF v_receipt<>v_receipt_duplicate THEN RAISE EXCEPTION 'outbox receipt idempotency failed'; END IF;
  PERFORM set_config('test.receipt_id',v_receipt::text,true);

  BEGIN
    PERFORM ops.record_node_outbox_receipt(
      'receipt-001','command_result',repeat('b',64)
    );
    RAISE EXCEPTION 'outbox receipt key reuse with different payload unexpectedly succeeded';
  EXCEPTION WHEN unique_violation THEN NULL;
  END;

  IF ops.advance_node_sync_cursor('command-results',5)<>5 THEN RAISE EXCEPTION 'sync cursor did not advance'; END IF;
  BEGIN
    PERFORM ops.advance_node_sync_cursor('command-results',4);
    RAISE EXCEPTION 'sync cursor moved backwards';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;

  PERFORM ops.finish_command(
    v_command.command_id,v_command.claim_token,v_command.fencing_token,
    'succeeded','{"ok":true,"tail":"sample"}'::jsonb,NULL
  );
  IF (SELECT status FROM ops.commands WHERE id=v_command.command_id)<>'succeeded' THEN
    RAISE EXCEPTION 'command did not finish successfully';
  END IF;
END
$node_execution$;

SELECT set_config('app.principal_id',current_setting('test.requester_id'),true);
DO $second_and_third$
DECLARE v_second uuid; v_third uuid;
BEGIN
  v_second := ops.submit_command(
    current_setting('test.node_id')::uuid,NULL,'test_mutate',
    '{"target":"service-b"}'::jsonb,'ops-command-002',NULL
  );
  PERFORM set_config('test.command_2',v_second::text,true);
  v_third := ops.submit_command(
    current_setting('test.node_id')::uuid,NULL,'test_mutate',
    '{"target":"service-c"}'::jsonb,'ops-command-003',NULL
  );
  PERFORM set_config('test.command_3',v_third::text,true);
END
$second_and_third$;

SELECT set_config('app.principal_id',current_setting('test.approver_id'),true);
DO $approve_second$
BEGIN
  PERFORM ops.confirm_command(
    current_setting('test.command_2')::uuid,
    (SELECT fingerprint FROM ops.commands WHERE id=current_setting('test.command_2')::uuid)
  );
END
$approve_second$;

SELECT set_config('app.principal_id',current_setting('test.node_principal_id'),true);
SELECT set_config('app.scopes','["ops:command:read","ops:command:execute","ops:node:telemetry","ops:node:outbox"]',true);
DO $claim_second$
DECLARE v_command record;
BEGIN
  SELECT * INTO v_command FROM ops.claim_next_command(current_setting('test.node_id')::uuid,60);
  IF v_command.command_id IS NULL OR v_command.command_id<>current_setting('test.command_2')::uuid THEN
    RAISE EXCEPTION 'node did not claim second command';
  END IF;
  PERFORM set_config('test.claim_token_2',v_command.claim_token::text,true);
  PERFORM set_config('test.fencing_2',v_command.fencing_token::text,true);
END
$claim_second$;

SELECT set_config('app.principal_id',current_setting('test.owner_id'),true);
SELECT set_config('app.scopes','[]',true);
DO $catalog_change$
BEGIN
  PERFORM ops.register_command(
    'test_mutate','admin','high','admin_confirm',true,
    '{"type":"object","properties":{"target":{"type":"string","maxLength":20}},"required":["target"],"additionalProperties":false}'::jsonb,
    60
  );
  IF (SELECT status FROM ops.commands WHERE id=current_setting('test.command_2')::uuid)<>'interrupted' THEN
    RAISE EXCEPTION 'running command was not interrupted by catalog version change';
  END IF;
  IF (SELECT status FROM ops.commands WHERE id=current_setting('test.command_3')::uuid)<>'cancelled' THEN
    RAISE EXCEPTION 'awaiting command was not cancelled by catalog version change';
  END IF;
  BEGIN
    PERFORM ops.confirm_command(
      current_setting('test.command_3')::uuid,
      (SELECT fingerprint FROM ops.commands WHERE id=current_setting('test.command_3')::uuid)
    );
    RAISE EXCEPTION 'stale command version was confirmed';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
END
$catalog_change$;

SELECT set_config('app.principal_id',current_setting('test.node_principal_id'),true);
SELECT set_config('app.scopes','["ops:command:read","ops:command:execute","ops:node:telemetry","ops:node:outbox"]',true);
DO $stale_finish$
BEGIN
  BEGIN
    PERFORM ops.finish_command(
      current_setting('test.command_2')::uuid,
      current_setting('test.claim_token_2')::uuid,
      current_setting('test.fencing_2')::bigint,
      'succeeded','{"ok":true}'::jsonb,NULL
    );
    RAISE EXCEPTION 'catalog-invalidated command accepted stale finish';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
END
$stale_finish$;

SELECT set_config('app.principal_id',current_setting('test.requester_id'),true);
DO $fourth_command$
DECLARE v_command uuid;
BEGIN
  v_command := ops.submit_command(
    current_setting('test.node_id')::uuid,NULL,'test_mutate',
    '{"target":"service-d"}'::jsonb,'ops-command-004',NULL
  );
  PERFORM set_config('test.command_4',v_command::text,true);
END
$fourth_command$;

SELECT set_config('app.principal_id',current_setting('test.approver_id'),true);
SELECT ops.confirm_command(
  current_setting('test.command_4')::uuid,
  (SELECT fingerprint FROM ops.commands WHERE id=current_setting('test.command_4')::uuid)
);

SELECT set_config('app.principal_id',current_setting('test.node_principal_id'),true);
SELECT set_config('app.scopes','["ops:command:read","ops:command:execute","ops:node:telemetry","ops:node:outbox"]',true);
DO $claim_fourth$
DECLARE v_command record;
BEGIN
  SELECT * INTO v_command FROM ops.claim_next_command(current_setting('test.node_id')::uuid,60);
  IF v_command.command_id IS NULL OR v_command.command_id<>current_setting('test.command_4')::uuid THEN
    RAISE EXCEPTION 'node did not claim fourth command';
  END IF;
  PERFORM set_config('test.claim_token_4',v_command.claim_token::text,true);
  PERFORM set_config('test.fencing_4',v_command.fencing_token::text,true);
END
$claim_fourth$;

SELECT set_config('app.principal_id',current_setting('test.owner_id'),true);
DO $disable_node$
BEGIN
  PERFORM ops.set_node_enabled(current_setting('test.node_id')::uuid,false);
  IF (SELECT status FROM ops.commands WHERE id=current_setting('test.command_4')::uuid)<>'interrupted' THEN
    RAISE EXCEPTION 'running command was not interrupted when node was disabled';
  END IF;
END
$disable_node$;

SELECT set_config('app.principal_id',current_setting('test.node_principal_id'),true);
SELECT set_config('app.scopes','["ops:command:read","ops:command:execute","ops:node:telemetry","ops:node:outbox"]',true);
DO $disabled_finish$
BEGIN
  BEGIN
    PERFORM ops.finish_command(
      current_setting('test.command_4')::uuid,
      current_setting('test.claim_token_4')::uuid,
      current_setting('test.fencing_4')::bigint,
      'succeeded','{"ok":true}'::jsonb,NULL
    );
    RAISE EXCEPTION 'disabled node completed an interrupted command';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
END
$disabled_finish$;

DO $node_rls$
BEGIN
  IF (SELECT count(*) FROM ops.nodes)<>1 THEN RAISE EXCEPTION 'node cannot read its own node record'; END IF;
  IF (SELECT count(*) FROM ops.node_live)<>1 THEN RAISE EXCEPTION 'node cannot read its own live state'; END IF;
  IF (SELECT count(*) FROM ops.node_metrics)<>1 THEN RAISE EXCEPTION 'node cannot read its own metrics'; END IF;
  IF (SELECT count(*) FROM ops.node_services)<>1 THEN RAISE EXCEPTION 'node cannot read its own service status'; END IF;
  IF (SELECT count(*) FROM ops.node_service_allowlist)<>1 THEN RAISE EXCEPTION 'node cannot read its own service allowlist'; END IF;
  IF (SELECT count(*) FROM ops.node_outbox_receipts)<>1 THEN RAISE EXCEPTION 'node cannot read its own outbox receipt'; END IF;
  IF (SELECT count(*) FROM ops.node_sync_cursors)<>1 THEN RAISE EXCEPTION 'node cannot read its own sync cursor'; END IF;
  IF (SELECT count(*) FROM ops.commands)<>4 THEN RAISE EXCEPTION 'node command visibility mismatch'; END IF;
END
$node_rls$;

SELECT set_config('app.principal_id',current_setting('test.viewer_id'),true);
SELECT set_config('app.scopes','[]',true);
DO $viewer_rls$
BEGIN
  IF (SELECT count(*) FROM ops.commands)<>0 THEN RAISE EXCEPTION 'viewer can read unrelated command queue'; END IF;
  IF (SELECT count(*) FROM ops.command_catalog)<2 THEN RAISE EXCEPTION 'viewer cannot read command catalog'; END IF;
  IF (SELECT count(*) FROM ops.node_service_allowlist)<>0 THEN RAISE EXCEPTION 'viewer can read node service allowlist'; END IF;
END
$viewer_rls$;

SELECT set_config('app.tenant_id',current_setting('test.tenant_b_id'),true);
DO $cross_tenant$
BEGIN
  IF (SELECT count(*) FROM ops.nodes)<>0 THEN RAISE EXCEPTION 'cross-tenant node visible'; END IF;
  IF (SELECT count(*) FROM ops.commands)<>0 THEN RAISE EXCEPTION 'cross-tenant command visible'; END IF;
END
$cross_tenant$;

RESET ROLE;
REVOKE gpneuro_api_login FROM postgres;

DO $immutable_test$
BEGIN
  BEGIN
    UPDATE ops.command_events SET event_type='tampered';
    RAISE EXCEPTION 'command event update unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
  BEGIN
    UPDATE ops.command_confirmations SET confirmation_method='owner_console';
    RAISE EXCEPTION 'command confirmation update unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
  BEGIN
    DELETE FROM ops.node_metrics;
    RAISE EXCEPTION 'node metrics delete unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
  BEGIN
    UPDATE ops.node_outbox_receipts SET event_type='tampered';
    RAISE EXCEPTION 'node outbox receipt update unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
  IF has_table_privilege('gpneuro_api_login','ops.commands','INSERT')
     OR has_table_privilege('gpneuro_api_login','ops.commands','UPDATE')
     OR has_table_privilege('gpneuro_api_login','ops.commands','DELETE')
     OR has_table_privilege('gpneuro_api_login','ops.commands','TRUNCATE') THEN
    RAISE EXCEPTION 'runtime role has direct command DML/TRUNCATE privilege';
  END IF;
END
$immutable_test$;

ROLLBACK;
