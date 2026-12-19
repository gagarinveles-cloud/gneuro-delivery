-- Rollback-only acceptance test for model catalog, deterministic routing and hard budget ledger.
-- Run as database administrator on isolated Test project only.

BEGIN;

INSERT INTO core.tenants (tenant_key,display_name,status)
VALUES ('test-tenant-b-models','Model test tenant B','active');

INSERT INTO identity.principals (tenant_id,principal_key,principal_type,display_name,status)
SELECT id,'agent:model-budget-test','agent','Model budget test agent','active'
FROM core.tenants WHERE tenant_key='gp-neuro';

GRANT gpneuro_api_login TO postgres;
SELECT set_config('test.tenant_id',(SELECT id::text FROM core.tenants WHERE tenant_key='gp-neuro'),true);
SELECT set_config('test.tenant_b_id',(SELECT id::text FROM core.tenants WHERE tenant_key='test-tenant-b-models'),true);
SELECT set_config('test.owner_id',(SELECT principal_id::text FROM identity.role_bindings WHERE role_key='owner' AND revoked_at IS NULL LIMIT 1),true);
SELECT set_config('test.agent_id',(SELECT id::text FROM identity.principals WHERE principal_key='agent:model-budget-test'),true);

SET LOCAL ROLE gpneuro_api_login;
SELECT set_config('app.tenant_id',current_setting('test.tenant_id'),true);
SELECT set_config('app.principal_id',current_setting('test.owner_id'),true);
SELECT set_config('app.scopes','[]',true);

DO $catalog_setup$
DECLARE
  v_provider uuid;
  v_model uuid;
  v_profile uuid;
  v_policy uuid;
BEGIN
  PERFORM models.set_budget_policy(15.000000,5.000000);
  v_provider := models.register_provider('test-provider','Test Provider','active');
  v_model := models.register_model(
    v_provider,'test-model-v1',8192,0.100000,0.200000,
    '{"chat":true,"tools":false}'::jsonb,true
  );
  v_profile := models.register_model_profile(
    'test-profile',v_model,'{"temperature":0.2,"top_p":0.9}'::jsonb,1024,true
  );
  v_policy := models.create_routing_policy(
    'test-deterministic',1,'{"strategy":"deterministic","fallback":"reject"}'::jsonb
  );
  PERFORM models.activate_routing_policy('test-deterministic',1);
  PERFORM set_config('test.provider_id',v_provider::text,true);
  PERFORM set_config('test.model_id',v_model::text,true);
  PERFORM set_config('test.profile_id',v_profile::text,true);
  PERFORM set_config('test.policy_id',v_policy::text,true);
END
$catalog_setup$;

SELECT set_config('app.principal_id',current_setting('test.agent_id'),true);
SELECT set_config('app.scopes','[]',true);

DO $scope_denial$
BEGIN
  BEGIN
    PERFORM models.reserve_budget(NULL,NULL,current_setting('test.profile_id')::uuid,0.500000,'denied-no-scope',60);
    RAISE EXCEPTION 'model reservation without models:call scope unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END
$scope_denial$;

SELECT set_config('app.scopes','["models:call"]',true);

DO $model_calls$
DECLARE
  v_reservation uuid;
  v_duplicate uuid;
  v_expiring uuid;
  v_after_expiry uuid;
  v_release uuid;
  v_call uuid;
  v_call_duplicate uuid;
  v_overrun_reservation uuid;
  v_routing uuid;
BEGIN
  v_routing := models.record_routing_decision(
    NULL,NULL,'test-deterministic',1,current_setting('test.profile_id')::uuid,
    'Test routing decision',0.500000,true,gen_random_uuid()
  );
  PERFORM set_config('test.routing_decision_id',v_routing::text,true);

  v_reservation := models.reserve_budget(
    NULL,NULL,current_setting('test.profile_id')::uuid,2.000000,'model-call-001',300
  );
  v_duplicate := models.reserve_budget(
    NULL,NULL,current_setting('test.profile_id')::uuid,2.000000,'model-call-001',300
  );
  IF v_reservation<>v_duplicate THEN RAISE EXCEPTION 'reservation idempotency failed'; END IF;
  PERFORM set_config('test.reservation_id',v_reservation::text,true);

  v_expiring := models.reserve_budget(
    NULL,NULL,current_setting('test.profile_id')::uuid,1.000000,'model-call-expiring',300
  );
  PERFORM set_config('test.expiring_id',v_expiring::text,true);

  v_release := models.reserve_budget(
    NULL,NULL,current_setting('test.profile_id')::uuid,1.000000,'model-call-release',300
  );
  PERFORM models.release_budget(v_release);
  PERFORM models.release_budget(v_release);

  -- Remove the scope temporarily: an existing reservation cannot be settled without the call scope.
  PERFORM set_config('app.scopes','[]',true);
  BEGIN
    PERFORM models.record_model_call(v_reservation,100,50,1.500000,120,'succeeded',gen_random_uuid());
    RAISE EXCEPTION 'model call settlement without scope unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  PERFORM set_config('app.scopes','["models:call"]',true);

  SELECT models.record_model_call(
    v_reservation,100,50,1.500000,120,'succeeded',gen_random_uuid()
  ) INTO v_call;
  SELECT models.record_model_call(
    v_reservation,100,50,1.500000,120,'succeeded',gen_random_uuid()
  ) INTO v_call_duplicate;
  IF v_call<>v_call_duplicate THEN RAISE EXCEPTION 'model call settlement idempotency failed'; END IF;
  PERFORM set_config('test.model_call_id',v_call::text,true);

  IF (SELECT count(*) FROM models.model_calls WHERE budget_reservation_id=v_reservation)<>1 THEN
    RAISE EXCEPTION 'model call ledger row missing or duplicated';
  END IF;

END
$model_calls$;

RESET ROLE;
UPDATE models.budget_reservations
SET expires_at=clock_timestamp()-interval '1 second'
WHERE id=current_setting('test.expiring_id')::uuid;

SET LOCAL ROLE gpneuro_api_login;
SELECT set_config('app.principal_id',current_setting('test.agent_id'),true);
SELECT set_config('app.scopes','["models:call"]',true);

DO $expiry_test$
DECLARE v_id uuid;
BEGIN
  v_id := models.reserve_budget(
    NULL,NULL,current_setting('test.profile_id')::uuid,0.500000,'model-call-after-expiry',300
  );
  PERFORM set_config('test.after_expiry_id',v_id::text,true);
  IF (SELECT status FROM models.budget_reservations
      WHERE id=current_setting('test.expiring_id')::uuid) <> 'expired' THEN
    RAISE EXCEPTION 'expired reservation was not swept';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM models.usage_ledger
    WHERE budget_reservation_id=current_setting('test.expiring_id')::uuid
      AND entry_type='expired'
  ) THEN RAISE EXCEPTION 'expired reservation ledger entry missing'; END IF;
END
$expiry_test$;

DO $overrun_test$
DECLARE v_overrun_reservation uuid;
BEGIN
  v_overrun_reservation := models.reserve_budget(
    NULL,NULL,current_setting('test.profile_id')::uuid,0.100000,'model-call-overrun',300
  );
  PERFORM models.record_model_call(
    v_overrun_reservation,1000,1000,0.500000,500,'succeeded',gen_random_uuid()
  );
  BEGIN
    PERFORM models.reserve_budget(
      NULL,NULL,current_setting('test.profile_id')::uuid,0.100000,'model-call-after-overrun',300
    );
    RAISE EXCEPTION 'budget reservation after overrun unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
END
$overrun_test$;

DO $rls_test$
BEGIN
  IF (SELECT count(*) FROM models.model_profiles)<>1 THEN RAISE EXCEPTION 'agent cannot read enabled model profile'; END IF;
  IF (SELECT count(*) FROM models.routing_decisions)<>1 THEN RAISE EXCEPTION 'agent cannot read own routing decision'; END IF;
  IF (SELECT count(*) FROM models.model_calls)<>2 THEN RAISE EXCEPTION 'agent cannot read own model call ledger'; END IF;
  IF (SELECT count(*) FROM models.budget_accounts)<>0 THEN RAISE EXCEPTION 'agent can read tenant budget account'; END IF;
  IF (SELECT count(*) FROM models.budget_reservations)<>5 THEN RAISE EXCEPTION 'agent reservation visibility mismatch'; END IF;
  IF (SELECT count(*) FROM models.usage_ledger)<>10 THEN RAISE EXCEPTION 'agent usage ledger visibility mismatch'; END IF;
END
$rls_test$;

SELECT set_config('app.tenant_id',current_setting('test.tenant_b_id'),true);
DO $cross_tenant$
BEGIN
  IF (SELECT count(*) FROM models.model_catalog)<>0 THEN RAISE EXCEPTION 'cross-tenant model catalog visible'; END IF;
  IF (SELECT count(*) FROM models.budget_reservations)<>0 THEN RAISE EXCEPTION 'cross-tenant reservations visible'; END IF;
END
$cross_tenant$;

RESET ROLE;
REVOKE gpneuro_api_login FROM postgres;

DO $immutable_test$
BEGIN
  BEGIN
    UPDATE models.model_calls SET outcome='failed';
    RAISE EXCEPTION 'model call update unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
  BEGIN
    DELETE FROM models.usage_ledger;
    RAISE EXCEPTION 'usage ledger delete unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
  BEGIN
    UPDATE models.routing_decisions SET reason='tampered';
    RAISE EXCEPTION 'routing decision update unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
END
$immutable_test$;

ROLLBACK;
