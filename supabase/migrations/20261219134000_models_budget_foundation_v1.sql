-- GP-neuro model routing and hard-budget foundation v1.
-- Budget policy seeds the approved $15/month ceiling with $5 protected reserve ($10 spendable).
-- Model/provider catalog remains empty until verified model endpoints and prices are configured.

CREATE SCHEMA models AUTHORIZATION postgres;
REVOKE ALL ON SCHEMA models FROM PUBLIC,anon,authenticated,service_role;
GRANT USAGE ON SCHEMA models,gneuro_private TO gpneuro_api;

CREATE TABLE models.model_providers (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES core.tenants(id) ON DELETE RESTRICT,
  provider_key text NOT NULL,
  display_name text NOT NULL,
  status text NOT NULL CHECK (status IN ('active','disabled')),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,provider_key)
);

CREATE TABLE models.model_catalog (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  provider_id uuid NOT NULL,
  model_key text NOT NULL,
  context_window integer CHECK (context_window IS NULL OR context_window>0),
  input_price_per_million numeric(14,6) NOT NULL DEFAULT 0 CHECK (input_price_per_million>=0),
  output_price_per_million numeric(14,6) NOT NULL DEFAULT 0 CHECK (output_price_per_million>=0),
  capabilities jsonb NOT NULL DEFAULT '{}',
  enabled boolean NOT NULL DEFAULT false,
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,provider_id,model_key),
  FOREIGN KEY (tenant_id,provider_id)
    REFERENCES models.model_providers(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX model_catalog_provider_fk_idx ON models.model_catalog(tenant_id,provider_id);

CREATE TABLE models.model_profiles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  profile_key text NOT NULL,
  model_catalog_id uuid NOT NULL,
  parameters jsonb NOT NULL DEFAULT '{}'
    CHECK (NOT (parameters ?| ARRAY['api_key','token','secret','password','authorization'])),
  max_output_tokens integer NOT NULL CHECK (max_output_tokens BETWEEN 1 AND 131072),
  enabled boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,profile_key),
  FOREIGN KEY (tenant_id,model_catalog_id)
    REFERENCES models.model_catalog(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX model_profiles_catalog_fk_idx ON models.model_profiles(tenant_id,model_catalog_id);

CREATE TABLE models.routing_policies (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES core.tenants(id) ON DELETE RESTRICT,
  policy_key text NOT NULL,
  version integer NOT NULL CHECK (version>0),
  mode text NOT NULL CHECK (mode IN ('deterministic')),
  config jsonb NOT NULL DEFAULT '{}'
    CHECK (NOT (config ?| ARRAY['api_key','token','secret','password','authorization'])),
  status text NOT NULL CHECK (status IN ('draft','active','retired')),
  created_by_principal_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,policy_key,version),
  FOREIGN KEY (tenant_id,created_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX routing_policies_creator_fk_idx ON models.routing_policies(tenant_id,created_by_principal_id);
CREATE UNIQUE INDEX routing_policies_one_active_uq
  ON models.routing_policies(tenant_id,policy_key) WHERE status='active';

CREATE TABLE models.budget_policies (
  tenant_id uuid PRIMARY KEY REFERENCES core.tenants(id) ON DELETE RESTRICT,
  currency char(3) NOT NULL DEFAULT 'USD',
  hard_limit numeric(14,6) NOT NULL CHECK (hard_limit>0),
  reserve_floor numeric(14,6) NOT NULL CHECK (reserve_floor>=0 AND reserve_floor<hard_limit),
  updated_by_principal_id uuid NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id,updated_by_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);

CREATE TABLE models.budget_accounts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  period_start date NOT NULL,
  period_end date NOT NULL,
  currency char(3) NOT NULL,
  hard_limit numeric(14,6) NOT NULL CHECK (hard_limit>0),
  reserve_floor numeric(14,6) NOT NULL CHECK (reserve_floor>=0 AND reserve_floor<hard_limit),
  reserved numeric(14,6) NOT NULL DEFAULT 0 CHECK (reserved>=0),
  spent numeric(14,6) NOT NULL DEFAULT 0 CHECK (spent>=0),
  overrun boolean NOT NULL DEFAULT false,
  overrun_amount numeric(14,6) NOT NULL DEFAULT 0 CHECK (overrun_amount>=0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,period_start),
  CHECK (period_end>period_start)
);

CREATE TABLE models.budget_reservations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  budget_account_id uuid NOT NULL,
  project_id uuid,
  task_id uuid,
  principal_id uuid NOT NULL,
  model_profile_id uuid NOT NULL,
  idempotency_key text NOT NULL,
  amount numeric(14,6) NOT NULL CHECK (amount>0),
  status text NOT NULL DEFAULT 'reserved' CHECK (status IN ('reserved','settled','released','expired')),
  expires_at timestamptz NOT NULL,
  settled_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,principal_id,idempotency_key),
  FOREIGN KEY (tenant_id,budget_account_id)
    REFERENCES models.budget_accounts(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,project_id)
    REFERENCES core.projects(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,project_id,task_id)
    REFERENCES tasks.tasks(tenant_id,project_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,model_profile_id)
    REFERENCES models.model_profiles(tenant_id,id) ON DELETE RESTRICT,
  CHECK (task_id IS NULL OR project_id IS NOT NULL)
);
CREATE INDEX budget_reservations_account_fk_idx ON models.budget_reservations(tenant_id,budget_account_id);
CREATE INDEX budget_reservations_project_fk_idx ON models.budget_reservations(tenant_id,project_id)
  WHERE project_id IS NOT NULL;
CREATE INDEX budget_reservations_task_fk_idx ON models.budget_reservations(tenant_id,project_id,task_id)
  WHERE task_id IS NOT NULL;
CREATE INDEX budget_reservations_principal_idx ON models.budget_reservations(tenant_id,principal_id,status);
CREATE INDEX budget_reservations_expiry_idx ON models.budget_reservations(tenant_id,expires_at)
  WHERE status='reserved';
CREATE INDEX budget_reservations_profile_fk_idx ON models.budget_reservations(tenant_id,model_profile_id);

CREATE TABLE models.routing_decisions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  project_id uuid,
  task_id uuid,
  actor_principal_id uuid NOT NULL,
  policy_key text NOT NULL,
  policy_version integer NOT NULL,
  model_profile_id uuid NOT NULL,
  reason text NOT NULL,
  estimated_cost numeric(14,6) NOT NULL CHECK (estimated_cost>=0),
  selected boolean NOT NULL,
  correlation_id uuid NOT NULL DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  FOREIGN KEY (tenant_id,project_id)
    REFERENCES core.projects(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,project_id,task_id)
    REFERENCES tasks.tasks(tenant_id,project_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,actor_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,policy_key,policy_version)
    REFERENCES models.routing_policies(tenant_id,policy_key,version) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,model_profile_id)
    REFERENCES models.model_profiles(tenant_id,id) ON DELETE RESTRICT,
  CHECK (task_id IS NULL OR project_id IS NOT NULL)
);
CREATE INDEX routing_decisions_project_fk_idx ON models.routing_decisions(tenant_id,project_id)
  WHERE project_id IS NOT NULL;
CREATE INDEX routing_decisions_task_fk_idx ON models.routing_decisions(tenant_id,project_id,task_id)
  WHERE task_id IS NOT NULL;
CREATE INDEX routing_decisions_actor_fk_idx ON models.routing_decisions(tenant_id,actor_principal_id);
CREATE INDEX routing_decisions_policy_fk_idx ON models.routing_decisions(tenant_id,policy_key,policy_version);
CREATE INDEX routing_decisions_profile_fk_idx ON models.routing_decisions(tenant_id,model_profile_id);
CREATE INDEX routing_decisions_correlation_idx ON models.routing_decisions(correlation_id);

CREATE TABLE models.model_calls (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  project_id uuid,
  task_id uuid,
  budget_reservation_id uuid NOT NULL,
  actor_principal_id uuid NOT NULL,
  model_profile_id uuid NOT NULL,
  provider_key text NOT NULL,
  model_key text NOT NULL,
  input_tokens bigint NOT NULL CHECK (input_tokens>=0),
  output_tokens bigint NOT NULL CHECK (output_tokens>=0),
  estimated_cost numeric(14,6) NOT NULL CHECK (estimated_cost>=0),
  actual_cost numeric(14,6) NOT NULL CHECK (actual_cost>=0),
  latency_ms bigint NOT NULL CHECK (latency_ms>=0),
  outcome text NOT NULL CHECK (outcome IN ('succeeded','failed','timeout','cancelled')),
  correlation_id uuid NOT NULL DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,budget_reservation_id),
  FOREIGN KEY (tenant_id,project_id)
    REFERENCES core.projects(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,project_id,task_id)
    REFERENCES tasks.tasks(tenant_id,project_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,budget_reservation_id)
    REFERENCES models.budget_reservations(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,actor_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,model_profile_id)
    REFERENCES models.model_profiles(tenant_id,id) ON DELETE RESTRICT,
  CHECK (task_id IS NULL OR project_id IS NOT NULL)
);
CREATE INDEX model_calls_project_fk_idx ON models.model_calls(tenant_id,project_id)
  WHERE project_id IS NOT NULL;
CREATE INDEX model_calls_task_fk_idx ON models.model_calls(tenant_id,project_id,task_id)
  WHERE task_id IS NOT NULL;
CREATE INDEX model_calls_reservation_fk_idx ON models.model_calls(tenant_id,budget_reservation_id);
CREATE INDEX model_calls_actor_fk_idx ON models.model_calls(tenant_id,actor_principal_id);
CREATE INDEX model_calls_profile_fk_idx ON models.model_calls(tenant_id,model_profile_id);
CREATE INDEX model_calls_correlation_idx ON models.model_calls(correlation_id);
CREATE INDEX model_calls_created_idx ON models.model_calls(tenant_id,created_at DESC);

CREATE TABLE models.usage_ledger (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  budget_reservation_id uuid NOT NULL,
  model_call_id uuid,
  actor_principal_id uuid NOT NULL,
  entry_type text NOT NULL CHECK (entry_type IN ('reserved','settled','released','expired','overrun')),
  amount numeric(14,6) NOT NULL CHECK (amount>=0),
  currency char(3) NOT NULL,
  correlation_id uuid NOT NULL DEFAULT gen_random_uuid(),
  occurred_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,budget_reservation_id,entry_type),
  FOREIGN KEY (tenant_id,budget_reservation_id)
    REFERENCES models.budget_reservations(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,model_call_id)
    REFERENCES models.model_calls(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,actor_principal_id)
    REFERENCES identity.principals(tenant_id,id) ON DELETE RESTRICT
);
CREATE INDEX usage_ledger_reservation_fk_idx ON models.usage_ledger(tenant_id,budget_reservation_id);
CREATE INDEX usage_ledger_call_fk_idx ON models.usage_ledger(tenant_id,model_call_id)
  WHERE model_call_id IS NOT NULL;
CREATE INDEX usage_ledger_actor_fk_idx ON models.usage_ledger(tenant_id,actor_principal_id);
CREATE INDEX usage_ledger_occurred_idx ON models.usage_ledger(tenant_id,occurred_at DESC);

CREATE OR REPLACE FUNCTION gneuro_private.set_model_actor()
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
    RAISE EXCEPTION 'caller cannot choose model ledger actor' USING ERRCODE='42501';
  END IF;
  IF NEW.tenant_id<>gneuro_private.api_current_tenant_id() THEN
    RAISE EXCEPTION 'model ledger tenant mismatch' USING ERRCODE='42501';
  END IF;
  NEW.actor_principal_id := v_actor;
  RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION models.set_budget_policy(p_hard_limit numeric,p_reserve_floor numeric)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may change budget policy' USING ERRCODE='42501';
  END IF;
  IF p_hard_limit IS NULL OR p_hard_limit<=0 OR p_reserve_floor IS NULL
     OR p_reserve_floor<0 OR p_reserve_floor>=p_hard_limit THEN
    RAISE EXCEPTION 'invalid budget limits' USING ERRCODE='22023';
  END IF;
  UPDATE models.budget_policies
     SET hard_limit=p_hard_limit,reserve_floor=p_reserve_floor,
         updated_by_principal_id=gneuro_private.api_current_principal_id(),
         updated_at=clock_timestamp()
   WHERE tenant_id=gneuro_private.api_current_tenant_id();
  IF NOT FOUND THEN RAISE EXCEPTION 'budget policy not configured' USING ERRCODE='P0002'; END IF;
END;
$fn$;

CREATE OR REPLACE FUNCTION models.reserve_budget(
  p_project_id uuid,
  p_task_id uuid,
  p_model_profile_id uuid,
  p_estimated_amount numeric,
  p_idempotency_key text,
  p_ttl_seconds integer DEFAULT 900
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_tenant uuid;
  v_actor uuid;
  v_project uuid;
  v_period_start date;
  v_period_end date;
  v_policy record;
  v_account record;
  v_existing record;
  v_expired record;
  v_reservation uuid;
BEGIN
  v_tenant := gneuro_private.api_current_tenant_id();
  v_actor := gneuro_private.api_current_principal_id();
  IF v_tenant IS NULL OR v_actor IS NULL THEN RAISE EXCEPTION 'missing tenant/principal context' USING ERRCODE='28000'; END IF;
  IF NOT gneuro_private.api_has_tenant_role('admin')
     AND NOT gneuro_private.api_has_scope('models:call') THEN
    RAISE EXCEPTION 'missing models:call scope' USING ERRCODE='42501';
  END IF;
  IF p_estimated_amount IS NULL OR p_estimated_amount<=0
     OR p_estimated_amount>1000
     OR p_idempotency_key IS NULL OR length(p_idempotency_key) NOT BETWEEN 1 AND 200
     OR p_ttl_seconds NOT BETWEEN 30 AND 3600 THEN
    RAISE EXCEPTION 'invalid budget reservation request' USING ERRCODE='22023';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM models.model_profiles mp
    JOIN models.model_catalog mc ON mc.tenant_id=mp.tenant_id AND mc.id=mp.model_catalog_id
    JOIN models.model_providers pr ON pr.tenant_id=mc.tenant_id AND pr.id=mc.provider_id
    WHERE mp.tenant_id=v_tenant AND mp.id=p_model_profile_id
      AND mp.enabled AND mc.enabled AND pr.status='active'
  ) THEN RAISE EXCEPTION 'model profile/provider is not enabled' USING ERRCODE='22023'; END IF;

  v_project := p_project_id;
  IF p_task_id IS NOT NULL THEN
    SELECT t.project_id INTO v_project
    FROM tasks.tasks t
    WHERE t.id=p_task_id AND t.tenant_id=v_tenant;
    IF NOT FOUND THEN RAISE EXCEPTION 'task not found' USING ERRCODE='P0002'; END IF;
    IF p_project_id IS NOT NULL AND p_project_id<>v_project THEN
      RAISE EXCEPTION 'task/project scope mismatch' USING ERRCODE='22023';
    END IF;
  END IF;
  IF v_project IS NOT NULL AND NOT gneuro_private.api_can_access_project(v_project,'viewer') THEN
    RAISE EXCEPTION 'project is not accessible' USING ERRCODE='42501';
  END IF;
  IF p_task_id IS NOT NULL AND NOT gneuro_private.api_can_access_task(p_task_id,'viewer') THEN
    RAISE EXCEPTION 'task is not accessible' USING ERRCODE='42501';
  END IF;

  FOR v_expired IN
    SELECT r.* FROM models.budget_reservations r
    WHERE r.tenant_id=v_tenant AND r.status='reserved' AND r.expires_at<=clock_timestamp()
    ORDER BY r.expires_at
    LIMIT 100
    FOR UPDATE SKIP LOCKED
  LOOP
    UPDATE models.budget_accounts
       SET reserved=greatest(reserved-v_expired.amount,0),updated_at=clock_timestamp()
     WHERE id=v_expired.budget_account_id AND tenant_id=v_expired.tenant_id;
    UPDATE models.budget_reservations
       SET status='expired',settled_at=clock_timestamp()
     WHERE id=v_expired.id;
    INSERT INTO models.usage_ledger (
      tenant_id,budget_reservation_id,actor_principal_id,entry_type,amount,currency
    )
    SELECT v_expired.tenant_id,v_expired.id,v_actor,'expired',v_expired.amount,ba.currency
    FROM models.budget_accounts ba WHERE ba.id=v_expired.budget_account_id;
  END LOOP;

  SELECT r.* INTO v_existing
  FROM models.budget_reservations r
  WHERE r.tenant_id=v_tenant AND r.principal_id=v_actor AND r.idempotency_key=p_idempotency_key
  FOR UPDATE;
  IF FOUND THEN
    IF v_existing.amount=p_estimated_amount
       AND v_existing.model_profile_id=p_model_profile_id
       AND v_existing.task_id IS NOT DISTINCT FROM p_task_id
       AND v_existing.project_id IS NOT DISTINCT FROM v_project
       AND v_existing.status='reserved'
       AND v_existing.expires_at>clock_timestamp() THEN
      RETURN v_existing.id;
    END IF;
    RAISE EXCEPTION 'idempotency key already used for a different or completed reservation' USING ERRCODE='23505';
  END IF;

  v_period_start := date_trunc('month',statement_timestamp())::date;
  v_period_end := (v_period_start + interval '1 month')::date;
  SELECT bp.* INTO v_policy FROM models.budget_policies bp WHERE bp.tenant_id=v_tenant FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'budget policy is not configured' USING ERRCODE='P0002'; END IF;

  INSERT INTO models.budget_accounts (
    tenant_id,period_start,period_end,currency,hard_limit,reserve_floor
  ) VALUES (
    v_tenant,v_period_start,v_period_end,v_policy.currency,v_policy.hard_limit,v_policy.reserve_floor
  ) ON CONFLICT (tenant_id,period_start) DO NOTHING;

  SELECT ba.* INTO v_account
  FROM models.budget_accounts ba
  WHERE ba.tenant_id=v_tenant AND ba.period_start=v_period_start
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'budget account could not be initialized' USING ERRCODE='P0002'; END IF;
  -- Recheck after the account lock so concurrent identical idempotency keys return the first reservation.
  SELECT r.* INTO v_existing
  FROM models.budget_reservations r
  WHERE r.tenant_id=v_tenant AND r.principal_id=v_actor AND r.idempotency_key=p_idempotency_key
  FOR UPDATE;
  IF FOUND THEN
    IF v_existing.amount=p_estimated_amount
       AND v_existing.model_profile_id=p_model_profile_id
       AND v_existing.task_id IS NOT DISTINCT FROM p_task_id
       AND v_existing.project_id IS NOT DISTINCT FROM v_project
       AND v_existing.status='reserved'
       AND v_existing.expires_at>clock_timestamp() THEN
      RETURN v_existing.id;
    END IF;
    RAISE EXCEPTION 'idempotency key already used for a different or completed reservation' USING ERRCODE='23505';
  END IF;

  IF v_account.overrun THEN RAISE EXCEPTION 'monthly model budget is frozen after an overrun' USING ERRCODE='55000'; END IF;
  IF v_account.spent+v_account.reserved+p_estimated_amount > v_account.hard_limit-v_account.reserve_floor THEN
    RAISE EXCEPTION 'monthly spendable model budget exceeded' USING ERRCODE='54000';
  END IF;

  INSERT INTO models.budget_reservations (
    tenant_id,budget_account_id,project_id,task_id,principal_id,model_profile_id,
    idempotency_key,amount,status,expires_at
  ) VALUES (
    v_tenant,v_account.id,v_project,p_task_id,v_actor,p_model_profile_id,
    p_idempotency_key,p_estimated_amount,'reserved',
    clock_timestamp()+make_interval(secs=>p_ttl_seconds)
  ) RETURNING id INTO v_reservation;

  UPDATE models.budget_accounts
     SET reserved=reserved+p_estimated_amount,updated_at=clock_timestamp()
   WHERE id=v_account.id AND tenant_id=v_tenant;

  INSERT INTO models.usage_ledger (
    tenant_id,budget_reservation_id,actor_principal_id,entry_type,amount,currency
  ) VALUES (v_tenant,v_reservation,v_actor,'reserved',p_estimated_amount,v_account.currency);

  RETURN v_reservation;
END;
$fn$;

CREATE OR REPLACE FUNCTION models.release_budget(p_reservation_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_reservation record;
BEGIN
  SELECT r.* INTO v_reservation
  FROM models.budget_reservations r
  WHERE r.id=p_reservation_id
    AND r.tenant_id=gneuro_private.api_current_tenant_id()
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'budget reservation not found' USING ERRCODE='P0002'; END IF;
  IF v_reservation.status='released' THEN RETURN; END IF;
  IF v_reservation.status<>'reserved' THEN
    RAISE EXCEPTION 'budget reservation is not active' USING ERRCODE='55000';
  END IF;
  IF v_reservation.principal_id<>gneuro_private.api_current_principal_id()
     AND NOT gneuro_private.api_has_tenant_role('admin') THEN
    RAISE EXCEPTION 'not authorized to release this reservation' USING ERRCODE='42501';
  END IF;

  UPDATE models.budget_accounts
     SET reserved=greatest(reserved-v_reservation.amount,0),updated_at=clock_timestamp()
   WHERE id=v_reservation.budget_account_id AND tenant_id=v_reservation.tenant_id;
  UPDATE models.budget_reservations SET status='released',settled_at=clock_timestamp()
   WHERE id=p_reservation_id;

  INSERT INTO models.usage_ledger (
    tenant_id,budget_reservation_id,actor_principal_id,entry_type,amount,currency
  )
  SELECT v_reservation.tenant_id,v_reservation.id,
         gneuro_private.api_current_principal_id(),'released',v_reservation.amount,ba.currency
  FROM models.budget_accounts ba WHERE ba.id=v_reservation.budget_account_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION models.record_model_call(
  p_reservation_id uuid,
  p_input_tokens bigint,
  p_output_tokens bigint,
  p_actual_cost numeric,
  p_latency_ms bigint,
  p_outcome text,
  p_correlation_id uuid
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_reservation record;
  v_profile record;
  v_account record;
  v_call uuid;
  v_overrun numeric(14,6);
  v_cap_overrun numeric(14,6);
  v_total_overrun numeric(14,6);
BEGIN
  SELECT r.* INTO v_reservation
  FROM models.budget_reservations r
  WHERE r.id=p_reservation_id
    AND r.tenant_id=gneuro_private.api_current_tenant_id()
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'budget reservation not found' USING ERRCODE='P0002'; END IF;
  IF v_reservation.status='settled' THEN
    SELECT mc.id INTO v_call FROM models.model_calls mc
    WHERE mc.tenant_id=v_reservation.tenant_id AND mc.budget_reservation_id=v_reservation.id;
    IF FOUND THEN RETURN v_call; END IF;
    RAISE EXCEPTION 'settled reservation has no model call record' USING ERRCODE='55000';
  END IF;
  IF v_reservation.status<>'reserved' THEN
    RAISE EXCEPTION 'budget reservation is not active' USING ERRCODE='55000';
  END IF;
  IF v_reservation.principal_id<>gneuro_private.api_current_principal_id()
     AND NOT gneuro_private.api_has_tenant_role('admin') THEN
    RAISE EXCEPTION 'not authorized to settle this reservation' USING ERRCODE='42501';
  END IF;
  IF NOT gneuro_private.api_has_tenant_role('admin')
     AND NOT gneuro_private.api_has_scope('models:call') THEN
    RAISE EXCEPTION 'missing models:call scope' USING ERRCODE='42501';
  END IF;
  IF p_input_tokens IS NULL OR p_output_tokens IS NULL OR p_latency_ms IS NULL
     OR p_input_tokens<0 OR p_output_tokens<0 OR p_actual_cost IS NULL OR p_actual_cost<0
     OR p_latency_ms<0 OR p_outcome NOT IN ('succeeded','failed','timeout','cancelled') THEN
    RAISE EXCEPTION 'invalid model call metrics' USING ERRCODE='22023';
  END IF;
  SELECT mp.*,mc.model_key,pr.provider_key INTO v_profile
  FROM models.model_profiles mp
  JOIN models.model_catalog mc ON mc.tenant_id=mp.tenant_id AND mc.id=mp.model_catalog_id
  JOIN models.model_providers pr ON pr.tenant_id=mc.tenant_id AND pr.id=mc.provider_id
  WHERE mp.tenant_id=v_reservation.tenant_id AND mp.id=v_reservation.model_profile_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'model profile disappeared' USING ERRCODE='P0002'; END IF;

  INSERT INTO models.model_calls (
    tenant_id,project_id,task_id,budget_reservation_id,actor_principal_id,model_profile_id,
    provider_key,model_key,input_tokens,output_tokens,estimated_cost,actual_cost,
    latency_ms,outcome,correlation_id
  ) VALUES (
    v_reservation.tenant_id,v_reservation.project_id,v_reservation.task_id,v_reservation.id,
    gneuro_private.api_current_principal_id(),v_reservation.model_profile_id,
    v_profile.provider_key,v_profile.model_key,p_input_tokens,p_output_tokens,
    v_reservation.amount,p_actual_cost,p_latency_ms,p_outcome,coalesce(p_correlation_id,gen_random_uuid())
  ) RETURNING id INTO v_call;

  SELECT ba.* INTO v_account
  FROM models.budget_accounts ba
  WHERE ba.id=v_reservation.budget_account_id AND ba.tenant_id=v_reservation.tenant_id
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'budget account not found' USING ERRCODE='P0002'; END IF;
  v_overrun := greatest(p_actual_cost-v_reservation.amount,0);
  v_cap_overrun := greatest(
    v_account.spent+greatest(v_account.reserved-v_reservation.amount,0)+p_actual_cost
      -(v_account.hard_limit-v_account.reserve_floor),
    0
  );
  v_total_overrun := greatest(v_overrun,v_cap_overrun);

  UPDATE models.budget_accounts
     SET reserved=greatest(reserved-v_reservation.amount,0),
         spent=spent+p_actual_cost,
         overrun=overrun OR v_total_overrun>0,
         overrun_amount=overrun_amount+v_total_overrun,
         updated_at=clock_timestamp()
   WHERE id=v_account.id AND tenant_id=v_reservation.tenant_id;

  UPDATE models.budget_reservations
     SET status='settled',settled_at=clock_timestamp()
   WHERE id=v_reservation.id;

  INSERT INTO models.usage_ledger (
    tenant_id,budget_reservation_id,model_call_id,actor_principal_id,entry_type,amount,currency,correlation_id
  ) VALUES (
    v_reservation.tenant_id,v_reservation.id,v_call,
    gneuro_private.api_current_principal_id(),'settled',p_actual_cost,v_account.currency,
    coalesce(p_correlation_id,gen_random_uuid())
  );
  IF v_total_overrun>0 THEN
    INSERT INTO models.usage_ledger (
      tenant_id,budget_reservation_id,model_call_id,actor_principal_id,entry_type,amount,currency,correlation_id
    ) VALUES (
      v_reservation.tenant_id,v_reservation.id,v_call,
      gneuro_private.api_current_principal_id(),'overrun',v_overrun+v_cap_overrun,v_account.currency,
      coalesce(p_correlation_id,gen_random_uuid())
    );
  END IF;
  RETURN v_call;
END;
$fn$;

CREATE OR REPLACE FUNCTION models.record_routing_decision(
  p_project_id uuid,
  p_task_id uuid,
  p_policy_key text,
  p_policy_version integer,
  p_model_profile_id uuid,
  p_reason text,
  p_estimated_cost numeric,
  p_selected boolean,
  p_correlation_id uuid
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_id uuid;
  v_project uuid;
  v_task_project uuid;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('admin')
     AND NOT gneuro_private.api_has_scope('models:call') THEN
    RAISE EXCEPTION 'missing models:call scope' USING ERRCODE='42501';
  END IF;
  IF p_policy_key IS NULL OR p_policy_version IS NULL OR p_model_profile_id IS NULL
     OR p_selected IS NULL OR p_reason IS NULL OR length(p_reason)>2000
     OR p_estimated_cost IS NULL OR p_estimated_cost<0 THEN
    RAISE EXCEPTION 'invalid routing decision payload' USING ERRCODE='22023';
  END IF;
  v_project := p_project_id;
  IF p_task_id IS NOT NULL THEN
    SELECT t.project_id INTO v_task_project FROM tasks.tasks t
    WHERE t.id=p_task_id AND t.tenant_id=gneuro_private.api_current_tenant_id();
    IF NOT FOUND THEN RAISE EXCEPTION 'task not found' USING ERRCODE='P0002'; END IF;
    IF p_project_id IS NOT NULL AND p_project_id<>v_task_project THEN
      RAISE EXCEPTION 'task/project scope mismatch' USING ERRCODE='22023';
    END IF;
    v_project := v_task_project;
  END IF;
  IF v_project IS NOT NULL AND NOT gneuro_private.api_can_access_project(v_project,'viewer') THEN
    RAISE EXCEPTION 'project is not accessible' USING ERRCODE='42501';
  END IF;
  IF p_task_id IS NOT NULL AND NOT gneuro_private.api_can_access_task(p_task_id,'viewer') THEN
    RAISE EXCEPTION 'task is not accessible' USING ERRCODE='42501';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM models.routing_policies rp
    WHERE rp.tenant_id=gneuro_private.api_current_tenant_id()
      AND rp.policy_key=p_policy_key AND rp.version=p_policy_version
      AND rp.status='active'
  ) THEN RAISE EXCEPTION 'routing policy is not active' USING ERRCODE='22023'; END IF;
  IF NOT EXISTS (
    SELECT 1 FROM models.model_profiles mp
    JOIN models.model_catalog mc ON mc.tenant_id=mp.tenant_id AND mc.id=mp.model_catalog_id
    JOIN models.model_providers pr ON pr.tenant_id=mc.tenant_id AND pr.id=mc.provider_id
    WHERE mp.tenant_id=gneuro_private.api_current_tenant_id()
      AND mp.id=p_model_profile_id AND mp.enabled AND mc.enabled AND pr.status='active'
  ) THEN RAISE EXCEPTION 'model profile/provider is not enabled' USING ERRCODE='22023'; END IF;

  INSERT INTO models.routing_decisions (
    tenant_id,project_id,task_id,actor_principal_id,policy_key,policy_version,
    model_profile_id,reason,estimated_cost,selected,correlation_id
  ) VALUES (
    gneuro_private.api_current_tenant_id(),v_project,p_task_id,
    gneuro_private.api_current_principal_id(),p_policy_key,p_policy_version,
    p_model_profile_id,p_reason,p_estimated_cost,p_selected,coalesce(p_correlation_id,gen_random_uuid())
  ) RETURNING id INTO v_id;
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION models.register_provider(
  p_provider_key text,p_display_name text,p_status text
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
    RAISE EXCEPTION 'only tenant owner may register providers' USING ERRCODE='42501';
  END IF;
  IF p_provider_key IS NULL OR p_provider_key !~ '^[a-z0-9][a-z0-9._-]{0,63}
BEFORE INSERT ON models.routing_decisions
FOR EACH ROW EXECUTE FUNCTION gneuro_private.set_model_actor();
CREATE TRIGGER routing_decisions_immutable
BEFORE UPDATE OR DELETE ON models.routing_decisions
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

CREATE TRIGGER model_calls_set_actor
BEFORE INSERT ON models.model_calls
FOR EACH ROW EXECUTE FUNCTION gneuro_private.set_model_actor();
CREATE TRIGGER model_calls_immutable
BEFORE UPDATE OR DELETE ON models.model_calls
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

CREATE TRIGGER usage_ledger_set_actor
BEFORE INSERT ON models.usage_ledger
FOR EACH ROW EXECUTE FUNCTION gneuro_private.set_model_actor();
CREATE TRIGGER usage_ledger_immutable
BEFORE UPDATE OR DELETE ON models.usage_ledger
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

ALTER TABLE models.model_providers ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.model_providers FORCE ROW LEVEL SECURITY;
ALTER TABLE models.model_catalog ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.model_catalog FORCE ROW LEVEL SECURITY;
ALTER TABLE models.model_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.model_profiles FORCE ROW LEVEL SECURITY;
ALTER TABLE models.routing_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.routing_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE models.budget_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.budget_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE models.budget_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.budget_accounts FORCE ROW LEVEL SECURITY;
ALTER TABLE models.budget_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.budget_reservations FORCE ROW LEVEL SECURITY;
ALTER TABLE models.routing_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.routing_decisions FORCE ROW LEVEL SECURITY;
ALTER TABLE models.model_calls ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.model_calls FORCE ROW LEVEL SECURITY;
ALTER TABLE models.usage_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.usage_ledger FORCE ROW LEVEL SECURITY;

CREATE POLICY model_providers_runtime_select ON models.model_providers
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('viewer') OR gneuro_private.api_has_scope('models:call')));
CREATE POLICY model_catalog_runtime_select ON models.model_catalog
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('viewer') OR gneuro_private.api_has_scope('models:call')));
CREATE POLICY model_profiles_runtime_select ON models.model_profiles
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('viewer') OR gneuro_private.api_has_scope('models:call')));
CREATE POLICY routing_policies_runtime_select ON models.routing_policies
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('admin') OR gneuro_private.api_has_scope('models:call')));
CREATE POLICY budget_policies_runtime_select ON models.budget_policies
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id() AND gneuro_private.api_has_tenant_role('admin'));
CREATE POLICY budget_accounts_runtime_select ON models.budget_accounts
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id() AND gneuro_private.api_has_tenant_role('admin'));
CREATE POLICY budget_reservations_runtime_select ON models.budget_reservations
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (principal_id=gneuro_private.api_current_principal_id() OR gneuro_private.api_has_tenant_role('admin')));
CREATE POLICY routing_decisions_runtime_select ON models.routing_decisions
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (actor_principal_id=gneuro_private.api_current_principal_id() OR gneuro_private.api_has_tenant_role('admin')));
CREATE POLICY model_calls_runtime_select ON models.model_calls
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (actor_principal_id=gneuro_private.api_current_principal_id() OR gneuro_private.api_has_tenant_role('admin')));
CREATE POLICY usage_ledger_runtime_select ON models.usage_ledger
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (actor_principal_id=gneuro_private.api_current_principal_id() OR gneuro_private.api_has_tenant_role('admin')));

REVOKE ALL ON ALL TABLES IN SCHEMA models FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA models FROM PUBLIC,anon,authenticated,service_role;
GRANT SELECT ON ALL TABLES IN SCHEMA models TO gpneuro_api;

REVOKE ALL ON FUNCTION gneuro_private.set_model_actor() FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.set_budget_policy(numeric,numeric) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.register_provider(text,text,text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.register_model(uuid,text,integer,numeric,numeric,jsonb,boolean) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.register_model_profile(text,uuid,jsonb,integer,boolean) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.create_routing_policy(text,integer,jsonb) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.activate_routing_policy(text,integer) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.reserve_budget(uuid,uuid,uuid,numeric,text,integer) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.release_budget(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.record_model_call(uuid,bigint,bigint,numeric,bigint,text,uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.record_routing_decision(uuid,uuid,text,integer,uuid,text,numeric,boolean,uuid) FROM PUBLIC,anon,authenticated,service_role;

GRANT EXECUTE ON FUNCTION models.set_budget_policy(numeric,numeric) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION models.register_provider(text,text,text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION models.register_model(uuid,text,integer,numeric,numeric,jsonb,boolean) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION models.register_model_profile(text,uuid,jsonb,integer,boolean) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION models.create_routing_policy(text,integer,jsonb) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION models.activate_routing_policy(text,integer) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION models.reserve_budget(uuid,uuid,uuid,numeric,text,integer) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION models.release_budget(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION models.record_model_call(uuid,bigint,bigint,numeric,bigint,text,uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION models.record_routing_decision(uuid,uuid,text,integer,uuid,text,numeric,boolean,uuid) TO gpneuro_api;

INSERT INTO models.budget_policies (tenant_id,currency,hard_limit,reserve_floor,updated_by_principal_id)
SELECT t.id,'USD',15.000000,5.000000,rb.principal_id
FROM core.tenants t
JOIN identity.role_bindings rb
  ON rb.tenant_id=t.id AND rb.role_key='owner' AND rb.revoked_at IS NULL
WHERE t.tenant_key='gp-neuro'
ON CONFLICT (tenant_id) DO NOTHING;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA models
  REVOKE ALL ON TABLES FROM PUBLIC,anon,authenticated,service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA models
  REVOKE ALL ON SEQUENCES FROM PUBLIC,anon,authenticated,service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA models
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC,anon,authenticated,service_role;

     OR p_display_name IS NULL OR length(p_display_name) NOT BETWEEN 1 AND 128
     OR p_status NOT IN ('active','disabled') THEN
    RAISE EXCEPTION 'invalid provider definition' USING ERRCODE='22023';
  END IF;
  INSERT INTO models.model_providers (tenant_id,provider_key,display_name,status)
  VALUES (gneuro_private.api_current_tenant_id(),p_provider_key,p_display_name,p_status)
  ON CONFLICT (tenant_id,provider_key) DO UPDATE
    SET display_name=EXCLUDED.display_name,status=EXCLUDED.status
  RETURNING id INTO v_id;
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION models.register_model(
  p_provider_id uuid,p_model_key text,p_context_window integer,
  p_input_price_per_million numeric,p_output_price_per_million numeric,
  p_capabilities jsonb,p_enabled boolean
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
    RAISE EXCEPTION 'only tenant owner may register models' USING ERRCODE='42501';
  END IF;
  IF p_model_key IS NULL OR length(p_model_key) NOT BETWEEN 1 AND 160
     OR (p_context_window IS NOT NULL AND p_context_window<=0)
     OR p_input_price_per_million IS NULL OR p_input_price_per_million<0
     OR p_output_price_per_million IS NULL OR p_output_price_per_million<0
     OR p_capabilities IS NULL OR jsonb_typeof(p_capabilities)<>'object'
     OR p_enabled IS NULL THEN
    RAISE EXCEPTION 'invalid model catalog definition' USING ERRCODE='22023';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM models.model_providers
    WHERE tenant_id=gneuro_private.api_current_tenant_id()
      AND id=p_provider_id AND status='active'
  ) THEN RAISE EXCEPTION 'provider is missing or disabled' USING ERRCODE='22023'; END IF;
  INSERT INTO models.model_catalog (
    tenant_id,provider_id,model_key,context_window,input_price_per_million,
    output_price_per_million,capabilities,enabled
  ) VALUES (
    gneuro_private.api_current_tenant_id(),p_provider_id,p_model_key,p_context_window,
    p_input_price_per_million,p_output_price_per_million,p_capabilities,p_enabled
  )
  ON CONFLICT (tenant_id,provider_id,model_key) DO UPDATE
    SET context_window=EXCLUDED.context_window,
        input_price_per_million=EXCLUDED.input_price_per_million,
        output_price_per_million=EXCLUDED.output_price_per_million,
        capabilities=EXCLUDED.capabilities,
        enabled=EXCLUDED.enabled,
        updated_at=clock_timestamp()
  RETURNING id INTO v_id;
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION models.register_model_profile(
  p_profile_key text,p_model_catalog_id uuid,p_parameters jsonb,
  p_max_output_tokens integer,p_enabled boolean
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
    RAISE EXCEPTION 'only tenant owner may register model profiles' USING ERRCODE='42501';
  END IF;
  IF p_profile_key IS NULL OR p_profile_key !~ '^[a-z0-9][a-z0-9._-]{0,63}
BEFORE INSERT ON models.routing_decisions
FOR EACH ROW EXECUTE FUNCTION gneuro_private.set_model_actor();
CREATE TRIGGER routing_decisions_immutable
BEFORE UPDATE OR DELETE ON models.routing_decisions
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

CREATE TRIGGER model_calls_set_actor
BEFORE INSERT ON models.model_calls
FOR EACH ROW EXECUTE FUNCTION gneuro_private.set_model_actor();
CREATE TRIGGER model_calls_immutable
BEFORE UPDATE OR DELETE ON models.model_calls
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

CREATE TRIGGER usage_ledger_set_actor
BEFORE INSERT ON models.usage_ledger
FOR EACH ROW EXECUTE FUNCTION gneuro_private.set_model_actor();
CREATE TRIGGER usage_ledger_immutable
BEFORE UPDATE OR DELETE ON models.usage_ledger
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

ALTER TABLE models.model_providers ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.model_providers FORCE ROW LEVEL SECURITY;
ALTER TABLE models.model_catalog ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.model_catalog FORCE ROW LEVEL SECURITY;
ALTER TABLE models.model_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.model_profiles FORCE ROW LEVEL SECURITY;
ALTER TABLE models.routing_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.routing_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE models.budget_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.budget_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE models.budget_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.budget_accounts FORCE ROW LEVEL SECURITY;
ALTER TABLE models.budget_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.budget_reservations FORCE ROW LEVEL SECURITY;
ALTER TABLE models.routing_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.routing_decisions FORCE ROW LEVEL SECURITY;
ALTER TABLE models.model_calls ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.model_calls FORCE ROW LEVEL SECURITY;
ALTER TABLE models.usage_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.usage_ledger FORCE ROW LEVEL SECURITY;

CREATE POLICY model_providers_runtime_select ON models.model_providers
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('viewer') OR gneuro_private.api_has_scope('models:call')));
CREATE POLICY model_catalog_runtime_select ON models.model_catalog
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('viewer') OR gneuro_private.api_has_scope('models:call')));
CREATE POLICY model_profiles_runtime_select ON models.model_profiles
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('viewer') OR gneuro_private.api_has_scope('models:call')));
CREATE POLICY routing_policies_runtime_select ON models.routing_policies
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('admin') OR gneuro_private.api_has_scope('models:call')));
CREATE POLICY budget_policies_runtime_select ON models.budget_policies
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id() AND gneuro_private.api_has_tenant_role('admin'));
CREATE POLICY budget_accounts_runtime_select ON models.budget_accounts
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id() AND gneuro_private.api_has_tenant_role('admin'));
CREATE POLICY budget_reservations_runtime_select ON models.budget_reservations
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (principal_id=gneuro_private.api_current_principal_id() OR gneuro_private.api_has_tenant_role('admin')));
CREATE POLICY routing_decisions_runtime_select ON models.routing_decisions
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (actor_principal_id=gneuro_private.api_current_principal_id() OR gneuro_private.api_has_tenant_role('admin')));
CREATE POLICY model_calls_runtime_select ON models.model_calls
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (actor_principal_id=gneuro_private.api_current_principal_id() OR gneuro_private.api_has_tenant_role('admin')));
CREATE POLICY usage_ledger_runtime_select ON models.usage_ledger
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (actor_principal_id=gneuro_private.api_current_principal_id() OR gneuro_private.api_has_tenant_role('admin')));

REVOKE ALL ON ALL TABLES IN SCHEMA models FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA models FROM PUBLIC,anon,authenticated,service_role;
GRANT SELECT ON ALL TABLES IN SCHEMA models TO gpneuro_api;

REVOKE ALL ON FUNCTION gneuro_private.set_model_actor() FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.set_budget_policy(numeric,numeric) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.reserve_budget(uuid,uuid,uuid,numeric,text,integer) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.release_budget(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.record_model_call(uuid,bigint,bigint,numeric,bigint,text,uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.record_routing_decision(uuid,uuid,text,integer,uuid,text,numeric,boolean,uuid) FROM PUBLIC,anon,authenticated,service_role;

GRANT EXECUTE ON FUNCTION models.set_budget_policy(numeric,numeric) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION models.reserve_budget(uuid,uuid,uuid,numeric,text,integer) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION models.release_budget(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION models.record_model_call(uuid,bigint,bigint,numeric,bigint,text,uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION models.record_routing_decision(uuid,uuid,text,integer,uuid,text,numeric,boolean,uuid) TO gpneuro_api;

INSERT INTO models.budget_policies (tenant_id,currency,hard_limit,reserve_floor,updated_by_principal_id)
SELECT t.id,'USD',15.000000,5.000000,rb.principal_id
FROM core.tenants t
JOIN identity.role_bindings rb
  ON rb.tenant_id=t.id AND rb.role_key='owner' AND rb.revoked_at IS NULL
WHERE t.tenant_key='gp-neuro'
ON CONFLICT (tenant_id) DO NOTHING;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA models
  REVOKE ALL ON TABLES FROM PUBLIC,anon,authenticated,service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA models
  REVOKE ALL ON SEQUENCES FROM PUBLIC,anon,authenticated,service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA models
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC,anon,authenticated,service_role;

     OR p_parameters IS NULL OR jsonb_typeof(p_parameters)<>'object'
     OR p_max_output_tokens NOT BETWEEN 1 AND 131072 OR p_enabled IS NULL THEN
    RAISE EXCEPTION 'invalid model profile definition' USING ERRCODE='22023';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM models.model_catalog mc
    JOIN models.model_providers mp ON mp.tenant_id=mc.tenant_id AND mp.id=mc.provider_id
    WHERE mc.tenant_id=gneuro_private.api_current_tenant_id()
      AND mc.id=p_model_catalog_id AND mc.enabled AND mp.status='active'
  ) THEN RAISE EXCEPTION 'model catalog entry is missing or disabled' USING ERRCODE='22023'; END IF;
  INSERT INTO models.model_profiles (
    tenant_id,profile_key,model_catalog_id,parameters,max_output_tokens,enabled
  ) VALUES (
    gneuro_private.api_current_tenant_id(),p_profile_key,p_model_catalog_id,
    p_parameters,p_max_output_tokens,p_enabled
  )
  ON CONFLICT (tenant_id,profile_key) DO UPDATE
    SET model_catalog_id=EXCLUDED.model_catalog_id,
        parameters=EXCLUDED.parameters,
        max_output_tokens=EXCLUDED.max_output_tokens,
        enabled=EXCLUDED.enabled,
        updated_at=clock_timestamp()
  RETURNING id INTO v_id;
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION models.create_routing_policy(
  p_policy_key text,p_version integer,p_config jsonb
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
    RAISE EXCEPTION 'only tenant owner may create routing policies' USING ERRCODE='42501';
  END IF;
  IF p_policy_key IS NULL OR p_policy_key !~ '^[a-z0-9][a-z0-9._-]{0,63}
BEFORE INSERT ON models.routing_decisions
FOR EACH ROW EXECUTE FUNCTION gneuro_private.set_model_actor();
CREATE TRIGGER routing_decisions_immutable
BEFORE UPDATE OR DELETE ON models.routing_decisions
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

CREATE TRIGGER model_calls_set_actor
BEFORE INSERT ON models.model_calls
FOR EACH ROW EXECUTE FUNCTION gneuro_private.set_model_actor();
CREATE TRIGGER model_calls_immutable
BEFORE UPDATE OR DELETE ON models.model_calls
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

CREATE TRIGGER usage_ledger_set_actor
BEFORE INSERT ON models.usage_ledger
FOR EACH ROW EXECUTE FUNCTION gneuro_private.set_model_actor();
CREATE TRIGGER usage_ledger_immutable
BEFORE UPDATE OR DELETE ON models.usage_ledger
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

ALTER TABLE models.model_providers ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.model_providers FORCE ROW LEVEL SECURITY;
ALTER TABLE models.model_catalog ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.model_catalog FORCE ROW LEVEL SECURITY;
ALTER TABLE models.model_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.model_profiles FORCE ROW LEVEL SECURITY;
ALTER TABLE models.routing_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.routing_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE models.budget_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.budget_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE models.budget_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.budget_accounts FORCE ROW LEVEL SECURITY;
ALTER TABLE models.budget_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.budget_reservations FORCE ROW LEVEL SECURITY;
ALTER TABLE models.routing_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.routing_decisions FORCE ROW LEVEL SECURITY;
ALTER TABLE models.model_calls ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.model_calls FORCE ROW LEVEL SECURITY;
ALTER TABLE models.usage_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.usage_ledger FORCE ROW LEVEL SECURITY;

CREATE POLICY model_providers_runtime_select ON models.model_providers
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('viewer') OR gneuro_private.api_has_scope('models:call')));
CREATE POLICY model_catalog_runtime_select ON models.model_catalog
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('viewer') OR gneuro_private.api_has_scope('models:call')));
CREATE POLICY model_profiles_runtime_select ON models.model_profiles
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('viewer') OR gneuro_private.api_has_scope('models:call')));
CREATE POLICY routing_policies_runtime_select ON models.routing_policies
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('admin') OR gneuro_private.api_has_scope('models:call')));
CREATE POLICY budget_policies_runtime_select ON models.budget_policies
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id() AND gneuro_private.api_has_tenant_role('admin'));
CREATE POLICY budget_accounts_runtime_select ON models.budget_accounts
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id() AND gneuro_private.api_has_tenant_role('admin'));
CREATE POLICY budget_reservations_runtime_select ON models.budget_reservations
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (principal_id=gneuro_private.api_current_principal_id() OR gneuro_private.api_has_tenant_role('admin')));
CREATE POLICY routing_decisions_runtime_select ON models.routing_decisions
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (actor_principal_id=gneuro_private.api_current_principal_id() OR gneuro_private.api_has_tenant_role('admin')));
CREATE POLICY model_calls_runtime_select ON models.model_calls
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (actor_principal_id=gneuro_private.api_current_principal_id() OR gneuro_private.api_has_tenant_role('admin')));
CREATE POLICY usage_ledger_runtime_select ON models.usage_ledger
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (actor_principal_id=gneuro_private.api_current_principal_id() OR gneuro_private.api_has_tenant_role('admin')));

REVOKE ALL ON ALL TABLES IN SCHEMA models FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA models FROM PUBLIC,anon,authenticated,service_role;
GRANT SELECT ON ALL TABLES IN SCHEMA models TO gpneuro_api;

REVOKE ALL ON FUNCTION gneuro_private.set_model_actor() FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.set_budget_policy(numeric,numeric) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.reserve_budget(uuid,uuid,uuid,numeric,text,integer) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.release_budget(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.record_model_call(uuid,bigint,bigint,numeric,bigint,text,uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.record_routing_decision(uuid,uuid,text,integer,uuid,text,numeric,boolean,uuid) FROM PUBLIC,anon,authenticated,service_role;

GRANT EXECUTE ON FUNCTION models.set_budget_policy(numeric,numeric) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION models.reserve_budget(uuid,uuid,uuid,numeric,text,integer) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION models.release_budget(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION models.record_model_call(uuid,bigint,bigint,numeric,bigint,text,uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION models.record_routing_decision(uuid,uuid,text,integer,uuid,text,numeric,boolean,uuid) TO gpneuro_api;

INSERT INTO models.budget_policies (tenant_id,currency,hard_limit,reserve_floor,updated_by_principal_id)
SELECT t.id,'USD',15.000000,5.000000,rb.principal_id
FROM core.tenants t
JOIN identity.role_bindings rb
  ON rb.tenant_id=t.id AND rb.role_key='owner' AND rb.revoked_at IS NULL
WHERE t.tenant_key='gp-neuro'
ON CONFLICT (tenant_id) DO NOTHING;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA models
  REVOKE ALL ON TABLES FROM PUBLIC,anon,authenticated,service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA models
  REVOKE ALL ON SEQUENCES FROM PUBLIC,anon,authenticated,service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA models
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC,anon,authenticated,service_role;

     OR p_version IS NULL OR p_version<=0
     OR p_config IS NULL OR jsonb_typeof(p_config)<>'object' THEN
    RAISE EXCEPTION 'invalid routing policy definition' USING ERRCODE='22023';
  END IF;
  INSERT INTO models.routing_policies (
    tenant_id,policy_key,version,mode,config,status,created_by_principal_id
  ) VALUES (
    gneuro_private.api_current_tenant_id(),p_policy_key,p_version,'deterministic',
    p_config,'draft',gneuro_private.api_current_principal_id()
  ) RETURNING id INTO v_id;
  RETURN v_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION models.activate_routing_policy(p_policy_key text,p_version integer)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_id uuid;
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may activate routing policies' USING ERRCODE='42501';
  END IF;
  SELECT id INTO v_id FROM models.routing_policies
  WHERE tenant_id=gneuro_private.api_current_tenant_id()
    AND policy_key=p_policy_key AND version=p_version AND status IN ('draft','active')
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'routing policy version not found' USING ERRCODE='P0002'; END IF;
  UPDATE models.routing_policies SET status='retired'
  WHERE tenant_id=gneuro_private.api_current_tenant_id()
    AND policy_key=p_policy_key AND status='active' AND id<>v_id;
  UPDATE models.routing_policies SET status='active' WHERE id=v_id;
END;
$fn$;

CREATE TRIGGER routing_decisions_set_actor
BEFORE INSERT ON models.routing_decisions
FOR EACH ROW EXECUTE FUNCTION gneuro_private.set_model_actor();
CREATE TRIGGER routing_decisions_immutable
BEFORE UPDATE OR DELETE ON models.routing_decisions
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

CREATE TRIGGER model_calls_set_actor
BEFORE INSERT ON models.model_calls
FOR EACH ROW EXECUTE FUNCTION gneuro_private.set_model_actor();
CREATE TRIGGER model_calls_immutable
BEFORE UPDATE OR DELETE ON models.model_calls
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

CREATE TRIGGER usage_ledger_set_actor
BEFORE INSERT ON models.usage_ledger
FOR EACH ROW EXECUTE FUNCTION gneuro_private.set_model_actor();
CREATE TRIGGER usage_ledger_immutable
BEFORE UPDATE OR DELETE ON models.usage_ledger
FOR EACH ROW EXECUTE FUNCTION gneuro_private.reject_append_only_mutation();

ALTER TABLE models.model_providers ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.model_providers FORCE ROW LEVEL SECURITY;
ALTER TABLE models.model_catalog ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.model_catalog FORCE ROW LEVEL SECURITY;
ALTER TABLE models.model_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.model_profiles FORCE ROW LEVEL SECURITY;
ALTER TABLE models.routing_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.routing_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE models.budget_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.budget_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE models.budget_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.budget_accounts FORCE ROW LEVEL SECURITY;
ALTER TABLE models.budget_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.budget_reservations FORCE ROW LEVEL SECURITY;
ALTER TABLE models.routing_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.routing_decisions FORCE ROW LEVEL SECURITY;
ALTER TABLE models.model_calls ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.model_calls FORCE ROW LEVEL SECURITY;
ALTER TABLE models.usage_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE models.usage_ledger FORCE ROW LEVEL SECURITY;

CREATE POLICY model_providers_runtime_select ON models.model_providers
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('viewer') OR gneuro_private.api_has_scope('models:call')));
CREATE POLICY model_catalog_runtime_select ON models.model_catalog
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('viewer') OR gneuro_private.api_has_scope('models:call')));
CREATE POLICY model_profiles_runtime_select ON models.model_profiles
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('viewer') OR gneuro_private.api_has_scope('models:call')));
CREATE POLICY routing_policies_runtime_select ON models.routing_policies
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (gneuro_private.api_has_tenant_role('admin') OR gneuro_private.api_has_scope('models:call')));
CREATE POLICY budget_policies_runtime_select ON models.budget_policies
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id() AND gneuro_private.api_has_tenant_role('admin'));
CREATE POLICY budget_accounts_runtime_select ON models.budget_accounts
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id() AND gneuro_private.api_has_tenant_role('admin'));
CREATE POLICY budget_reservations_runtime_select ON models.budget_reservations
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (principal_id=gneuro_private.api_current_principal_id() OR gneuro_private.api_has_tenant_role('admin')));
CREATE POLICY routing_decisions_runtime_select ON models.routing_decisions
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (actor_principal_id=gneuro_private.api_current_principal_id() OR gneuro_private.api_has_tenant_role('admin')));
CREATE POLICY model_calls_runtime_select ON models.model_calls
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (actor_principal_id=gneuro_private.api_current_principal_id() OR gneuro_private.api_has_tenant_role('admin')));
CREATE POLICY usage_ledger_runtime_select ON models.usage_ledger
  FOR SELECT TO gpneuro_api
  USING (tenant_id=gneuro_private.api_current_tenant_id()
    AND (actor_principal_id=gneuro_private.api_current_principal_id() OR gneuro_private.api_has_tenant_role('admin')));

REVOKE ALL ON ALL TABLES IN SCHEMA models FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA models FROM PUBLIC,anon,authenticated,service_role;
GRANT SELECT ON ALL TABLES IN SCHEMA models TO gpneuro_api;

REVOKE ALL ON FUNCTION gneuro_private.set_model_actor() FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.set_budget_policy(numeric,numeric) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.reserve_budget(uuid,uuid,uuid,numeric,text,integer) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.release_budget(uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.record_model_call(uuid,bigint,bigint,numeric,bigint,text,uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION models.record_routing_decision(uuid,uuid,text,integer,uuid,text,numeric,boolean,uuid) FROM PUBLIC,anon,authenticated,service_role;

GRANT EXECUTE ON FUNCTION models.set_budget_policy(numeric,numeric) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION models.reserve_budget(uuid,uuid,uuid,numeric,text,integer) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION models.release_budget(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION models.record_model_call(uuid,bigint,bigint,numeric,bigint,text,uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION models.record_routing_decision(uuid,uuid,text,integer,uuid,text,numeric,boolean,uuid) TO gpneuro_api;

INSERT INTO models.budget_policies (tenant_id,currency,hard_limit,reserve_floor,updated_by_principal_id)
SELECT t.id,'USD',15.000000,5.000000,rb.principal_id
FROM core.tenants t
JOIN identity.role_bindings rb
  ON rb.tenant_id=t.id AND rb.role_key='owner' AND rb.revoked_at IS NULL
WHERE t.tenant_key='gp-neuro'
ON CONFLICT (tenant_id) DO NOTHING;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA models
  REVOKE ALL ON TABLES FROM PUBLIC,anon,authenticated,service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA models
  REVOKE ALL ON SEQUENCES FROM PUBLIC,anon,authenticated,service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA models
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC,anon,authenticated,service_role;
