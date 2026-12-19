-- Enforce per-credential node scopes for command execution, telemetry and offline sync.
-- Node identity alone is not sufficient; the API resolver must populate app.scopes from the hashed credential record.

CREATE OR REPLACE FUNCTION ops.claim_next_command(p_node_id uuid,p_lease_seconds integer)
RETURNS TABLE(command_id uuid,command_key text,args jsonb,claim_token uuid,fencing_token bigint,lease_expires_at timestamptz,max_runtime_at timestamptz)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_node record;
  v_command record;
  v_now timestamptz := clock_timestamp();
  v_token uuid;
  v_fencing bigint;
  v_lease timestamptz;
  v_max_runtime timestamptz;
  v_expired record;
BEGIN
  IF NOT gneuro_private.api_has_scope('ops:command:execute') THEN
    RAISE EXCEPTION 'missing ops:command:execute scope' USING ERRCODE='42501';
  END IF;
  IF p_lease_seconds NOT BETWEEN 10 AND 300 THEN
    RAISE EXCEPTION 'lease duration must be between 10 and 300 seconds' USING ERRCODE='22023';
  END IF;
  SELECT n.* INTO v_node FROM ops.nodes n
  WHERE n.tenant_id=gneuro_private.api_current_tenant_id()
    AND n.id=p_node_id AND n.enabled
    AND n.principal_id=gneuro_private.api_current_principal_id()
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'enabled node principal required' USING ERRCODE='42501'; END IF;

  FOR v_expired IN
    SELECT c.* FROM ops.commands c
    WHERE c.tenant_id=v_node.tenant_id AND c.node_id=p_node_id AND c.status='running'
      AND (c.lease_expires_at<=v_now OR c.max_runtime_at<=v_now)
    ORDER BY c.started_at
    LIMIT 20
    FOR UPDATE SKIP LOCKED
  LOOP
    UPDATE ops.commands SET status='expired',finished_at=v_now,claim_token=NULL,lease_expires_at=v_now
    WHERE id=v_expired.id;
    PERFORM gneuro_private.append_command_event(
      v_node.tenant_id,v_expired.id,p_node_id,'command_lease_expired',
      jsonb_build_object('fencing_token',v_expired.fencing_token)
    );
  END LOOP;

  IF EXISTS (
    SELECT 1 FROM ops.commands c
    WHERE c.tenant_id=v_node.tenant_id AND c.node_id=p_node_id
      AND c.status='running' AND c.lease_expires_at>v_now AND c.max_runtime_at>v_now
  ) THEN
    RETURN;
  END IF;

  SELECT c.*,cat.max_runtime_seconds INTO v_command
  FROM ops.commands c
  JOIN ops.command_catalog cat
    ON cat.tenant_id=c.tenant_id AND cat.command_key=c.command_key
       AND cat.catalog_version=c.catalog_version
  WHERE c.tenant_id=v_node.tenant_id AND c.node_id=p_node_id
    AND c.status='pending' AND cat.enabled
  ORDER BY c.created_at
  LIMIT 1
  FOR UPDATE OF c SKIP LOCKED;
  IF NOT FOUND THEN RETURN; END IF;

  v_token := gen_random_uuid();
  v_fencing := v_command.fencing_token+1;
  v_max_runtime := v_now+make_interval(secs=>v_command.max_runtime_seconds);
  v_lease := least(v_now+make_interval(secs=>p_lease_seconds),v_max_runtime);

  UPDATE ops.commands
     SET status='running',claim_token=v_token,fencing_token=v_fencing,
         lease_expires_at=v_lease,max_runtime_at=v_max_runtime,
         started_at=v_now,attempt=attempt+1
   WHERE id=v_command.id AND tenant_id=v_node.tenant_id;

  PERFORM gneuro_private.append_command_event(
    v_node.tenant_id,v_command.id,p_node_id,'command_claimed',
    jsonb_build_object('fencing_token',v_fencing,'lease_expires_at',v_lease,'max_runtime_at',v_max_runtime)
  );
  RETURN QUERY SELECT v_command.id,v_command.command_key,v_command.args,v_token,v_fencing,v_lease,v_max_runtime;
END;
$fn$;

CREATE OR REPLACE FUNCTION ops.heartbeat_command(
  p_command_id uuid,p_claim_token uuid,p_fencing_token bigint,p_lease_seconds integer
)
RETURNS timestamptz
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_expires timestamptz;
BEGIN
  IF NOT gneuro_private.api_has_scope('ops:command:execute') THEN
    RAISE EXCEPTION 'missing ops:command:execute scope' USING ERRCODE='42501';
  END IF;
  IF p_lease_seconds NOT BETWEEN 10 AND 300 THEN
    RAISE EXCEPTION 'lease duration must be between 10 and 300 seconds' USING ERRCODE='22023';
  END IF;
  UPDATE ops.commands c
     SET lease_expires_at=least(clock_timestamp()+make_interval(secs=>p_lease_seconds),c.max_runtime_at)
   WHERE c.tenant_id=gneuro_private.api_current_tenant_id()
     AND c.id=p_command_id AND c.status='running'
     AND c.claim_token=p_claim_token AND c.fencing_token=p_fencing_token
     AND c.lease_expires_at>clock_timestamp() AND c.max_runtime_at>clock_timestamp()
     AND EXISTS (
       SELECT 1 FROM ops.nodes n WHERE n.tenant_id=c.tenant_id AND n.id=c.node_id
         AND n.enabled AND n.principal_id=gneuro_private.api_current_principal_id()
     )
  RETURNING c.lease_expires_at INTO v_expires;
  IF NOT FOUND THEN RAISE EXCEPTION 'command lease is missing, expired, revoked or stale' USING ERRCODE='55000'; END IF;
  RETURN v_expires;
END;
$fn$;

CREATE OR REPLACE FUNCTION ops.finish_command(
  p_command_id uuid,p_claim_token uuid,p_fencing_token bigint,p_status text,p_result jsonb,p_error_code text
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_command record;
BEGIN
  IF NOT gneuro_private.api_has_scope('ops:command:execute') THEN
    RAISE EXCEPTION 'missing ops:command:execute scope' USING ERRCODE='42501';
  END IF;
  IF p_status NOT IN ('succeeded','failed') OR octet_length(coalesce(p_result,'{}')::text)>131072
     OR (p_error_code IS NOT NULL AND length(p_error_code)>128) THEN
    RAISE EXCEPTION 'invalid command result' USING ERRCODE='22023';
  END IF;
  SELECT c.* INTO v_command
  FROM ops.commands c
  WHERE c.tenant_id=gneuro_private.api_current_tenant_id()
    AND c.id=p_command_id AND c.status='running'
    AND c.claim_token=p_claim_token AND c.fencing_token=p_fencing_token
    AND c.lease_expires_at>clock_timestamp() AND c.max_runtime_at>clock_timestamp()
    AND EXISTS (
      SELECT 1 FROM ops.nodes n WHERE n.tenant_id=c.tenant_id AND n.id=c.node_id
        AND n.enabled AND n.principal_id=gneuro_private.api_current_principal_id()
    )
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'command execution lease is missing, expired, revoked or stale' USING ERRCODE='55000'; END IF;

  UPDATE ops.commands
     SET status=p_status,result=coalesce(p_result,'{}'),error_code=p_error_code,
         finished_at=clock_timestamp(),lease_expires_at=clock_timestamp(),claim_token=NULL
   WHERE id=p_command_id AND tenant_id=v_command.tenant_id;
  PERFORM gneuro_private.append_command_event(
    v_command.tenant_id,p_command_id,v_command.node_id,'command_'||p_status,
    jsonb_build_object('fencing_token',p_fencing_token,'error_code',p_error_code)
  );
END;
$fn$;

CREATE OR REPLACE FUNCTION ops.report_node_telemetry(p_metrics jsonb,p_sampled_at timestamptz)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_node record;
  v_health text;
BEGIN
  IF NOT gneuro_private.api_has_scope('ops:node:telemetry') THEN
    RAISE EXCEPTION 'missing ops:node:telemetry scope' USING ERRCODE='42501';
  END IF;
  IF p_metrics IS NULL OR jsonb_typeof(p_metrics)<>'object'
     OR octet_length(p_metrics::text)>32768
     OR p_sampled_at IS NULL
     OR p_sampled_at<clock_timestamp()-interval '1 day'
     OR p_sampled_at>clock_timestamp()+interval '1 minute' THEN
    RAISE EXCEPTION 'invalid node telemetry payload' USING ERRCODE='22023';
  END IF;
  SELECT n.* INTO v_node FROM ops.nodes n
  WHERE n.tenant_id=gneuro_private.api_current_tenant_id()
    AND n.principal_id=gneuro_private.api_current_principal_id() AND n.enabled
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'enabled node principal required' USING ERRCODE='42501'; END IF;
  IF EXISTS (
    SELECT 1 FROM ops.node_live l WHERE l.tenant_id=v_node.tenant_id
      AND l.node_id=v_node.id AND l.received_at>clock_timestamp()-interval '1 second'
  ) THEN RAISE EXCEPTION 'node telemetry rate limit exceeded' USING ERRCODE='55P03'; END IF;
  IF EXISTS (
    SELECT 1 FROM ops.node_live l WHERE l.tenant_id=v_node.tenant_id
      AND l.node_id=v_node.id AND l.observed_at>=p_sampled_at
  ) THEN RAISE EXCEPTION 'stale or duplicate telemetry sample' USING ERRCODE='22023'; END IF;
  v_health := coalesce(p_metrics->>'health_state','unknown');
  IF v_health NOT IN ('healthy','degraded','unhealthy','unknown') THEN
    RAISE EXCEPTION 'invalid node health state' USING ERRCODE='22023';
  END IF;
  INSERT INTO ops.node_live (tenant_id,node_id,observed_at,received_at,health_state,metrics)
  VALUES (v_node.tenant_id,v_node.id,p_sampled_at,clock_timestamp(),v_health,p_metrics)
  ON CONFLICT (tenant_id,node_id) DO UPDATE
    SET observed_at=EXCLUDED.observed_at,received_at=EXCLUDED.received_at,
        health_state=EXCLUDED.health_state,metrics=EXCLUDED.metrics;
  INSERT INTO ops.node_metrics (tenant_id,node_id,reported_by_principal_id,sampled_at,metrics)
  VALUES (v_node.tenant_id,v_node.id,v_node.principal_id,p_sampled_at,p_metrics);
  UPDATE ops.nodes SET status='online',last_seen_at=clock_timestamp(),updated_at=clock_timestamp()
  WHERE id=v_node.id AND tenant_id=v_node.tenant_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION ops.report_service_status(p_services jsonb)
RETURNS integer
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_node record;
  v_item jsonb;
  v_key text;
  v_status text;
  v_count integer := 0;
  v_pid bigint;
  v_version text;
BEGIN
  IF NOT gneuro_private.api_has_scope('ops:node:telemetry') THEN
    RAISE EXCEPTION 'missing ops:node:telemetry scope' USING ERRCODE='42501';
  END IF;
  IF p_services IS NULL OR jsonb_typeof(p_services)<>'array' OR jsonb_array_length(p_services)>50 THEN
    RAISE EXCEPTION 'service status must be an array of at most 50 entries' USING ERRCODE='22023';
  END IF;
  SELECT n.* INTO v_node FROM ops.nodes n
  WHERE n.tenant_id=gneuro_private.api_current_tenant_id()
    AND n.principal_id=gneuro_private.api_current_principal_id() AND n.enabled
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'enabled node principal required' USING ERRCODE='42501'; END IF;

  FOR v_item IN SELECT value FROM jsonb_array_elements(p_services)
  LOOP
    IF jsonb_typeof(v_item)<>'object' THEN RAISE EXCEPTION 'service status entry must be object' USING ERRCODE='22023'; END IF;
    v_key := v_item->>'service_key';
    v_status := v_item->>'status';
    v_pid := CASE WHEN v_item ? 'pid' AND v_item->>'pid' IS NOT NULL THEN (v_item->>'pid')::bigint ELSE NULL END;
    v_version := v_item->>'version';
    IF v_key IS NULL OR v_key !~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$'
       OR v_status NOT IN ('active','inactive','failed','unknown')
       OR (v_pid IS NOT NULL AND v_pid<=0)
       OR (v_version IS NOT NULL AND length(v_version)>128) THEN
      RAISE EXCEPTION 'invalid service status entry' USING ERRCODE='22023';
    END IF;
    IF NOT EXISTS (
      SELECT 1 FROM ops.node_service_allowlist a
      WHERE a.tenant_id=v_node.tenant_id AND a.node_id=v_node.id
        AND a.service_key=v_key AND a.enabled
    ) THEN RAISE EXCEPTION 'service is not allowlisted' USING ERRCODE='42501'; END IF;
    INSERT INTO ops.node_services (
      tenant_id,node_id,service_key,status,pid,version,reported_at,received_at
    ) VALUES (
      v_node.tenant_id,v_node.id,v_key,v_status,v_pid,v_version,clock_timestamp(),clock_timestamp()
    )
    ON CONFLICT (tenant_id,node_id,service_key) DO UPDATE
      SET status=EXCLUDED.status,pid=EXCLUDED.pid,version=EXCLUDED.version,
          reported_at=EXCLUDED.reported_at,received_at=EXCLUDED.received_at;
    v_count := v_count+1;
  END LOOP;
  RETURN v_count;
END;
$fn$;

CREATE OR REPLACE FUNCTION ops.record_node_outbox_receipt(
  p_receipt_key text,p_event_type text,p_payload_sha256 text
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_node record;
  v_id uuid;
  v_existing record;
BEGIN
  IF NOT gneuro_private.api_has_scope('ops:node:outbox') THEN
    RAISE EXCEPTION 'missing ops:node:outbox scope' USING ERRCODE='42501';
  END IF;
  IF p_receipt_key IS NULL OR length(p_receipt_key) NOT BETWEEN 1 AND 200
     OR p_event_type IS NULL OR length(p_event_type) NOT BETWEEN 1 AND 100
     OR p_payload_sha256 IS NULL OR p_payload_sha256 !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid node outbox receipt' USING ERRCODE='22023';
  END IF;
  SELECT n.* INTO v_node FROM ops.nodes n
  WHERE n.tenant_id=gneuro_private.api_current_tenant_id()
    AND n.principal_id=gneuro_private.api_current_principal_id() AND n.enabled
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'enabled node principal required' USING ERRCODE='42501'; END IF;
  INSERT INTO ops.node_outbox_receipts (
    tenant_id,node_id,node_principal_id,receipt_key,event_type,payload_sha256
  ) VALUES (
    v_node.tenant_id,v_node.id,v_node.principal_id,p_receipt_key,p_event_type,p_payload_sha256
  )
  ON CONFLICT (tenant_id,node_id,receipt_key) DO NOTHING
  RETURNING id INTO v_id;
  IF FOUND THEN RETURN v_id; END IF;

  SELECT r.* INTO v_existing FROM ops.node_outbox_receipts r
  WHERE r.tenant_id=v_node.tenant_id AND r.node_id=v_node.id AND r.receipt_key=p_receipt_key;
  IF NOT FOUND OR v_existing.payload_sha256<>p_payload_sha256 OR v_existing.event_type<>p_event_type THEN
    RAISE EXCEPTION 'node outbox receipt key reused with different payload' USING ERRCODE='23505';
  END IF;
  RETURN v_existing.id;
END;
$fn$;

CREATE OR REPLACE FUNCTION ops.advance_node_sync_cursor(p_stream_key text,p_sequence bigint)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_node record; v_result bigint;
BEGIN
  IF NOT gneuro_private.api_has_scope('ops:node:outbox') THEN
    RAISE EXCEPTION 'missing ops:node:outbox scope' USING ERRCODE='42501';
  END IF;
  IF p_stream_key IS NULL OR p_stream_key !~ '^[a-z0-9][a-z0-9._-]{0,63}$' OR p_sequence<0 THEN
    RAISE EXCEPTION 'invalid node sync cursor' USING ERRCODE='22023';
  END IF;
  SELECT n.* INTO v_node FROM ops.nodes n
  WHERE n.tenant_id=gneuro_private.api_current_tenant_id()
    AND n.principal_id=gneuro_private.api_current_principal_id() AND n.enabled
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'enabled node principal required' USING ERRCODE='42501'; END IF;
  INSERT INTO ops.node_sync_cursors (tenant_id,node_id,stream_key,last_sequence)
  VALUES (v_node.tenant_id,v_node.id,p_stream_key,p_sequence)
  ON CONFLICT (tenant_id,node_id,stream_key) DO UPDATE
    SET last_sequence=EXCLUDED.last_sequence,updated_at=clock_timestamp()
    WHERE EXCLUDED.last_sequence>=ops.node_sync_cursors.last_sequence
  RETURNING last_sequence INTO v_result;
  IF NOT FOUND THEN RAISE EXCEPTION 'sync cursor cannot move backwards' USING ERRCODE='55000'; END IF;
  RETURN v_result;
END;
$fn$;

