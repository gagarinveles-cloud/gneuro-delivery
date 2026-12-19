-- Align database identity resolvers with the Go Control API contract.
-- Machine token plaintext is hashed in Go and sent only as SHA-256 bytea.
-- Human resolution requires a live Supabase Auth session row.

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

  IF p_credential_kind IN ('agent_bearer','service_bearer') AND NOT EXISTS (
    SELECT 1 FROM agents.agent_instances ai
    WHERE ai.tenant_id=v_principal.tenant_id AND ai.principal_id=v_principal.id
      AND ((p_credential_kind='agent_bearer' AND ai.runtime_kind IN ('local','cloud'))
        OR (p_credential_kind='service_bearer' AND ai.runtime_kind='service'))
      AND ai.status<>'revoked'
  ) THEN RAISE EXCEPTION 'active Agent Instance must be provisioned before credential issue' USING ERRCODE='55000'; END IF;
  IF p_credential_kind='node_bearer' AND NOT EXISTS (
    SELECT 1 FROM ops.nodes n
    WHERE n.tenant_id=v_principal.tenant_id AND n.principal_id=v_principal.id AND n.enabled
  ) THEN RAISE EXCEPTION 'node must be registered and enabled before credential issue' USING ERRCODE='55000'; END IF;

  v_token := 'gpn_' || rtrim(
    translate(encode(uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()),'base64'),'+/','-_'),'='
  );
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

CREATE OR REPLACE FUNCTION identity.resolve_agent_credential(p_token_hash bytea)
RETURNS TABLE(
  credential_id uuid,tenant_id uuid,principal_id uuid,principal_type text,
  display_name text,status text,credential_kind text,scopes text[],expires_at timestamptz
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE v_credential record;
BEGIN
  IF p_token_hash IS NULL OR octet_length(p_token_hash)<>32 THEN RETURN; END IF;
  SELECT c.id AS credential_id,c.tenant_id,c.principal_id,c.scopes,c.expires_at,
         c.credential_kind,p.principal_type,p.display_name,p.status
  INTO v_credential
  FROM identity.credentials c
  JOIN identity.principals p
    ON p.tenant_id=c.tenant_id AND p.id=c.principal_id
  LEFT JOIN agents.agent_instances ai
    ON ai.tenant_id=p.tenant_id AND ai.principal_id=p.id
  LEFT JOIN ops.nodes n
    ON n.tenant_id=p.tenant_id AND n.principal_id=p.id
  WHERE c.token_hash=p_token_hash AND c.revoked_at IS NULL
    AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())
    AND p.status='active'
    AND (
      (c.credential_kind='agent_bearer' AND p.principal_type='agent'
        AND ai.runtime_kind IN ('local','cloud') AND ai.status='active')
      OR (c.credential_kind='node_bearer' AND p.principal_type='node' AND n.enabled)
      OR (c.credential_kind='service_bearer' AND p.principal_type='service'
        AND ai.runtime_kind='service' AND ai.status='active')
    )
  FOR UPDATE OF c;
  IF NOT FOUND THEN RETURN; END IF;
  UPDATE identity.credentials SET last_used_at=clock_timestamp()
  WHERE id=v_credential.credential_id;
  RETURN QUERY SELECT v_credential.credential_id,v_credential.tenant_id,
    v_credential.principal_id,v_credential.principal_type,v_credential.display_name,
    v_credential.status,v_credential.credential_kind,v_credential.scopes,v_credential.expires_at;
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
DECLARE v_hash bytea;
BEGIN
  IF p_token IS NULL OR p_token !~ '^gpn_[A-Za-z0-9_-]{43}$' THEN RETURN; END IF;
  v_hash := extensions.digest(convert_to(p_token,'UTF8'),'sha256');
  RETURN QUERY
  SELECT r.credential_id,r.tenant_id,r.principal_id,r.principal_type,
         r.display_name,r.scopes,r.expires_at
  FROM identity.resolve_agent_credential(v_hash) r;
END;
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.resolve_human_principal(
  p_auth_user_id uuid,p_session_id uuid
)
RETURNS TABLE(principal_id uuid,tenant_id uuid,principal_type text,status text)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $fn$
  SELECT p.id,ua.tenant_id,p.principal_type,p.status
  FROM auth.sessions s
  JOIN auth.users u ON u.id=s.user_id
  JOIN identity.user_accounts ua ON ua.auth_user_id=s.user_id
  JOIN identity.principals p ON p.tenant_id=ua.tenant_id AND p.id=ua.principal_id
  WHERE s.id=p_session_id AND s.user_id=p_auth_user_id
    AND (s.not_after IS NULL OR s.not_after>statement_timestamp())
    AND u.deleted_at IS NULL
    AND (u.banned_until IS NULL OR u.banned_until<=statement_timestamp())
    AND u.email_confirmed_at IS NOT NULL
    AND u.is_anonymous=false
    AND p.principal_type='human' AND p.status='active';
$fn$;

CREATE OR REPLACE FUNCTION gneuro_private.resolve_agent_credential(p_token_hash bytea)
RETURNS TABLE(
  principal_id uuid,tenant_id uuid,principal_type text,status text,
  credential_kind text,scopes text[]
)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
  SELECT r.principal_id,r.tenant_id,r.principal_type,r.status,r.credential_kind,r.scopes
  FROM identity.resolve_agent_credential(p_token_hash) r;
$fn$;

REVOKE ALL ON FUNCTION identity.resolve_agent_credential(bytea) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION identity.resolve_agent_credential(text) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.resolve_human_principal(uuid,uuid) FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON FUNCTION gneuro_private.resolve_agent_credential(bytea) FROM PUBLIC,anon,authenticated,service_role;

GRANT EXECUTE ON FUNCTION identity.resolve_agent_credential(text) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION gneuro_private.resolve_human_principal(uuid,uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION gneuro_private.resolve_agent_credential(bytea) TO gpneuro_api;
