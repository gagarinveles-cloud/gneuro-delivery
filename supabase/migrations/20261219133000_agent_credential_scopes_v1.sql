-- GP-neuro agent credential scope resolver v1
-- Tightens the initial identity resolver contract. No credential rows are created.

DROP FUNCTION gneuro_private.resolve_agent_credential(bytea);

CREATE FUNCTION gneuro_private.resolve_agent_credential(p_token_hash bytea)
RETURNS TABLE(
  principal_id uuid,
  tenant_id uuid,
  principal_type text,
  status text,
  credential_kind text,
  scopes text[]
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
BEGIN
  RETURN QUERY
  UPDATE identity.credentials c
     SET last_used_at = statement_timestamp()
    FROM identity.principals p
   WHERE c.token_hash = p_token_hash
     AND octet_length(p_token_hash) = 32
     AND c.revoked_at IS NULL
     AND (c.expires_at IS NULL OR c.expires_at > statement_timestamp())
     AND cardinality(c.scopes) > 0
     AND p.id = c.principal_id
     AND p.tenant_id = c.tenant_id
     AND p.status = 'active'
     AND (
       (p.principal_type='agent' AND c.credential_kind='agent_bearer')
       OR (p.principal_type='node' AND c.credential_kind='node_bearer')
       OR (p.principal_type='service' AND c.credential_kind='service_bearer')
     )
  RETURNING p.id,p.tenant_id,p.principal_type,p.status,c.credential_kind,c.scopes;
END;
$fn$;

REVOKE ALL ON FUNCTION gneuro_private.resolve_agent_credential(bytea)
  FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION gneuro_private.resolve_agent_credential(bytea)
  TO gpneuro_api;
