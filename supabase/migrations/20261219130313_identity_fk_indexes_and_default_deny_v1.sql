-- GP-neuro identity foundation follow-up: FK indexes and explicit default-deny policies.
-- Safe additive changes; no row data is modified.

CREATE INDEX identity_capability_grants_granted_by_idx
  ON identity.capability_grants (tenant_id,granted_by_principal_id);
CREATE INDEX identity_capability_grants_project_idx
  ON identity.capability_grants (tenant_id,project_id)
  WHERE project_id IS NOT NULL;
CREATE INDEX identity_credentials_created_by_idx
  ON identity.credentials (tenant_id,created_by_principal_id)
  WHERE created_by_principal_id IS NOT NULL;
CREATE INDEX identity_role_bindings_granted_by_idx
  ON identity.role_bindings (tenant_id,granted_by_principal_id)
  WHERE granted_by_principal_id IS NOT NULL;

CREATE POLICY credentials_no_direct_runtime_access ON identity.credentials
  FOR ALL TO gpneuro_api
  USING (false)
  WITH CHECK (false);

CREATE POLICY legacy_source_map_no_direct_runtime_access ON identity.legacy_source_map
  FOR ALL TO gpneuro_api
  USING (false)
  WITH CHECK (false);
