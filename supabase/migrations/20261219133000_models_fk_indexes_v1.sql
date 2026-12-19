CREATE INDEX budget_policies_updated_by_fk_idx
  ON models.budget_policies(tenant_id,updated_by_principal_id);
