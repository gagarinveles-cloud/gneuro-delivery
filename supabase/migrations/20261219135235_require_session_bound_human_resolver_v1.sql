-- Force human authentication through a live Supabase session-bound resolver.
-- The one-argument principal lookup is not an API authentication contract.

REVOKE ALL ON FUNCTION identity.resolve_human_principal(uuid)
  FROM PUBLIC,anon,authenticated,service_role,gpneuro_api;
