-- GP-neuro Admin Panel: list nodes through a narrow, role-checked RPC.
-- Candidate only. NOT APPLIED to Production or Test.
-- The nodes table intentionally has no direct SELECT grant for authenticated;
-- the previous static UI queried it directly and therefore could not load nodes.

CREATE OR REPLACE FUNCTION public.get_nodes()
RETURNS TABLE (
  id uuid,
  name text,
  agent_user_id uuid,
  enabled boolean,
  created_at timestamptz,
  last_seen_at timestamptz
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO ''
AS $function$
BEGIN
  IF auth.uid() IS NULL OR NOT gneuro_private.has_role('viewer') THEN
    RAISE EXCEPTION 'forbidden';
  END IF;

  RETURN QUERY
  SELECT n.id, n.name, CASE WHEN gneuro_private.has_role('owner') THEN n.agent_user_id ELSE NULL::uuid END, n.enabled, n.created_at, n.last_seen_at
  FROM public.nodes AS n
  ORDER BY n.created_at DESC, n.id;
END
$function$;

REVOKE ALL ON FUNCTION public.get_nodes() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.get_nodes() TO authenticated;
