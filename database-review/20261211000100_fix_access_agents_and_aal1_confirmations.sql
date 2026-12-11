-- GP-neuro Admin Panel follow-up: correct access-agent return type and AAL1 confirmation.
-- Applied to TEST and Production on 2026-12-11.
-- Explicit auth.uid() check is retained for the owner-only SECURITY DEFINER RPC.

CREATE OR REPLACE FUNCTION public.get_access_agents()
RETURNS TABLE(
  user_id uuid,
  email text,
  enabled boolean,
  expires_at timestamptz,
  created_by uuid,
  created_at timestamptz
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO ''
AS $function$
BEGIN
  IF auth.uid() IS NULL OR NOT gneuro_private.has_role('owner') THEN
    RAISE EXCEPTION 'owner_required';
  END IF;

  RETURN QUERY
  SELECT a.user_id, u.email::text, a.enabled, a.expires_at, a.created_by, a.created_at
  FROM public.access_agents AS a
  JOIN auth.users AS u ON u.id = a.user_id
  ORDER BY a.created_at DESC;
END
$function$;

REVOKE ALL ON FUNCTION public.get_access_agents() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.get_access_agents() TO authenticated;

-- Password-only confirmation stores the actual JWT assurance level.
-- Accept aal1 and aal2; do not claim a password-only session used MFA.
ALTER TABLE public.command_confirmations
  DROP CONSTRAINT command_confirmations_aal_check;
ALTER TABLE public.command_confirmations
  ADD CONSTRAINT command_confirmations_aal_check CHECK (aal IN ('aal1','aal2'));
