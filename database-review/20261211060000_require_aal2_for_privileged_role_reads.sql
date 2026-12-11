-- Restrict privileged owner/admin role predicates to AAL2 sessions.
-- get_my_role returns only the caller's own role plus an MFA-required flag so
-- the browser can present the TOTP challenge before any privileged data loads.
CREATE OR REPLACE FUNCTION gneuro_private.current_role()
RETURNS public.app_role
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path TO ''
AS $function$
  SELECT ur.role
  FROM public.user_roles AS ur
  WHERE ur.user_id = auth.uid()
    AND (ur.expires_at IS NULL OR ur.expires_at > pg_catalog.now())
    AND (
      ur.role = 'viewer'::public.app_role
      OR COALESCE(auth.jwt()->>'aal','aal1') = 'aal2'
    )
$function$;

CREATE OR REPLACE FUNCTION public.get_my_role()
RETURNS jsonb
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path TO ''
AS $function$
  SELECT COALESCE(
    (
      SELECT pg_catalog.jsonb_build_object(
        'role', ur.role,
        'mfa_required',
          ur.role IN ('owner'::public.app_role,'admin'::public.app_role)
          AND COALESCE(auth.jwt()->>'aal','aal1') <> 'aal2'
      )
      FROM public.user_roles AS ur
      WHERE ur.user_id = auth.uid()
        AND (ur.expires_at IS NULL OR ur.expires_at > pg_catalog.now())
      LIMIT 1
    ),
    pg_catalog.jsonb_build_object('role', NULL, 'mfa_required', false)
  )
$function$;
