-- GP-neuro Admin Panel security hardening
-- Candidate migration: NOT APPLIED to any Supabase project.
-- Review finding: owner/admin role checks currently resolve from user_roles
-- without requiring the session JWT to have aal2. This allows some privileged
-- read RPCs and RLS-protected reads at aal1, despite the owner/admin MFA policy.
--
-- This change enforces aal2 centrally for owner/admin roles. Viewer access and
-- the separate access-agent identity path remain unchanged. Existing
-- require_recent_mfa() checks continue to enforce a recent MFA event for
-- sensitive mutations and command confirmation.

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
      ur.role = 'viewer'
      OR (auth.jwt()->>'aal') IS NOT DISTINCT FROM 'aal2'
    )
$function$;

-- Expected behavior after applying in a controlled environment:
-- 1. viewer + aal1 -> viewer
-- 2. viewer + aal2 -> viewer
-- 3. admin/owner + aal1 -> NULL (no privileged role)
-- 4. admin/owner + aal2 -> assigned role
-- 5. expired role -> NULL at either AAL
--
-- Do not apply to production until tested with separate viewer, admin, and
-- owner sessions, including an aal1 session with an enrolled MFA factor.
