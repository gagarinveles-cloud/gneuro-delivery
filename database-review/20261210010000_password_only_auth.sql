-- GP-neuro Admin: password-only authentication policy.
-- Candidate migration. Apply to TEST first; do not apply to Production until accepted.
-- Authorization remains enforced by auth.uid(), active roles, SECURITY DEFINER
-- function checks, RLS, node-agent identity checks, command allowlists,
-- fingerprints, expiry/leases, and append-only audit logging.
-- This migration removes only the requirement for AAL2 / recent MFA.

BEGIN;

-- Privileged roles resolve for authenticated AAL1 sessions.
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
$function$;

-- Legacy function name is retained because reviewed RPCs call it.
-- Its new contract is authentication only; each caller must still enforce
-- the appropriate owner/admin/viewer role before mutation.
CREATE OR REPLACE FUNCTION gneuro_private.require_recent_mfa()
RETURNS void
LANGUAGE plpgsql
SET search_path TO ''
AS $function$
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'not_authenticated';
  END IF;
END
$function$;

COMMENT ON FUNCTION gneuro_private.require_recent_mfa() IS
  'Legacy name. Password-only policy: verifies an authenticated user exists; callers must enforce role authorization independently.';

-- Password-only confirmation retains every non-MFA control:
-- authenticated identity, row lock, status/expiry, fingerprint, command
-- catalog, minimum role, owner/admin policy, audit, and short execution lease.
CREATE OR REPLACE FUNCTION public.confirm_command(
  p_command_id uuid,
  p_expected_fingerprint text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO ''
AS $function$
DECLARE
  c public.commands%rowtype;
  cat public.command_catalog%rowtype;
  v_aal text;
  v_auth_time timestamptz;
  v_auth_time_text text;
  v_auth_method text;
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'not_authenticated';
  END IF;

  IF p_command_id IS NULL
     OR p_expected_fingerprint IS NULL
     OR p_expected_fingerprint !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'fingerprint_mismatch';
  END IF;

  PERFORM gneuro_private.lock_role_mutations();

  SELECT * INTO c
    FROM public.commands
   WHERE id = p_command_id
   FOR UPDATE;

  IF NOT FOUND OR c.status IS DISTINCT FROM 'awaiting_confirmation' THEN
    RAISE EXCEPTION 'command_not_confirmable';
  END IF;

  IF c.expires_at IS NULL OR c.expires_at <= pg_catalog.now() THEN
    UPDATE public.commands
       SET status = 'expired',
           finished_at = pg_catalog.now()
     WHERE id = c.id;

    INSERT INTO public.command_events(command_id,node_id,event_type)
    VALUES(c.id,c.node_id,'expired');

    PERFORM gneuro_private.write_audit(
      'user','command.confirm','command',c.id::text,'failure',
      pg_catalog.jsonb_build_object('reason','expired')
    );

    RETURN pg_catalog.jsonb_build_object(
      'command_id',c.id,'status','expired'
    );
  END IF;

  IF c.fingerprint IS DISTINCT FROM p_expected_fingerprint THEN
    RAISE EXCEPTION 'fingerprint_mismatch';
  END IF;

  SELECT * INTO cat
    FROM public.command_catalog
   WHERE command = c.command;

  IF NOT FOUND OR NOT cat.enabled THEN
    RAISE EXCEPTION 'command_not_allowed';
  END IF;

  IF NOT gneuro_private.has_role(cat.min_role) THEN
    RAISE EXCEPTION 'insufficient_role';
  END IF;

  IF cat.confirmation_policy = 'owner_mfa'
     AND NOT gneuro_private.has_role('owner') THEN
    RAISE EXCEPTION 'owner_required';
  END IF;

  IF cat.confirmation_policy = 'admin_mfa'
     AND NOT gneuro_private.has_role('admin') THEN
    RAISE EXCEPTION 'admin_required';
  END IF;

  -- Record the actual assurance level and auth_time claim; do not fabricate
  -- an MFA event or claim that a password login is a second factor.
  v_aal := COALESCE(auth.jwt()->>'aal','aal1');
  v_auth_time_text := auth.jwt()->>'auth_time';
  v_auth_time := CASE
    WHEN COALESCE(v_auth_time_text,'') ~ '^[0-9]+([.][0-9]+)?$'
      THEN pg_catalog.to_timestamp(v_auth_time_text::double precision)
    ELSE pg_catalog.now()
  END;
  v_auth_method := COALESCE(auth.jwt()->'amr'->0->>'method','unknown');

  UPDATE public.commands
     SET status = 'pending',
         confirmed_by = auth.uid(),
         confirmed_at = pg_catalog.now(),
         confirmation_aal = v_aal,
         confirmation_auth_time = v_auth_time,
         expires_at = pg_catalog.now() + interval '3 minutes'
   WHERE id = c.id;

  INSERT INTO public.command_confirmations(
    command_id,confirmed_by,fingerprint,aal,auth_time,expires_at
  )
  VALUES(
    c.id,auth.uid(),c.fingerprint,v_aal,v_auth_time,
    pg_catalog.now() + interval '3 minutes'
  );

  INSERT INTO public.command_events(command_id,node_id,event_type)
  VALUES(c.id,c.node_id,'confirmed');

  PERFORM gneuro_private.write_audit(
    'user','command.confirm','command',c.id::text,'success',
    pg_catalog.jsonb_build_object(
      'command',c.command,
      'fingerprint',c.fingerprint,
      'auth_method',v_auth_method,
      'auth_time',v_auth_time,
      'assurance_level',v_aal
    )
  );

  RETURN pg_catalog.jsonb_build_object(
    'command_id',c.id,'status','pending'
  );
END
$function$;

-- Role and expiry checks remain in this RPC. The helper above now verifies
-- authentication only and no longer requires AAL2/recent TOTP.
CREATE OR REPLACE FUNCTION public.get_command_confirmation(p_command_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO ''
AS $function$
DECLARE
  c public.commands%rowtype;
  cat public.command_catalog%rowtype;
BEGIN
  IF auth.uid() IS NULL OR p_command_id IS NULL THEN
    RAISE EXCEPTION 'invalid_request';
  END IF;

  SELECT * INTO c FROM public.commands WHERE id=p_command_id;
  IF NOT FOUND OR c.status IS DISTINCT FROM 'awaiting_confirmation' THEN
    RAISE EXCEPTION 'command_not_confirmable';
  END IF;

  IF c.expires_at IS NULL OR c.expires_at<=pg_catalog.now() THEN
    RAISE EXCEPTION 'command_expired';
  END IF;

  SELECT * INTO cat FROM public.command_catalog WHERE command=c.command;
  IF NOT FOUND OR NOT cat.enabled
     OR NOT gneuro_private.has_role(cat.min_role) THEN
    RAISE EXCEPTION 'insufficient_role';
  END IF;

  IF cat.confirmation_policy='owner_mfa'
     AND NOT gneuro_private.has_role('owner') THEN
    RAISE EXCEPTION 'owner_required';
  END IF;
  IF cat.confirmation_policy='admin_mfa'
     AND NOT gneuro_private.has_role('admin') THEN
    RAISE EXCEPTION 'admin_required';
  END IF;

  PERFORM gneuro_private.require_recent_mfa();

  RETURN pg_catalog.jsonb_build_object(
    'command_id',c.id,
    'node_id',c.node_id,
    'command',c.command,
    'args',c.args,
    'fingerprint',c.fingerprint,
    'expires_at',c.expires_at,
    'confirmation_policy',cat.confirmation_policy
  );
END
$function$;

COMMIT;
