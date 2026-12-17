-- Applied to isolated test project qwommrrrgtxfkduzhwde only.
-- Do not apply to production without a separate reviewed migration.

-- Remove obsolete MFA/AAL metadata from role lookup.
CREATE OR REPLACE FUNCTION public.get_my_role()
RETURNS jsonb
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path TO ''
AS $function$
  SELECT COALESCE(
    (
      SELECT pg_catalog.jsonb_build_object('role', ur.role)
      FROM public.user_roles AS ur
      WHERE ur.user_id = auth.uid()
        AND (ur.expires_at IS NULL OR ur.expires_at > pg_catalog.now())
      LIMIT 1
    ),
    pg_catalog.jsonb_build_object('role', NULL)
  )
$function$;

-- Command confirmation remains password/session authenticated + role guarded.
-- No AAL, MFA, TOTP or auth_time requirement or metadata.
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
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'not_authenticated' USING ERRCODE = '42501';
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
    RAISE EXCEPTION 'insufficient_role' USING ERRCODE = '42501';
  END IF;

  IF cat.confirmation_policy = 'owner_confirm'
     AND NOT gneuro_private.has_role('owner') THEN
    RAISE EXCEPTION 'owner_required' USING ERRCODE = '42501';
  END IF;

  IF cat.confirmation_policy = 'admin_confirm'
     AND NOT gneuro_private.has_role('admin') THEN
    RAISE EXCEPTION 'admin_required' USING ERRCODE = '42501';
  END IF;

  UPDATE public.commands
     SET status = 'pending',
         confirmed_by = auth.uid(),
         confirmed_at = pg_catalog.now(),
         expires_at = pg_catalog.now() + interval '3 minutes'
   WHERE id = c.id;

  INSERT INTO public.command_confirmations(
    command_id,confirmed_by,fingerprint,expires_at
  )
  VALUES(
    c.id,auth.uid(),c.fingerprint,
    pg_catalog.now() + interval '3 minutes'
  );

  INSERT INTO public.command_events(command_id,node_id,event_type)
  VALUES(c.id,c.node_id,'confirmed');

  PERFORM gneuro_private.write_audit(
    'user','command.confirm','command',c.id::text,'success',
    pg_catalog.jsonb_build_object(
      'command',c.command,
      'fingerprint',c.fingerprint
    )
  );

  RETURN pg_catalog.jsonb_build_object(
    'command_id',c.id,'status','pending'
  );
END
$function$;

ALTER TABLE public.command_confirmations
  DROP CONSTRAINT IF EXISTS command_confirmations_aal_check,
  DROP COLUMN IF EXISTS aal,
  DROP COLUMN IF EXISTS auth_time;

ALTER TABLE public.commands
  DROP COLUMN IF EXISTS confirmation_aal,
  DROP COLUMN IF EXISTS confirmation_auth_time;

-- Restrict future object grants in exposed schema for postgres-created objects.
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE ALL ON TABLES FROM anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE ALL ON SEQUENCES FROM anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC, anon, authenticated, service_role;

-- Trigger execution is checked when the trigger is created; direct RPC execution
-- is unnecessary and is revoked as defense in depth.
REVOKE EXECUTE ON FUNCTION gneuro_private.prevent_agent_message_mutation()
  FROM PUBLIC, anon, authenticated;
