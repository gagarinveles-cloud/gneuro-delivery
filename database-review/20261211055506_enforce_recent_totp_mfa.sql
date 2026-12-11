-- Enforce real, recent TOTP for privileged operations.
-- Applied to TEST first and then Production on 2026-12-11.
-- Owner/admin UI must complete Supabase TOTP challenge before privileged access.
CREATE OR REPLACE FUNCTION gneuro_private.require_recent_mfa()
RETURNS void
LANGUAGE plpgsql
SET search_path TO ''
AS $function$
DECLARE
  v_aal text;
  v_amr jsonb;
  v_now_epoch numeric;
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'not_authenticated';
  END IF;
  v_aal := COALESCE(auth.jwt()->>'aal', 'aal1');
  IF v_aal <> 'aal2' THEN
    RAISE EXCEPTION 'mfa_required';
  END IF;
  v_amr := COALESCE(auth.jwt()->'amr', '[]'::jsonb);
  v_now_epoch := extract(epoch FROM pg_catalog.now());
  IF NOT EXISTS (
    SELECT 1
    FROM pg_catalog.jsonb_array_elements(v_amr) AS method
    WHERE method->>'method' = 'totp'
      AND (method->>'timestamp') ~ '^[0-9]+([.][0-9]+)?$'
      AND (method->>'timestamp')::numeric >= v_now_epoch - 300
      AND (method->>'timestamp')::numeric <= v_now_epoch + 30
  ) THEN
    RAISE EXCEPTION 'recent_mfa_required';
  END IF;
END
$function$;

-- Command confirmation must enforce the same policy as the confirmation read.
CREATE OR REPLACE FUNCTION public.confirm_command(p_command_id uuid, p_expected_fingerprint text)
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
  IF auth.uid() IS NULL THEN RAISE EXCEPTION 'not_authenticated'; END IF;
  IF p_command_id IS NULL OR p_expected_fingerprint IS NULL
     OR p_expected_fingerprint !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'fingerprint_mismatch';
  END IF;
  PERFORM gneuro_private.lock_role_mutations();
  SELECT * INTO c FROM public.commands WHERE id=p_command_id FOR UPDATE;
  IF NOT FOUND OR c.status IS DISTINCT FROM 'awaiting_confirmation' THEN
    RAISE EXCEPTION 'command_not_confirmable';
  END IF;
  IF c.expires_at IS NULL OR c.expires_at<=pg_catalog.now() THEN
    UPDATE public.commands SET status='expired',finished_at=pg_catalog.now() WHERE id=c.id;
    INSERT INTO public.command_events(command_id,node_id,event_type) VALUES(c.id,c.node_id,'expired');
    PERFORM gneuro_private.write_audit('user','command.confirm','command',c.id::text,'failure',
      pg_catalog.jsonb_build_object('reason','expired'));
    RETURN pg_catalog.jsonb_build_object('command_id',c.id,'status','expired');
  END IF;
  IF c.fingerprint IS DISTINCT FROM p_expected_fingerprint THEN
    RAISE EXCEPTION 'fingerprint_mismatch';
  END IF;
  SELECT * INTO cat FROM public.command_catalog WHERE command=c.command;
  IF NOT FOUND OR NOT cat.enabled THEN RAISE EXCEPTION 'command_not_allowed'; END IF;
  IF NOT gneuro_private.has_role(cat.min_role) THEN RAISE EXCEPTION 'insufficient_role'; END IF;
  IF cat.confirmation_policy='owner_mfa' AND NOT gneuro_private.has_role('owner') THEN
    RAISE EXCEPTION 'owner_required';
  END IF;
  IF cat.confirmation_policy='admin_mfa' AND NOT gneuro_private.has_role('admin') THEN
    RAISE EXCEPTION 'admin_required';
  END IF;
  IF cat.confirmation_policy IN ('admin_mfa','owner_mfa') THEN
    PERFORM gneuro_private.require_recent_mfa();
  END IF;
  v_aal:=COALESCE(auth.jwt()->>'aal','aal1');
  v_auth_time_text:=auth.jwt()->>'auth_time';
  v_auth_time:=CASE
    WHEN COALESCE(v_auth_time_text,'') ~ '^[0-9]+([.][0-9]+)?$'
    THEN pg_catalog.to_timestamp(v_auth_time_text::double precision)
    ELSE pg_catalog.now()
  END;
  v_auth_method:=COALESCE(auth.jwt()->'amr'->0->>'method','unknown');
  UPDATE public.commands SET status='pending',confirmed_by=auth.uid(),
    confirmed_at=pg_catalog.now(),confirmation_aal=v_aal,
    confirmation_auth_time=v_auth_time,expires_at=pg_catalog.now()+interval '3 minutes'
  WHERE id=c.id;
  INSERT INTO public.command_confirmations(command_id,confirmed_by,fingerprint,aal,auth_time,expires_at)
  VALUES(c.id,auth.uid(),c.fingerprint,v_aal,v_auth_time,pg_catalog.now()+interval '3 minutes');
  INSERT INTO public.command_events(command_id,node_id,event_type) VALUES(c.id,c.node_id,'confirmed');
  PERFORM gneuro_private.write_audit('user','command.confirm','command',c.id::text,'success',
    pg_catalog.jsonb_build_object('command',c.command,'fingerprint',c.fingerprint,
      'auth_method',v_auth_method,'auth_time',v_auth_time,'assurance_level',v_aal));
  RETURN pg_catalog.jsonb_build_object('command_id',c.id,'status','pending');
END
$function$;
