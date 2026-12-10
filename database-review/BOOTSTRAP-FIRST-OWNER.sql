-- GP-neuro: one-time first Owner bootstrap.
-- MANUAL, REVIEWED OPERATION ONLY. NOT EXECUTED.
-- Preconditions:
--   1) Public Auth registration is disabled.
--   2) Exactly one Auth user exists and has a confirmed email.
--   3) That user has enrolled and verified a TOTP factor.
--   4) No Owner role and no role row already exists.
-- Run once in the Production SQL Editor after the user has completed MFA setup.

BEGIN;

DO $bootstrap$
DECLARE
  v_user uuid;
  v_user_count bigint;
BEGIN
  SELECT pg_catalog.count(*) INTO v_user_count
  FROM auth.users
  WHERE deleted_at IS NULL;

  IF v_user_count <> 1 THEN
    RAISE EXCEPTION 'owner_bootstrap_requires_exactly_one_active_auth_user_found_%', v_user_count;
  END IF;

  SELECT id INTO v_user
  FROM auth.users
  WHERE deleted_at IS NULL
  ORDER BY created_at
  LIMIT 1;

  IF NOT EXISTS (
    SELECT 1
    FROM auth.users
    WHERE id = v_user
      AND confirmed_at IS NOT NULL
  ) THEN
    RAISE EXCEPTION 'owner_bootstrap_requires_confirmed_email';
  END IF;

  IF EXISTS (
    SELECT 1 FROM public.user_roles WHERE role = 'owner'
  ) THEN
    RAISE EXCEPTION 'owner_already_exists';
  END IF;

  IF EXISTS (
    SELECT 1 FROM public.user_roles WHERE user_id = v_user
  ) THEN
    RAISE EXCEPTION 'bootstrap_user_already_has_role';
  END IF;

  IF NOT EXISTS (
    SELECT 1
    FROM auth.mfa_factors
    WHERE user_id = v_user
      AND factor_type = 'totp'
      AND status = 'verified'
  ) THEN
    RAISE EXCEPTION 'owner_bootstrap_requires_verified_totp';
  END IF;

  INSERT INTO public.user_roles(user_id, role, granted_by, expires_at)
  VALUES (v_user, 'owner', v_user, NULL);
END
$bootstrap$;

COMMIT;
