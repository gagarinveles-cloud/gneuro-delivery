-- GP-neuro Admin Panel: bounded time-series sampling for 1h/24h/7d charts.
-- Applied to the Production and TEST Supabase projects on 2026-12-11.
-- Preserve the existing RPC argument defaults: CREATE OR REPLACE cannot remove them.
-- Samples evenly across the requested window, capped at 1,440 points.

CREATE OR REPLACE FUNCTION public.get_node_metrics(
  p_node uuid,
  p_since timestamptz DEFAULT (pg_catalog.now() - interval '24 hours'),
  p_limit integer DEFAULT 1440
)
RETURNS SETOF public.metrics
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO ''
AS $function$
DECLARE
  v_limit integer := least(greatest(coalesce(p_limit, 1440), 1), 1440);
  v_since timestamptz := greatest(
    coalesce(p_since, pg_catalog.now() - interval '30 days'),
    pg_catalog.now() - interval '30 days'
  );
BEGIN
  IF auth.uid() IS NULL OR NOT gneuro_private.has_role('viewer') THEN
    RAISE EXCEPTION 'forbidden';
  END IF;

  IF p_node IS NULL THEN
    RAISE EXCEPTION 'node_required';
  END IF;

  RETURN QUERY
  WITH filtered AS (
    SELECT
      m AS row_data,
      pg_catalog.row_number() OVER (ORDER BY m.ts DESC, m.id DESC) AS rn,
      pg_catalog.count(*) OVER () AS total
    FROM public.metrics AS m
    WHERE m.node_id = p_node
      AND m.ts >= v_since
  ),
  sampled AS (
    SELECT row_data, rn, total
    FROM filtered
    WHERE ((rn - 1) % greatest(
      1::bigint,
      pg_catalog.ceil(total::numeric / v_limit)::bigint
    )) = 0
  )
  SELECT (sampled.row_data).*
  FROM sampled
  ORDER BY (sampled.row_data).ts DESC, (sampled.row_data).id DESC
  LIMIT v_limit;
END
$function$;

REVOKE ALL ON FUNCTION public.get_node_metrics(uuid, timestamptz, integer) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.get_node_metrics(uuid, timestamptz, integer) TO authenticated;
