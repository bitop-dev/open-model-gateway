-- Decouple same-term work lease renewal from in-flight job fences while
-- preserving strict mutual exclusion on term transitions and calendar cutovers.
-- Explicit operator upgrade only (`migrate`); never applied implicitly by serve.
--
-- Adding a UNIQUE constraint over `(name, epoch, holder, report_tzdb)` makes
-- `epoch`, `holder`, and `report_tzdb` key columns in PostgreSQL's row-lock
-- classification:
--   * `omg_lease_fence` locks the lease row `FOR KEY SHARE` until commit.
--   * Same-term renewal in `omg_lease_acquire` updates only `expires_at`, so
--     PostgreSQL acquires `FOR NO KEY UPDATE`, which does not conflict with
--     `FOR KEY SHARE` held by an active job transaction of the same term.
--   * Initial acquisition or takeover updates `epoch` and `holder`, and a
--     calendar-pin cutover updates `report_tzdb`: PostgreSQL automatically
--     acquires `FOR UPDATE`, which conflicts with `FOR KEY SHARE` and waits
--     for every in-flight fenced transaction of the prior term to finish.
SET LOCAL lock_timeout = '10s';

-- `name` is already the PRIMARY KEY, so `(name, epoch, holder, report_tzdb)`
-- is trivially unique for every existing and future row.
ALTER TABLE public.work_leases
 ADD CONSTRAINT work_leases_term_key UNIQUE (name, epoch, holder, report_tzdb);

CREATE OR REPLACE FUNCTION public.omg_lease_acquire(lease text, me uuid, ttl_seconds integer)
RETURNS bigint LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE e bigint;
BEGIN
 IF me IS NULL OR ttl_seconds IS NULL OR ttl_seconds NOT BETWEEN 1 AND 3600 THEN
  RAISE EXCEPTION 'invalid work lease request';
 END IF;
 -- Same-term renewal: updating only `expires_at` takes FOR NO KEY UPDATE,
 -- so the holder's own in-flight FOR KEY SHARE fences never block renewal.
 UPDATE public.work_leases w
    SET expires_at = clock_timestamp() + make_interval(secs => ttl_seconds)
  WHERE w.name = lease
    AND w.holder = me
    AND w.expires_at > clock_timestamp()
  RETURNING w.epoch INTO e;
 IF FOUND THEN
  RETURN e;
 END IF;
 -- Initial acquisition or takeover after expiry: updating key columns
 -- (`epoch`, `holder`) takes FOR UPDATE, which waits for any in-flight
 -- FOR KEY SHARE fence of the prior term to commit or roll back.
 UPDATE public.work_leases w
    SET epoch = w.epoch + 1,
        acquired_at = clock_timestamp(),
        holder = me,
        expires_at = clock_timestamp() + make_interval(secs => ttl_seconds)
  WHERE w.name = lease
    AND (w.holder IS NULL OR w.expires_at <= clock_timestamp())
  RETURNING w.epoch INTO e;
 RETURN e;
END $$;

CREATE OR REPLACE FUNCTION public.omg_lease_fence(lease text, me uuid, term bigint)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 -- Hold FOR KEY SHARE until commit: compatible with same-term expires_at
 -- renewals (FOR NO KEY UPDATE), mutually exclusive with any term takeover
 -- or calendar-pin cutover (FOR UPDATE via work_leases_term_key).
 PERFORM 1 FROM public.work_leases w
  WHERE w.name = lease
    AND w.holder = me
    AND w.epoch = term
    AND w.expires_at > clock_timestamp()
    FOR KEY SHARE;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'work lease % term % is no longer held', lease, term USING ERRCODE = '55006';
 END IF;
END $$;

-- Align report cursor writes with `omg_lease_fence`: FOR KEY SHARE still blocks
-- calendar-pin cutovers (`report_tzdb` is in `work_leases_term_key`), without
-- conflicting with same-term `expires_at` renewals on `report_scheduler`.
CREATE OR REPLACE FUNCTION public.omg_report_set_cursor(schedule uuid, revision bigint, bundle text,
 due_at timestamptz, period_end timestamptz, delivered_end timestamptz)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE required_bundle text;
BEGIN
 SELECT report_tzdb INTO STRICT required_bundle FROM public.work_leases
  WHERE name = 'report_scheduler' FOR KEY SHARE;
 IF required_bundle IS DISTINCT FROM bundle THEN
  RAISE EXCEPTION 'report calendar bundle mismatch' USING ERRCODE = '55006';
 END IF;
 UPDATE public.report_schedules s SET next_run_at = due_at, next_period_end = period_end,
  last_period_end = coalesce(delivered_end, s.last_period_end), cursor_tzdb = required_bundle
 WHERE s.id = schedule AND s.configuration_revision = revision AND s.deleted_at IS NULL;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'report configuration changed' USING ERRCODE = '55006';
 END IF;
END $$;
