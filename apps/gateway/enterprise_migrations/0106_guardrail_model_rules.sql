-- #843: System One rules are written through the API. A model rule (a
-- detector model the gateway serves decides: System One, the LLM judge)
-- names what it reads of a generation request, its scope: `new_content`
-- (after the last assistant turn) or `all` (every user and tool text), and
-- `all` is the stricter value, so a local layer's tightening entry may move a
-- platform rule from `new_content` to `all`, never back. A model rule is the
-- platform's: a workspace's own layer may tighten one, never add one.
SET lock_timeout = '10s';

-- Added without a default: no row is rewritten. A model rule stored before
-- (none was written through the API) has none and reads its new content.
ALTER TABLE guardrail_rules ADD COLUMN detector_scope text
 CHECK (detector_scope IN ('new_content','all'));

-- Only a model rule names a scope. Validated in place (a scan of the small
-- rules table under this lock): no stored row has the new column set.
ALTER TABLE guardrail_rules ADD CONSTRAINT guardrail_rules_scope CHECK (
 tightens_rule_id IS NOT NULL OR detector_scope IS NULL OR detector_kind IN ('systemone','llm_judge'));

-- A tightening entry names only what it tightens (0092, 0100): now also the
-- scope, and only as `all`. 0100 named the CHECK it replaces. Every stored
-- row met that CHECK and has no scope, so it meets this one.
ALTER TABLE guardrail_rules DROP CONSTRAINT guardrail_rules_tightening;
ALTER TABLE guardrail_rules ADD CONSTRAINT guardrail_rules_tightening CHECK (
 tightens_rule_id IS NULL OR (name IS NULL AND protection IS NULL AND detector_kind IS NULL AND detector_ref IS NULL
  AND categories IS NULL AND redact_scope IS NULL AND timeout_ms IS NULL AND workloads IS NULL
  AND (uninspectable IS NULL OR uninspectable = 'deny') AND (detector_scope IS NULL OR detector_scope = 'all')
  AND cardinality(patterns) = 0
  AND (input_action IS NOT NULL OR output_mode IS NOT NULL OR on_error IS NOT NULL OR threshold IS NOT NULL
       OR uninspectable IS NOT NULL OR detector_scope IS NOT NULL)));

-- A model rule belongs to a platform layer (a workspace-type default or a
-- platform override). The detector kinds below are the model detectors this
-- release knows (`DetectorKind::model`): a later model or service detector
-- kind must be added to this list (and to guardrail_rules_scope and
-- guardrail_rules_kinds) by its own migration. Rules are only ever inserted (0092's guard refuses an
-- update), so this checks every rule from now on; a model rule in a local
-- layer stored before (none was written through the API) stays as it was.
CREATE FUNCTION guardrail_model_rules_platform() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
 IF NEW.tightens_rule_id IS NULL AND NEW.detector_kind IN ('systemone','llm_judge') AND EXISTS (
   SELECT FROM public.guardrail_rule_sets s WHERE s.id = NEW.rule_set_id AND s.layer = 'workspace_local') THEN
  RAISE EXCEPTION 'a model detector rule belongs to a platform guardrail layer; a workspace may tighten one'
   USING ERRCODE = '23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER guardrail_model_rules_platform BEFORE INSERT ON guardrail_rules
 FOR EACH ROW EXECUTE FUNCTION guardrail_model_rules_platform();

-- A personal-data rule of the pattern detector names the kinds it looks for
-- (0099); a model rule asks about personal data as a whole and names none.
-- 0099 named the CHECK it replaces. The API wrote no model rule before, but
-- a personal-data one inserted by SQL had to name kinds: the new CHECK is
-- NOT VALID, so such a row stays as it was (its kinds unread), and it holds
-- for every rule inserted from now on (rules are only ever inserted).
ALTER TABLE guardrail_rules DROP CONSTRAINT guardrail_rules_kinds;
ALTER TABLE guardrail_rules ADD CONSTRAINT guardrail_rules_kinds CHECK (
 CASE WHEN tightens_rule_id IS NOT NULL THEN cardinality(kinds) = 0
      WHEN detector_kind IN ('systemone','llm_judge') THEN cardinality(kinds) = 0
      ELSE ('personal_data' = ANY(categories)) = (cardinality(kinds) > 0) END) NOT VALID;

-- Why a refusing detector failed (#843), so the workspace error-rate alert
-- counts a broken detector and not a client's own input or limits:
-- `unavailable`, `detector_failed`, `input_too_large` or `denied`. Null on
-- other decisions and on every decision recorded before. Added without a
-- default (no rewrite); the CHECK is NOT VALID on the partitioned history,
-- which has no value in it yet, and holds for every row written from now on.
ALTER TABLE guardrail_events ADD COLUMN failure text;
ALTER TABLE guardrail_events ADD CONSTRAINT guardrail_events_failure CHECK (
 failure IS NULL OR (action = 'detector_failed'
  AND failure IN ('unavailable','detector_failed','input_too_large','denied'))) NOT VALID;
RESET lock_timeout;
