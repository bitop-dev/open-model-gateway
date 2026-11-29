-- #844: an LLM-judge rule of category `custom` judges by a rubric of the
-- Platform Admin's own, stored with the rule. A rubric is one line of text
-- (1 to 2,000 characters, not only whitespace; no control character, line
-- or paragraph separator or invisible format character, so it is one line
-- and reads as what it is), on a judge rule only, never on a tightening
-- entry; a custom rule carries either its patterns (the pattern detector)
-- or its rubric (the judge), never both, and a judge rule carries no
-- patterns.
--
-- The column is nullable with no default: a catalog-only change, no table
-- rewrite. Every existing row has no rubric.
SET LOCAL lock_timeout = '10s';

ALTER TABLE guardrail_rules ADD COLUMN rubric text;

-- A custom rule carries its patterns (0092): now its patterns or its
-- rubric. The 0092 CHECK has a generated name, so it is found by its
-- definition; exactly one must match.
DO $$
DECLARE c record; n int := 0;
BEGIN
 FOR c IN SELECT conname FROM pg_constraint
   WHERE conrelid = 'public.guardrail_rules'::regclass AND contype = 'c'
     AND pg_get_constraintdef(oid) LIKE '%''custom''::text = ANY (categories)) = (cardinality(patterns) > 0)%' LOOP
  EXECUTE format('ALTER TABLE public.guardrail_rules DROP CONSTRAINT %I', c.conname);
  n := n + 1;
 END LOOP;
 IF n <> 1 THEN
  RAISE EXCEPTION '0105: expected one custom-patterns CHECK on guardrail_rules, found %', n
   USING ERRCODE = '23514',
   HINT = 'Compare with SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = ''public.guardrail_rules''::regclass AND contype = ''c''; the 0092 CHECK says a custom rule carries its patterns.';
 END IF;
END $$;

-- Both validated in place (a scan of the small rules table under this
-- migration's lock). No stored row can violate them: every row has no
-- rubric, and every row met the 0092 CHECK the first replaces, which it
-- states again when the rubric is null.
ALTER TABLE guardrail_rules ADD CONSTRAINT guardrail_rules_custom CHECK (
 tightens_rule_id IS NOT NULL OR (
  ('custom' = ANY(categories)) = (cardinality(patterns) > 0 OR rubric IS NOT NULL)
  AND NOT (cardinality(patterns) > 0 AND rubric IS NOT NULL)));

-- The same rules as the gateway's (`guardrails::judge::valid_rubric`): a
-- character that is not whitespace, and none of the refused ones.
ALTER TABLE guardrail_rules ADD CONSTRAINT guardrail_rules_rubric CHECK (
 rubric IS NULL OR (tightens_rule_id IS NULL AND detector_kind = 'llm_judge'
  AND char_length(rubric) BETWEEN 1 AND 2000
  AND rubric ~ '[^[:space:]\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]'
  AND rubric !~ '[\x01-\x1f\x7f-\x9f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]'));

-- A judge rule carries no patterns: a custom judge rule judges by its
-- rubric. No judge rule is stored yet (none can be written), so validation
-- cannot fail.
ALTER TABLE guardrail_rules ADD CONSTRAINT guardrail_rules_judge_patterns CHECK (
 detector_kind IS DISTINCT FROM 'llm_judge' OR cardinality(patterns) = 0);
