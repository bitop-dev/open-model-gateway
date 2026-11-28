-- #50: image input tokens of an image edit, priced at their own rate. A v3
-- price may state an `input_image_tokens` line (/M tokens, no variants, no
-- prompt tiers, one line, like the realtime audio-token lines); an edit's
-- reservation records that it is one (`image_edit`, written at admission)
-- and, at settlement, the image input tokens the provider reported, valued
-- at that line, the rest of its uncached input at `input_tokens`. Prices
-- written before keep their lines and serve everything but edits as before.
--
-- Drain the gateway first (scale it to 0; docs/operations.md, "Upgrade and
-- migration procedure"): a replica of the previous release names neither
-- column, so it would admit edits it values at the text rate. Apply
-- `deploy/staging/runtime-grants.sql` before the new binary starts: it
-- grants UPDATE on `input_image_tokens`, which every settlement names.
-- `lock_timeout` is 10 s, for this transaction only; on a timeout it rolls
-- back and can be rerun.
SET LOCAL lock_timeout = '10s';

-- Both columns are added without a rewrite: a constant default and a
-- nullable column are catalog changes, on the partitioned table and every
-- month partition. Every earlier row is no edit with no image count.
ALTER TABLE governance_reservations
 ADD COLUMN image_edit boolean NOT NULL DEFAULT false,
 ADD COLUMN input_image_tokens bigint;

-- An image count belongs to an edit and is never negative. NOT VALID: no
-- earlier row has a count (the column is new), and validating would scan
-- every partition under the lock.
ALTER TABLE governance_reservations ADD CONSTRAINT governance_reservations_input_image_tokens
 CHECK (input_image_tokens IS NULL OR (image_edit AND input_image_tokens >= 0)) NOT VALID;

-- Price lines: `input_image_tokens` joins the audio-token lines priced
-- beside a valid base price. Must mirror billing::v3 exactly.
CREATE OR REPLACE FUNCTION public.valid_price_lines(v jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE l jsonb; k text; m text; n integer; side jsonb:='[]'; rest jsonb:='[]'; seen text[]:='{}';
BEGIN
 IF v IS NULL OR jsonb_typeof(v)<>'array' OR jsonb_array_length(v) NOT BETWEEN 1 AND 64 THEN RETURN false; END IF;
 FOR l IN SELECT jsonb_array_elements(v) LOOP
  IF jsonb_typeof(l)='object' AND jsonb_typeof(l->'meter')='string'
   AND l->>'meter' IN ('input_audio_tokens','cache_read_audio_tokens','output_audio_tokens','input_image_tokens') THEN
   side:=side||jsonb_build_array(l);
  ELSE
   rest:=rest||jsonb_build_array(l);
  END IF;
 END LOOP;
 IF jsonb_array_length(side)=0 THEN RETURN public.valid_price_lines_base(v); END IF;
 IF jsonb_array_length(rest)=0 OR NOT public.valid_price_lines_base(rest) THEN RETURN false; END IF;
 FOR l IN SELECT jsonb_array_elements(side) LOOP
  m:=l->>'meter';
  IF m=ANY(seen) THEN RETURN false; END IF;
  seen:=seen||m;
  FOR k IN SELECT jsonb_object_keys(l) LOOP
   IF NOT(k=ANY(ARRAY['meter','microusd_per_batch','batch','unit_label','sku_label','not_applicable'])) THEN RETURN false; END IF;
  END LOOP;
  SELECT count(*) INTO n FROM jsonb_object_keys(l);
  IF l ? 'not_applicable' THEN
   IF n<>2 OR l->'not_applicable'<>'true'::jsonb THEN RETURN false; END IF;
  ELSE
   IF n<>5 OR NOT public.valid_i64_string(l->'microusd_per_batch') OR jsonb_typeof(l->'batch')<>'number'
    OR (l->>'batch')::numeric<>1000000 OR jsonb_typeof(l->'unit_label')<>'string' OR l->>'unit_label'<>'/M tokens'
    OR jsonb_typeof(l->'sku_label')<>'string' OR btrim(l->>'sku_label')='' OR char_length(l->>'sku_label')>80
    OR (l->>'sku_label') ~ '[[:cntrl:]]' THEN RETURN false; END IF;
  END IF;
 END LOOP;
 RETURN true;
END $$;

-- Settled components: an edit's v3 breakdown may add
-- `input_image_tokens_microusd` (written only when nonzero) to what was
-- valid before. Everything else is the earlier rule, unchanged.
CREATE OR REPLACE FUNCTION public.valid_cost_components(v jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE k text; n integer; amount numeric; audio text[]:=ARRAY['input_audio_tokens_microusd','cache_read_audio_tokens_microusd','output_audio_tokens_microusd'];
 image text:='input_image_tokens_microusd';
BEGIN
 IF v IS NOT NULL AND jsonb_typeof(v)='object' AND v ? image THEN
  IF v ?| audio OR NOT public.valid_i64_string(v->image) THEN RETURN false; END IF;
  SELECT count(*) INTO n FROM jsonb_object_keys(v - image);
  IF n NOT IN (12,13) OR NOT public.valid_cost_components_base(v - image) THEN RETURN false; END IF;
  SELECT sum((value #>> '{}')::numeric) INTO amount FROM jsonb_each(v);
  RETURN amount<=9223372036854775807;
 END IF;
 IF v IS NULL OR jsonb_typeof(v)<>'object' OR NOT (v ?| audio) THEN RETURN public.valid_cost_components_base(v); END IF;
 IF NOT (v ?& audio) THEN RETURN false; END IF;
 SELECT count(*) INTO n FROM jsonb_object_keys(v - audio);
 IF n<>12 OR NOT public.valid_cost_components_base(v - audio) THEN RETURN false; END IF;
 FOREACH k IN ARRAY audio LOOP
  IF NOT public.valid_i64_string(v->k) THEN RETURN false; END IF;
 END LOOP;
 SELECT sum((value #>> '{}')::numeric) INTO amount FROM jsonb_each(v);
 RETURN amount<=9223372036854775807;
END $$;
