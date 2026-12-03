-- #960: optional client-supplied session and app labels on guardrail
-- decisions, so input-refused requests (which have no execution row) retain
-- their session and app in request detail, ?session_id=... filters and
-- Sessions views. Same bounds and label rules as inference_executions
-- (0009_request_telemetry.sql).
--
-- Columns are added without defaults (no rewrite), and their CHECK constraints
-- are NOT VALID so existing partitions of the partitioned history table are
-- not scanned under this migration's exclusive lock while every row inserted
-- from now on is checked.
SET LOCAL lock_timeout = '10s';

ALTER TABLE guardrail_events
 ADD COLUMN client_session_id text,
 ADD COLUMN client_app text;

ALTER TABLE guardrail_events
 ADD CONSTRAINT guardrail_events_client_session_id CHECK (
  client_session_id IS NULL OR (char_length(client_session_id) BETWEEN 1 AND 128
   AND client_session_id !~ '[[:cntrl:]]' AND client_session_id = btrim(client_session_id))) NOT VALID,
 ADD CONSTRAINT guardrail_events_client_app CHECK (
  client_app IS NULL OR (char_length(client_app) BETWEEN 1 AND 200
   AND client_app !~ '[[:cntrl:]]' AND client_app = btrim(client_app))) NOT VALID;

CREATE INDEX guardrail_events_workspace_session ON guardrail_events (workspace_id, client_session_id, created_at)
 WHERE client_session_id IS NOT NULL;
