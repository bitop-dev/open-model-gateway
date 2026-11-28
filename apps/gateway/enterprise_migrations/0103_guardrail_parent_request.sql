-- #843 (guardrails phase 4): a model detector call (System One, later the
-- LLM judge) is its own root request, with its own route plan, reservation,
-- settlement and execution row, billed to the requesting key's workspace and
-- key lineage. `guardrail_parent_request_id` links each detector attempt to
-- the client request it inspected (that request's `root_request_id`); it is
-- NULL for every client request.
--
-- It is not a foreign key: the parent may never have an execution row (a
-- request refused by its guardrails, or by its own admission after the
-- detector ran, is never admitted). It is written once, at admission: the
-- runtime role inserts execution rows but has no UPDATE on this column
-- (deploy/staging/runtime-grants.sql), so a link is never changed.
--
-- Adding a nullable column without a default changes no row. The partial
-- index (request detail lists a parent's detector requests) holds a SHARE
-- lock on each partition for one scan. Mixed-schema replicas are not
-- supported: drain the gateway first (docs/operations.md, "Upgrade and
-- migration procedure"). `lock_timeout` is 10 s, for this transaction only;
-- on a timeout it rolls back and can be rerun.
SET LOCAL lock_timeout = '10s';

ALTER TABLE inference_executions ADD COLUMN guardrail_parent_request_id uuid;
CREATE INDEX inference_executions_guardrail_parent ON inference_executions(guardrail_parent_request_id)
 WHERE guardrail_parent_request_id IS NOT NULL;
