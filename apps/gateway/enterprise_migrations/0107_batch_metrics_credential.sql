-- #58: the server load signal of batch scheduling (0022) may authenticate
-- its /metrics request: a bearer token, or a basic username and password.
-- Only secret references are stored (`env:NAME` on the provider allowlist,
-- GATEWAY_SECRET_ENV_ALLOWLIST, as a provider connection's credential_ref),
-- never a secret value; the username is configuration. Explicit operator
-- upgrade only (`migrate`); never applied implicitly by serve.
SET lock_timeout = '10s';

-- Added without defaults: no row is rewritten, and every stored row has no
-- credential, so the CHECKs hold for it (validated in place under this
-- lock; the table holds one row per configured route).
ALTER TABLE deployment_batch_scheduling
 ADD COLUMN metrics_auth text CHECK (metrics_auth IN ('bearer','basic')),
 -- No colon (RFC 7617) and no C0/C1 control character: the code points the
 -- server's own check refuses, independent of the database locale.
 ADD COLUMN metrics_username text CHECK (char_length(metrics_username) BETWEEN 1 AND 128
  AND metrics_username !~ '[:\x01-\x1f\x7f-\x9f]'),
 ADD COLUMN metrics_secret_ref text CHECK (metrics_secret_ref ~ '^env:[A-Z_][A-Z0-9_]{0,127}$');

-- A credential belongs to a metrics URL; a bearer token has no username, a
-- basic credential has one, and each names exactly one reference.
ALTER TABLE deployment_batch_scheduling ADD CONSTRAINT deployment_batch_scheduling_metrics_auth CHECK (
 (metrics_auth IS NULL AND metrics_username IS NULL AND metrics_secret_ref IS NULL)
 OR (metrics_url IS NOT NULL AND metrics_secret_ref IS NOT NULL
     AND ((metrics_auth = 'bearer' AND metrics_username IS NULL)
          OR (metrics_auth = 'basic' AND metrics_username IS NOT NULL))));
