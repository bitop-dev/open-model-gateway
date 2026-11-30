# Open Model Gateway: unreleased

Notes for changes on `main` after [v0.21.0](v0.21.0.md). They become the next release's notes.

## Batch scheduling: server metrics behind an auth proxy (#58)

The server load signal of a route's batch scheduling can now read a `/metrics` that needs a credential: a bearer token, or a basic username and password ([batches](../batches.md#server-load-signal)).

- **References only.** Each secret is an `env:` reference on the provider allowlist (`GATEWAY_SECRET_ENV_ALLOWLIST`), resolved the same way as a local provider connection's credential. The management API and the route page never return it.
- **Where it goes.** The credential is sent only to the route's approved metrics URL: no redirects, proxies or retries, and the approval's scheme rule (plain HTTP only to an approved private address).
- **Failures.** A 401 or 403, or a reference that cannot be resolved, pauses the route as `metrics_unavailable`, with the error `unauthorized` or `credential_unavailable`.
- **Editing.** On the route page you set, replace or remove the credential; the stored one is kept while the URL is unchanged.
- **Migration 0107** adds `metrics_auth`, `metrics_username` and `metrics_secret_ref` to `deployment_batch_scheduling`. The runtime grants add `UPDATE` on the three columns: run `grants apply` and `grants verify` after `migrate`, before the new binary starts. Existing rows have no credential and behave as before.
