---
name: verify-gateway
description: Verify gateway and dashboard changes through the real HTTP, PostgreSQL, and browser paths. Use when proving a flow, its refusals, or a Spark rehearsal.
---

# Verify the gateway

Work from the repository root with Node.js 22.12 or newer, Python 3.12 or newer for journeys and Spark, and the Rust toolchain pinned in `rust-toolchain.toml`. Identify the changed entry point, the persona who can use it, and the closest refusal (wrong role, stale or missing credential, or foreign workspace). For the dashboard, choose the affected routes and user actions from the [UI feature map](references/ui-feature-map.md).

## Local checks

1. Run `npm ci` for the web and SDK dependencies. For SQL or authorization changes, use a dedicated PostgreSQL 17 test server and a role that can create disposable databases. Set `DATABASE_URL` explicitly. If no disposable local server is available, start one on an unused test port, for example the browser suite's default `54339`.

   ```sh
   docker run --rm -d --name omg-verify-pg -p 127.0.0.1:54339:5432 \
     -e POSTGRES_USER=gateway -e POSTGRES_PASSWORD=gateway -e POSTGRES_DB=gateway \
     mirror.gcr.io/library/postgres:17-alpine@sha256:d3244e8ce3f165ee3c93d9c4a4b1d0fe48b3a89e2287b717fdcbbde92d405065
   docker exec omg-verify-pg pg_isready -h 127.0.0.1 -U gateway -d gateway
   export DATABASE_URL=postgres://gateway:gateway@127.0.0.1:54339/gateway
   ```

2. Run `python3 -I scripts/test-fast.py` for the edit loop. Use `--plan` to see its selection and run the relevant database integration or runtime-grants checks if they fall outside it. SQLx and `dbtest` use disposable databases. The existing demo database on port `54349` and installed databases are outside this workflow. See [database tests and CI gates](../../../docs/verification.md#database-tests).
3. For browser behavior, install Chromium with `npx playwright install chromium`, then run `npm run test:browser`. The harness in `tests/browser/stack.mjs` builds the SPA, starts the gateway, uses real signed test OIDC, migrates a fresh PostgreSQL database, and serves a deterministic mock upstream. Use `OMG_BROWSER_ADMIN_DATABASE_URL` to select a different disposable server. Keep the full suite for flows that depend on fixtures created by earlier specs. Stop the PostgreSQL container you started with `docker stop omg-verify-pg` once the checks are done.

## HTTP journeys and Spark

Start a local gateway as described in the [local demo setup](../../../docs/local-demo.md#start-a-fresh-demo), or use an authorized Spark environment for a pushed ref. With its demo issuer and gateway running on the forwarded loopback ports, run:

```sh
python3 -I scripts/journeys list
mkdir -p .local/journeys
python3 -I scripts/journeys run --base http://127.0.0.1:3000 --label "$(git rev-parse --short HEAD)" --summary .local/journeys/summary.json
```

Use `--only` with named journeys when targeting the change. Run one suite at a time per environment. The demo exercises HTTP and refusal paths with disabled providers. Use the browser stack or the appropriate mock-provider acceptance for successful inference. See [journeys and their coverage](../../../docs/journeys.md).

For chart, CloudNativePG, or migration behavior, read the Spark skill and follow the repository's Spark instructions. Use the Spark kubeconfig through `scripts/spark-env.py`, or `kspark` for direct cluster commands. For a demo rehearsal, run `python3 -I scripts/spark-env.py up <name> --ref <ref>`, then `python3 -I scripts/spark-env.py forward <name>` in a separate terminal. For multi-replica behavior, add `--mode replicas` to `up` and run `python3 -I scripts/spark-env.py check <name>`. Run `python3 -I scripts/spark-env.py down <name>` for the environment you created. See [multi-replica rehearsal](../../../docs/verification.md#multi-replica-rehearsal-on-spark-601).

## Evidence

Drive the supported success action and its refusal through the affected entry point. Check user-visible results, HTTP status where applicable, and persistence after reload or a follow-up read. A passing Vitest or unit mock is evidence only at that layer. Claim browser or real-path verification only after exercising that path on a running gateway. Check command exit codes and inspect failed, skipped, and narrowed cases before reporting the ref, suite, personas, and observed results.

Workflow inspired by [Lauren Tan's verification skill example](https://github.com/poteto/verification-skill-example).
