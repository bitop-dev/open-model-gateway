---
name: verify-money-path
description: Run and maintain the TLA+ models for request accounting and lease fencing. Use when reservation transitions, failover, settlement, reconciliation, or fenced writes change.
---

# Verify the money path

Sync commit: `a842943e`.

Read [spec/formal/README.md](../../../spec/formal/README.md) for the transition table, cited source guards, assumptions, and expected counterexamples. `spec/formal/MoneyPath.tla` models a request across admission, settlement, cancellation, lease expiry, failover, replica crashes, lost commit acknowledgements, and operator evidence. `spec/formal/LeaseFence.tla` models an epoch fence with two replicas taking over one work lease. A reservation expiry merely makes a row eligible for reconciliation. The work-lease fence checks authority inside the transaction that writes.

## Covered files

- `apps/gateway/enterprise_migrations/0029_work_leases.sql`
- `apps/gateway/enterprise_migrations/0030_partition_history.sql`
- `apps/gateway/enterprise_migrations/0034_history_parent_checks.sql`
- `apps/gateway/enterprise_migrations/0081_batch_runner_epoch.sql`
- `apps/gateway/enterprise_migrations/0083_batch_envelope_resolution.sql`
- `apps/gateway/enterprise_migrations/0088_reservation_transitions.sql`
- `apps/gateway/enterprise_migrations/0109_work_lease_renewal_lock.sql`
- `apps/gateway/src/governance.rs`
- `apps/gateway/src/governance/batch.rs`
- `apps/gateway/src/governance/jobs.rs`
- `apps/gateway/src/governance/locks.rs`
- `apps/gateway/src/governance/realtime.rs`
- `apps/gateway/src/governance/reconcile.rs`
- `apps/gateway/src/governance/settlement.rs`
- `apps/gateway/src/governance/tests.rs`
- `apps/gateway/src/inference/attempt.rs`
- `apps/gateway/src/inference/hand_off.rs`
- `apps/gateway/src/inference/mod.rs`
- `apps/gateway/src/inference/tests.rs`
- `apps/gateway/src/jobs/batch.rs`
- `apps/gateway/src/jobs/fence.rs`
- `apps/gateway/src/jobs/runner.rs`
- `apps/gateway/src/jobs/runner/line.rs`
- `apps/gateway/src/jobs/store.rs`
- `apps/gateway/src/leases.rs`
- `apps/gateway/src/leases/tests.rs`
- `apps/gateway/src/maintenance.rs`

## Run and interpret

From the repository root, use Docker, `curl`, and `timeout` for the pinned TLC harness. It stores tools and state outside the checkout under `TLA_WORK` (default `~/.cache/omg-formal`). Use `npm ci` before the citation rules.

```sh
spec/formal/check.sh safety
spec/formal/check.sh lease
spec/formal/check.sh mutations
spec/formal/check.sh all
npm run test:rules
# Renumber moved citations whose quoted guard still identifies one line.
npm run fix:citations
```

- Run the relevant target before edits. Diff the files above from the sync commit, including uncommitted changes, and look for new writers to the same rows. The list includes context for excluded paths so changes that cross a model boundary get noticed.
- Compare each step of an unexpected TLC trace against current Rust call sites, SQL predicates, row counts, transaction boundaries, constraints, and documented assumptions. For the work lease, read `0109_work_lease_renewal_lock.sql` alongside the original `FOR SHARE` citation in 0029. The current `FOR KEY SHARE` allows same-term renewal while blocking takeover. If the implementation allows the trace, reproduce the violated property with a real PostgreSQL test. If a model transition diverged from the implementation, fix the transition or guard and rerun. Change a property only when the product contract changed explicitly.
- Check the harness exit code and named outcomes. Deliberate counterexamples from weaker fences, mutations, and witnesses are expected where the harness says so. A masked mutation can still pass if another guard blocks the trace. TLC checks the bounded models. Use source comparison and database tests to establish what they say about the running code.
- Before advancing the sync commit, confirm the model matches the changed paths and rerun `spec/formal/check.sh all` and `npm run test:rules`. CI checks the source citations. It does not run full TLC.

## Outside the model

Realtime windows and finalization, batch envelope and line transfers, native batch and video job leases, budget and rate/in-flight counters, trigger totals, price arithmetic, partial and unbounded costs, interactions among requests, authority/catalog locks, full database lock mechanics and deadlock retries, and external side effects of leased work. The work-lease model covers the fence at commit, including the batch runner's fence design.

Workflow inspired by [pstack's formal verification maintenance skill](https://github.com/cursor/plugins/blob/main/pstack/skills/maintain-formal-verification-skill/SKILL.md).
