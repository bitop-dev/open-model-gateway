---
name: benchmark-checklist
description: Vet gateway performance measurements before reporting a speedup or regression. Use for latency, throughput, contention, or suite-runtime comparisons.
---

# Benchmark checklist

Write the claim first, naming the workload, metric, and baseline. Inspect the harness to see what it measures and run it in an isolated environment. Answer all seven questions with measurements before reporting a comparison.

1. **What limited the result?** Profile in a separate run. Locate the bottleneck in gateway CPU, database waits or I/O, connection pools, the upstream, or the load generator itself.
2. **Were both sides tuned?** Use release builds and comparable production-like flags, pooling, replica counts, and data. Hold warm-up, caches, concurrency, and offered load constant except for the variable under test.
3. **Does the result fit physical limits?** Compare observed throughput with available cores, I/O and network bandwidth. Check how much of total time the changed operation could account for.
4. **How many requests failed?** Report attempts, completions, error counts by outcome, refusals, and timeouts for both sides. Show latency and goodput together when shedding can change which requests complete.
5. **Does it repeat?** Run at least five measurements per side, alternating baseline and candidate. Report the median and range, with the workload, warm-up, hardware, and build refs.
6. **Does it matter end to end?** Verify the affected flow at comparable load through the gateway, database and upstream fixture. Keep the scope of a microbenchmark claim local to the measured operation.
7. **Did the work happen?** Check an independent observable such as upstream calls, expected rows, or the accounting ledger. Catch cached, dropped, or empty work and make sure both sides completed equivalent useful work.

## Select a harness

- For gateway capacity, use the disposable Compose stack in `scripts/loadtest.py`. Run `python3 scripts/loadtest.py --help` and follow the documented setup, seed, `run`, `report`, and teardown. Record the offered rate, resulting goodput, topology, and history size. See [capacity baseline](../../../docs/operations.md#capacity-baseline).
- For admission stalls, `governance::lock_stall_tests` uses real HTTP, PostgreSQL, a restricted runtime role, and a mock upstream. With a dedicated `DATABASE_URL`, run `node .github/scripts/test-integration.mjs lock-stall` for the ignored probes. Read [lock-stall measurements](../../../docs/verification.md#ci-scheduling-and-rust-shards) for the probe's assertions and measurement knobs.
- For edit-loop timing, run `python3 -I scripts/test-fast.py --plan` on each side. Compare equivalent selections and report cold build time and warm test time separately.

Checklist inspired by [pstack's benchmark skill](https://github.com/cursor/plugins/blob/main/pstack/skills/benchmark-checklist/SKILL.md).
