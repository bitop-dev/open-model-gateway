# Repository guidance

The single-enterprise rebuild is in progress; `docs/enterprise-rebuild.md` (approved decisions and scope) supersedes legacy multi-organization assumptions. Implement the new schema only on fresh, explicitly selected databases; never reset or migrate an old installation implicitly.

## Execution cadence

Speed never outranks verification (since the 2026-10-21 LiteLLM incidents). One GitHub issue at a time per worker, one loop per issue:

1. Branch from current `main`. Write a failing test showing the problem (or the missing feature behaviour).
2. Make the smallest change that passes it.
3. Run the [Checks](#checks) for the touched areas (browser tests for UI flows, real PostgreSQL for SQL/authorization changes). A Spark run counts as running the checks, never as replacing green CI.
4. **Prove it on the real path**, not only unit tests and mocks: run the changed flow end to end on a running gateway (local stack, or Spark for chart, CloudNativePG and migrations), refusal cases included.
5. **Review.** Every change gets a code review. A security-relevant change (authentication, authorization, egress, secrets/credentials, SQL and runtime grants, migrations, crypto, CI/supply chain, untrusted-input parsing) gets two independent, separately briefed reviews, one adversarial (it tries to break the change), on different models when permitted, else in independent contexts; neither substitutes for the other. Fix actionable findings. Comments state the invariant and why it holds, never review history (rounds, items, findings, who asked): `source_rules::review_history` and `apps/web/src/lib/review-history.test.ts` refuse the usual phrasings.
6. **The coordinator reads every diff before it merges**, agent-written code included, and re-runs whatever it doubts.
7. Open a PR. `main` is protected: merge only through a PR with every required check green, then close the issue.

- **Releases.** The coordinator decides minor/patch releases, the user v1.0.0. Before tagging: full local gates, the staging rehearsal, release notes checked against the tag (versions, migration ranges, breaking changes) and the Spark candidate gates (`docs/spark.md`; summaries go on the release PR; a `FAIL` blocks, read every `SKIP`). After tagging: homelab deploy, end-to-end journeys (sign-in, keys, inference per configured provider, admin flows, new features), UI/UX findings filed as issues.
- **v1.0.0 requires a clean authorization matrix** (#195). No external security review is planned (#61): step 5's two reviews are the project's review.
- No bespoke evidence files, source hashing or copied candidate trees: CI, the PR and the issue are the record.
- No scope expansion or side investigations in an issue: file a new one. Never port from `backup/held-issue-work-b7f1d10` (read-only archive).
- Pause only for a real blocker: an unresolved failure, an ambiguous requirement, or an action outside this loop (paid provider calls beyond a small capped homelab smoke test, production deployment, existing installations, other namespaces/repositories). Never skip tests, weaken assertions or hide failures to keep moving.
- Updates are short: done, next, blockers.

### Supply chain

- Pin every GitHub Action by commit SHA and every image by digest (`npm run test:supply-chain`); run-time tool downloads by version and checksum.
- Third-party actions never run in a job whose token can write (packages, contents, id-token): scan and check in read-only jobs; publishing and signing jobs run only the minimum pinned steps.
- Review dependency updates like code: read the changelog and the diff of anything with network, crypto or build-time execution.

## Layout

- `apps/gateway`: Rust modular monolith; owns all database access and authorization.
- `apps/web`: React + Vite SPA (TypeScript, TanStack Router + Query, Bitop UI source copied in, never imported across projects); never touches PostgreSQL. Dev: `npm ci`, `npm run dev:web` (Vite on `127.0.0.1:3000` proxies `/api/*`, `/v1/*`, `/health/*` to server-only `GATEWAY_INTERNAL_URL`, default `http://127.0.0.1:8080`, from `apps/web/.env.local`); Rust-served preview: README.
- Docs: `architecture.md` (security boundaries), `roadmap.md` (implemented vs planned), `provider-adapters.md` (adapter contracts, request subset, secrets), `identity.md` (OIDC sessions), `protocol-matrix.md` (protocol support).

## Invariants

Each rule's check, or review-only status, is in `docs/verification.md#agentsmd-rules-and-their-checks`.

- One installation serves one enterprise; no selectable organizations. Workspaces are the resource/security boundary. Team and Project are equivalent sibling shared kinds; personal workspaces are owner-private. Enforce workspace relationships with scoped foreign keys and live authorization.
- Inference keys belong to one workspace. Derive tenant and workspace from validated credentials, never client-selected headers or body fields.
- Personal workspaces cannot be shared. Platform Admins/Auditors may see a personal workspace's identity (id; reports/usage also an owner label), usage/cost/storage totals and platform-managed configuration (policy/limits, catalog overrides), never its keys, request/execution details, prompts/responses, sessions, file contents or owner-made choices; provider-cost reconciliation (#48) keeps its stricter identity-free personal subset. Shared-workspace members see their own activity; workspace admins see workspace-wide activity (files, batches and video jobs follow the workspace's object visibility, per user by default or workspace-wide; delete/cancel always needs the creator, an admin or a service key). Global metadata authority does not satisfy human-key membership requirements.
- Platform roles are User, Auditor and Admin; Auditor/Admin include User entitlement. OIDC authentication alone grants no platform access. Keep group/manual grant provenance separate. Revoked keys never reactivate when an account returns.
- Live workspace-type defaults and replacement platform overrides are separate from tighten-only local/key policies. All applicable limits compose; absent child limits inherit, never remove or reserve allowance. No installation-wide limits (budget, rate, concurrency or job; removed in migration 0026): limits exist only on personal/team/project workspaces and keys; installation-wide spend shows only as a non-blocking alert. Never reintroduce a global limit row that every admission touches. Raising limits never resets spending.
- Catalog availability follows live type defaults unless replaced per workspace. Catalog-sourced model selection requires current catalog eligibility; direct platform assignment is independent. Removal must not silently resurrect old selections when later reassigned.
- Optional cost-center assignment is platform-controlled and snapshotted at admission; changes affect future usage only, never history.
- Every route is declared by exact method and template in `apps/gateway/src/route_policy.rs`. Undeclared management routes deny by default.
- Inference API keys are not management credentials.
- Never store or log plaintext upstream credentials, inference tokens, or prompt/response bodies by default.
- Provider credentials are references; validate secret access and upstream endpoints before implementing resolution/execution.
- Client protocols and upstream providers are different layers. Never silently discard unsupported capabilities.
- Add providers through `ProviderAdapter` and `ProviderRegistry`, never provider switches in the engine; run shared and provider-specific mock contract tests.
- Dropping an inference future/stream cancels upstream work. Never fabricate successful stream termination, retry implicitly, or treat unknown usage as zero. Failover needs explicit policy and never happens after a stream is returned.
- Global catalog changes take the exclusive catalog transaction lock; admission takes its shared form first. Then the canonical scope order (`governance::locks`, docs/governance.md): authority advisory locks type → workspace → user → key lineage (shared in admission, exclusive in any management change of that scope, taken up front before the first write; triggers back this up) → reservation row → totals/counter rows in primary-key order. Admission and settlement never take the installation row (management-versus-management only). No `FOR SHARE` on authority rows in the hot path. Every upstream attempt needs its own durable reservation. Unknown cost retains holds. Never delete unknown reservations or mutate immutable pricing/ledger history.
- Monetary API values are integer micro-USD strings, never JavaScript/Rust floats. Prices are estimates, not provider invoices. Cache aggregates overlap their write allocations and must not be double charged. Missing rates/usage are not zero; a known held floor is not a proven upper bound. Embeddings are input-only workloads, not synthetic chat requests.
- Local HTTP endpoints need explicit server-controlled approval and pinned permitted destinations. No redirects, ambient proxies or implicit retries; never forward inference credentials upstream. Cloud connections require HTTPS.
- Unimplemented routes stay explicit about it; no fabricated inference responses or dashboard metrics.
- Production is one Rust service serving APIs and optionally the built SPA, with no Node.js runtime. Inference goes directly to Rust.
- `GATEWAY_WEB_DIR` points to a built `apps/web/dist`; unset means API-only. An invalid configured distribution fails startup.
- Axum owns `/api/*`, `/v1/*` and `/health/*`. The SPA fallback never swallows unknown API paths or missing assets.
- Browser API requests use same-origin relative URLs, never absolute API URLs. Never put secrets in public `VITE_*` variables.

## Deployment

- `Dockerfile` builds the SPA and Rust binary into a non-root runtime. Never run migrations or bootstrap automatically in `serve`/the container entrypoint.
- `deploy/staging` and `scripts/staging.py` use a separate Compose project/volume, not the demo. Generated `.local/` secrets/backups stay ignored and outside image build contexts.
- Schema changes or new SQL operations must update and test `deploy/staging/runtime-grants.sql`; runtime has explicit table/column ACLs, never owner credentials. Preserve append-only price/ledger/audit access and protected platform-user columns.
- Real OIDC/provider acceptance is opt-in; no paid smoke requests, example credentials, or production privilege relaxation in automated tests.

## Spark test platform

Kubernetes tests run on the Spark test platform (dedicated arm64 k3s) via `scripts/spark-env.py` (environments) and `scripts/spark-test.py` (suites for a pushed commit). **Plain `kubectl` and `helm` on the coordinator's machine target the production cluster with admin rights: never use them for a test.** `down` what you start; a `Forbidden` is a boundary. Manual: `docs/spark.md`; before direct cluster use read `~/.agents/skills/spark-k3s/SKILL.md`.

## Checks

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
npm ci  # SDK test dependencies; then a DATABASE_URL that may create test databases:
cargo test --workspace --all-features
npm run typecheck:web
npm run test:web
npm run build:web
npm run test:container
npm run test:staging
```

**While working, run the fast tier:** `python3 -I scripts/test-fast.py` (one build, then lib tests of touched modules, the source rules, `cargo fmt --check` and npm scripts of touched non-Rust areas; one to two minutes). `--all` runs every lib test but the OpenAPI contract fixtures (~11 min), `--contract` adds those (automatic when `route_policy.rs`, the OpenAPI modules or `docs/openapi` change), `--plan` prints the selection. CI runs everything on every PR and is the merge gate.

`npm run test:web` is Vitest only; never claim browser tests (`npm run test:browser`) ran without running them. Use real-database integration tests for tenancy constraints and authorization queries, mock upstreams for provider contract tests, no paid provider requests in CI. Keep the roadmap and README honest as features land.
