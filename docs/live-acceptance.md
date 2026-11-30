# Live identity and provider acceptance

Use a dedicated staging hostname, database, identities and provider project. This checklist is **not yet live-provider/enterprise-IdP verification**. The automated suite uses fixtures; the staging smoke leaves OIDC disabled and sends no paid traffic.

## 1. Preflight / stop conditions

- Run the staging image, migration/grant, HTTPS and restore checks in [staging.md](staging.md).
- Record the exact application image digest, migration versions, configuration version and operator responsible for the test. Never record secret values.
- Keep the staging ingress behind your approved pilot-access restriction. Verify certificate trust, time synchronization and outbound DNS/HTTPS.
- Use a test provider account/project with vendor-side spend alerts/limits where available. Gateway costs are configured estimates and cannot guarantee the provider invoice.
- Stop if runtime needs schema-owner privileges, unexpected users/grants appear, TLS must be disabled, or a test requires weakening Origin/CSRF/verified-email checks.

## 2. OIDC registration and identity boundary

Provide issuer URL, client ID, staging origin, public/confidential client type, and the approved bootstrap administrator's verified email. Transfer any client secret through the deployment's protected secret file/secret store, not chat or Git.

- Register `https://YOUR-STAGING-HOST/api/v1/auth/callback` exactly.
- Verify discovery, authorization code + PKCE, stable subject, issuer/audience, nonce, and verified email. No API inference token may substitute for an interactive management session.
- Provision only the approved first operator using the migrator CLI; confirm the runtime CLI cannot grant platform administration.
- Enable the OIDC overlay, restart, and sign in/out through the real IdP. Check Secure/HttpOnly session cookies, logout invalidation, correct canonical origin and exact-Origin CSRF.
- Verify new ordinary identity behavior and explicit linking for a pre-provisioned email. An email-only match must not bypass linking approval.
- Create a separate test organization/team/project. Verify platform admin, org admin, shared-workspace admin and member access, including negative API requests—not just hidden navigation.
- Verify a personal workspace's keys, requests, sessions and files remain owner-private, even from another operator. Platform Admins and Auditors may see its identity with its usage, cost and storage totals and its platform-managed configuration (policy/limits, catalog overrides), and nothing else.
- Exercise the issuer's signing-key rotation: publish a new key, sign in with it without restarting the gateway (one rate-limited JWKS refetch), and confirm Admin › Settings › Sign-in shows the refreshed keys. If SCIM is enabled, also run [SCIM](scim.md) provisioning and deactivation against the real provider. First sign in as the bootstrap administrator and create the group mapping, in the order given in [Before the first push](scim.md#before-the-first-push-bootstrap-admin-and-group-mapping); that section also describes the expected denial for a pushed user with no grant.

## 3. One model/provider first

Existing adapters: OpenAI, Anthropic, AWS Bedrock. Requested OpenAI-compatible Chat/Responses, vLLM and SGLang adapters are a separate implementation phase; do not point an existing fixed-endpoint adapter at an arbitrary server or claim compatibility without its capability tests.

- Inject one test provider credential/reference, or a restricted Bedrock workload role. Confirm secret values are absent from APIs, browser storage, application logs and image layers.
- As platform admin, create the provider connection and one deployment; keep them disabled while configuring.
- Enter an accurate immutable price version and the model's real hard input/output ceilings. Enter prices and budgets in **USD** in the dashboard; conversion to integer micro-USD is internal.
- Set a low platform organization ceiling, concurrency 1 and a small monthly budget that still covers the conservative reservation of the entire configured hard input ceiling. A very small budget may correctly reject even a tiny prompt before dispatch.
- Assign one model to the test organization and delegate it to one test workspace. Ensure the test user is an actual organization/workspace member.
- Issue one short-lived workspace key, save it only in a private local file, and explicitly enable the one test connection/deployment.

The helper below sends **one** synthetic non-streaming request with an output cap of eight tokens. It requires an explicit paid-request opt-in, verifies TLS, rejects redirects, and prints only HTTP/protocol/usage-presence metadata. It never prints the key, prompt, response text, or upstream error body.

```sh
python3 scripts/provider-acceptance.py \
  --origin https://YOUR-STAGING-HOST \
  --model YOUR-ASSIGNED-ALIAS \
  --key-file /PRIVATE/PATH/short-lived-workspace-key \
  --protocol chat \
  --allow-paid-request
```

Choose `responses` or `messages` only with an explicitly compatible deployment. For localhost rehearsal, `--ca-file .local/staging/local-ca.crt` supplies the local CA; TLS verification is never disabled. Without `--allow-paid-request`, the helper exits before reading credentials or making a request.

## 4. Controlled functional checks

Each real inference test can incur charges. Agree a total request/spend envelope first; do not run a load test as an acceptance smoke.

- Verify model listing, a successful JSON request, bounded output and actual reported token usage. Check known cost, holds, terminal execution state and append-only ledger through authorized views.
- Test Chat SSE and downstream cancellation with a real client. Responses and Messages stream text incrementally and should be verified with real clients.
- Verify wrong workspace/organization/model access is denied before upstream dispatch, including service-account versus human-key membership rules.
- Verify the platform ceiling aggregates personal/team/project traffic. A blank local limit must not remove the platform ceiling. Do not create fake usage records to simulate this.
- Rotate the test key; old credentials stop working and consumed allowance/restrictions remain. Revoke the organization model entitlement and confirm child access is removed.
- Test provider failures/unknown usage conservatively; do not infer zero cost. Do not enable ambiguous failover until duplicate-charge risk is accepted.
- For Bedrock, test actual region/model permission and workload-credential refresh; the unit mocks do not certify IAM.

## 5. Close out

Disable test deployments, revoke test keys, remove test credential mounts when finished, and preserve accounting/audit history. Record only sanitized request IDs, status, observed usage/cost states, image/schema versions and pass/fail outcomes. Do not erase unknown holds or mutate old price versions to make the report look clean.

Production approval still requires security/abuse and multi-replica load testing, monitoring/alerts, off-host encrypted backups and restore/cutover rehearsal. Provider-invoice reconciliation, internal chargeback and customer billing are distinct from this gateway's configured-rate estimates; their scope must be agreed separately.

## 6. Claude Code certification (#73)

This is the runbook for the paid real-client run. **It has not been run, and no Claude Code certification has passed.** The owner starts the run. Nothing in the repository runs it automatically.

### Scope (owner decisions of 2026-10-12 and 2026-11-13)

- **Four runs, one model each, in this order:**
  1. Claude Sonnet: one first validation run.
  2. Claude Haiku: the main run (thinking, caching, beta headers).
  3. `gpt-6-luna` through OpenAI.
  4. `kimi-k3` through OpenRouter.

  Confirm each exact provider model id from the provider's model list before any paid call.
- **Cap: $10 in total**, as a lifetime budget of $10 on the one gateway key Claude Code uses, covering all four runs.
  - The dedicated workspace also carries a **lifetime** budget of at most $10. The script refuses to start unless it sees a lifetime workspace budget of at most `--max-usd` (default 10, and it cannot be set higher) and no exhausted workspace budget. A daily or monthly window alone does not count: it renews.
  - Prices are entered from the providers' pricing pages and checked before the first paid call. A missing price makes a budgeted request fail closed.
  - The key's budget cannot be read with an admin token, so it is set and checked by hand (below).
- **Where:** a short-lived cluster dev environment, removed after the run. Which environment is the owner's decision (open).
  - Claude Code only ever receives the gateway inference key.
  - Provider API keys are cluster Secrets referenced by the gateway's connections, never forwarded, printed or committed.
  - The gateway is reached at an **HTTPS origin** (pass `--ca-file` for a private CA), or through a `kubectl port-forward` at the literal `http://127.0.0.1:<port>` or `http://[::1]:<port>` with `--loopback-http`. Every other `http://` origin is refused.
- **On mocks only:** costly edge cases such as "prompt is too long".

### Before the first paid call

1. **Environment:** the gateway image under test, migrations applied, runtime grants applied, and one provider connection each for Anthropic, OpenAI and OpenRouter. Each connection's credential is a cluster Secret reference.
2. **Models.** For each of the four models: one deployment, a price from the provider's pricing page with an output token limit of at least 4,096, and `messages` in its supported protocols. Anthropic routes need cache reads and both cache-write TTLs priced. Also add one more model alias that the key is **not** granted; it is the refusal control's `--denied-model`.
3. **Workspace.** Create a dedicated Team workspace, grant it the four models, and set a lifetime budget of at most $10 on it.
4. **Inference key.** Issue one short-lived key of that Team workspace (1 day), restricted to the four models, with a lifetime budget of $10. A personal key is refused by the probe (below). Save it in a private file you own (`chmod 600`, or `400`); a symbolic link or a file anyone else can read is refused.
5. **Admin API token.** Create one with the `platform:read` scope only (1 day, IP allowlist of the operator's address), in another private file. The script reads accounting with it: Logs request detail, attempts, holds and the workspace budget. It never uses it for inference, and never uses the inference key for management.
6. **Claude Code.** Install exactly 2.1.326 with Anthropic's native installer and pass the absolute path of the installed binary as `--claude` (an npm-installed CLI needs Node.js on a `PATH` the script does not provide). The script copies it into its private directory and runs the copy only if its SHA-256 is one of the Linux checksums of Anthropic's 2.1.326 release manifest, which the script pins; the summary records which. `claude --version` must print `2.1.326 (Claude Code)`; the script refuses any other version, and asks it without the gateway origin or the key in the environment.
7. **The machine.** Linux, not WSL, without machine-managed Claude Code settings: the script refuses to run while `/etc/claude-code` holds anything, because those settings apply whatever the home directory. It refuses other platforms, whose managed policy (macOS profiles, Windows policy) it cannot check.

### The command (once per model)

```sh
python3 -I scripts/claude-code-certification.py \
  --origin https://YOUR-GATEWAY-HOST \
  --model THE-MODEL-ALIAS --route native|translated \
  --denied-model THE-UNGRANTED-ALIAS \
  --workspace-id THE-WORKSPACE-UUID \
  --key-file /PRIVATE/PATH/inference-key \
  --admin-token-file /PRIVATE/PATH/admin-token \
  --claude /ABSOLUTE/PATH/TO/claude \
  --summary /PRIVATE/PATH/summary-THE-MODEL.json \
  --allow-paid-request
```

`--route native` is for the Anthropic models and `--route translated` for `gpt-6-luna` and `kimi-k3`.

- **Default request shape.** Claude Code runs with its default request shape: its mid-conversation system message carries a cache hint, which a translated route validates and drops ([#931](protocol-matrix.md#mid-conversation-system-messages-931)). `--disable-experimental-betas` runs it with `CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1` instead, and the summary records which shape ran.
- **Port-forward.** For a `kubectl port-forward`, use `--origin http://127.0.0.1:<port> --loopback-http`.

Without `--allow-paid-request` the script exits before reading either credential. It then runs as follows.

- **Client.** It runs the pinned CLI headless in a throwaway directory, with an environment built from nothing: no operator settings, credentials or MCP servers, and non-essential traffic, telemetry and auto-update disabled. Its own management, discovery and probe calls use no ambient proxy and no redirect.
- **Egress record.** Claude Code's proxy settings point at a local proxy that refuses every destination except the gateway host (reached directly), and the summary names any it refused. It records what goes through proxy settings; it is not a sandbox, and a direct socket would bypass it. Run on a machine whose own egress you trust.
- **Probe**, before Claude Code runs: one non-streamed Messages request of at most one output token, sent once. The run goes on only if Logs shows that request in `--workspace-id` (a Team or Project workspace), for `--model`, under one key, and that key is the one the key file names. A key of another workspace, or a personal key (whose requests a platform reader never sees), stops the run here. The gateway has no free way to show an inference key's workspace to an admin token, so with a wrong key that one probe request is charged to the key's own workspace before the run stops.
- **Scenarios**, each a separate invocation with its own `X-Session-Id` (`omg-cc-cert-<run>-<scenario>`): discovery (`GET /v1/models`), the probe, a streamed text turn, the refusal control (the denied alias), a tool turn that reads and edits a file in the throwaway directory, a thinking turn, a cache write, a cache read, `/compact`, and a turn cancelled mid-stream.
- **Evidence per scenario.** A successful scenario needs a successful result and exit status 0. The refusal control needs a 403 or 404 in the result's structured status (error text is never read). The cache write needs `cache_creation_input_tokens` and the cache read `cache_read_input_tokens`. `/compact` needs a compaction boundary and a successful result. A scenario whose client run fails or exceeds its output bounds fails, and the accounting check and summary still follow.
- **Bounds.** At most 11 turns in all (13 requests with the probe and a repeated summary) and 4,096 output tokens per turn. Claude Code asks for thinking on every turn: for a model it treats as budget-thinking, the budget is 1,024 (it must stay below the output cap); any other model gets adaptive thinking, bounded by the output cap. Claude Code's retries and its non-streaming fallback are off (`CLAUDE_CODE_MAX_RETRIES=0`, `CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK=1`), and a scenario with more requests than it may make fails: one per turn, and two for `/compact`, which asks again when a summary comes back without its tags. After a 404, Claude Code 2.1.326 still resends once without streaming; for the refusal control both are refused before dispatch and cost nothing. The run stops at the first unexpected result. After each scenario it reads the run's spend from the gateway: it stops once less than one cent of `--max-usd` is left, and passes Claude Code's own `--max-budget-usd` as what is left, rounded down to a cent.
- **Accounting check**, after every request is terminal, up to three minutes (an absolute bound on every read). A page, row or attempt with a state or amount the gateway never sends, or a read that fails, ends the check as incomplete (a failure), keeping the request ids read so far:
  - every attempt is terminal and no reservation is left pending;
  - every request of the run is in the workspace, for the model, under the probe's key, with at least one attempt, and every request but the cancelled turn succeeded;
  - every attempt has a reservation, and no unknown cost is without a hold;
  - the cancelled turn has exactly one `cancelled` attempt, which streamed and is settled from reported usage (input tokens above zero) or keeps its hold as unknown, never zero; any other request of that session must have succeeded;
  - the refusal control left no request;
  - the run's known cost plus holds is at most `--max-usd`;
  - every workspace budget window seen before the run is still there, with the same amount, and moved by exactly the run's known cost plus holds. Use the workspace for nothing else during the run: other activity would break this check.
- **Summary.** It writes one JSON summary: versions, the route, scenario results, request ids, usage-present flags, cost states and budget windows. Neither the summary nor the terminal ever shows a key, token, prompt, response text or upstream error body. Exit 0 means every required check passed, 1 means one failed, and 2 means a precondition refused the run before anything was sent. The summary file is created privately next to `--summary` before anything is sent, and published without replacing any file. If the run stops after a request was sent (Ctrl-C, `SIGTERM`, `SIGHUP`, `SIGQUIT`, or a management call that fails), the summary is still written, marked `aborted` with its `stop_reason`, and the exit is not 0.

### What each run must show

| Run | Required | Recorded only |
| --- | --- | --- |
| Claude Sonnet, Claude Haiku (`--route native`) | The probe, every scenario and the accounting check pass. The thinking turn returns a thinking block, the cache write reports `cache_creation_input_tokens` and the cache read `cache_read_input_tokens`. | |
| `gpt-6-luna`, `kimi-k3` (`--route translated`) | Every other scenario and the accounting check pass. | Thinking, the cache write and the cache read (`not_observed` is not a failure): OpenAI Chat returns no reasoning text, OpenRouter may return unsigned thinking, Chat Completions usage reports no cache write, and either provider may or may not report a cache read. |

Run them in the order above. Stop at the first run that does not pass: keep its summary and do not start the next. Before each run, check the key's remaining lifetime budget in the dashboard (Workspace › Keys).

### Record, then close out

- **Record:** the four summaries, the image digest, the migration version, each route's price version id, and the Claude Code version. Then check the request ids against the dashboard: Logs filtered by session `omg-cc-cert-<run>-*`, each request's attempts and cost state; Usage & costs for the workspace; Holds.
- **Close out:** revoke the inference key and the admin token, disable the deployments and connections, remove the provider Secrets, and remove the environment. Keep accounting and audit history. Never edit holds or prices to make the record look clean. Attach the sanitized summaries to #73. Only then may the docs say what passed.

### Rehearsal

To rehearse without a paid call, point the script at a loopback gateway whose upstream is a mock OpenAI-compatible (vLLM-style) server, behind a local TLS front with its CA passed by `--ca-file`, and use `--route translated`. Release builds send Anthropic routes only to `api.anthropic.com`, so a rehearsal cannot exercise a native Anthropic route: signed thinking, native cache pricing and beta forwarding upstream are checked only by the paid run.
