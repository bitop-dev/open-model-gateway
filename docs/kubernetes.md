# Kubernetes deployment (Helm chart)

`deploy/helm/open-model-gateway/` is the Kubernetes delivery for the scale design's phase P7
(`.local/enterprise-rebuild/scale-design.md` §8 and §10). It packages the same distroless image,
explicit migration step and runtime-role boundary as [staging](staging.md) and
[operations](operations.md), adapted for a cluster with [CloudNativePG](https://cloudnative-pg.io/)
(CNPG) and an ingress controller. It is not a production-readiness claim by itself; combine it with
the acceptance in [verification](verification.md) and your own cluster hardening.

> **Deployment status.** CI continuously validates this chart with `helm lint` across four profiles,
> `helm template` + `kubeconform` against Kubernetes 1.36 schemas across three profiles
> (`external-db`, `cnpg`, `loadtest`), and `npm run test:helm` (`tests/helm-chart.test.mjs`). Until
> 2026-12-23, live-cluster rehearsals also covered server-side dry runs against CloudNativePG 1.30.1,
> `kind` smoke tests, and multi-replica rehearsals (two gateway replicas, PgBouncer Pooler, PDB,
> rolling restart, and CloudNativePG 17.6) on a k3s test platform that has since been retired, so
> later chart changes are rendered and validated but not deployed by the project. It has not been run under sustained
> production load or on a non-homelab cluster. Treat field names as stable, and review every
> rendered manifest before a real rollout.

## Prerequisites

- Kubernetes 1.30+ (uses `lifecycle.preStop.sleep`, default-enabled in Kubernetes 1.30; validated against 1.36 schemas and a live CNPG 1.30.1 webhook; see
  [Validation](#validation) below).
- An ingress controller if `ingress.enabled=true` (bitop-talos uses Traefik,
  `ingressClassName: traefik-internal`; adjust `ingress.className` for yours).
  Set `gateway.trustedProxies` to the controller's pod addresses (for example the
  cluster pod CIDR) so sign-in rate limits count each user, not the controller
  ([identity](identity.md#sign-in-abuse-controls)).
- CloudNativePG 1.22+ installed cluster-wide (`cnpg-system`) if you use the chart's optional
  `Cluster`/`Pooler` (`cnpg.cluster.enabled=true`), or an external PostgreSQL 17 otherwise.
- A StorageClass for CNPG's primary/WAL volumes (bitop-talos: `local-ssd`, Miroir, `replicas: 1`,
  `WaitForFirstConsumer`, ~200 GB on `talos-cp-1`/`talos-cp-3` and ~100 GB on `talos-cp-2`; size the
  Cluster's `storage.size`/`walStorage.size` well under the smallest node's capacity and avoid
  `cnpg.cluster.additionalPodAntiAffinity=false` only if you accept co-location risk).
- `prometheus-operator` CRDs (`ServiceMonitor`/`PodMonitor`) only if you enable `metrics.serviceMonitor`
  or `metrics.podMonitor`; both are disabled by default and the chart renders cleanly without them.

## Separate inference host

If the dashboard is at `https://platform.bitop.dev` and inference is published at
`https://api.bitop.dev/v1`, set:

```yaml
gateway:
  inferenceBaseUrl: https://api.bitop.dev/v1
```

This writes `GATEWAY_INFERENCE_BASE_URL` to the ConfigMap. It only tells signed-in
users which OpenAI-compatible SDK base URL to use; configure the inference ingress separately.
Key and model pages also provide an Anthropic SDK base with only the final `/v1`
removed, because that SDK appends `/v1/messages`. Prefixes and ports are preserved.
Realtime endpoint copies use `wss://` (`ws://` for development HTTP); SDK bases stay
HTTPS/HTTP.
Keep `GATEWAY_PUBLIC_URL` set to the dashboard origin for OIDC and CSRF. Dashboard
API calls remain same-origin relative requests. An empty chart value omits the
setting, so the UI uses its current origin plus `/v1`. The gateway rejects invalid
URLs at startup: HTTPS, no credentials/query/fragment, path ending in `/v1` (one
trailing slash is removed); HTTP only on development loopback.

## Secrets this chart never generates

Every credential is a reference to an operator-created Secret (chart name: `existingSecret`), per
AGENTS.md "Deployment" and the task's "secrets as env/file references" requirement. The chart fails
fast with a `required()` error if a needed reference is missing, instead of silently proceeding.

| Purpose | Values field | Expected keys |
| --- | --- | --- |
| Runtime `DATABASE_URL` (through the pooler) | `secrets.database.runtime.existingSecret` | one key named by `urlKey` (default `DATABASE_URL`) holding a full `postgres://` URL |
| Direct LISTEN connection | `secrets.database.listen.existingSecret` | one key named by `urlKey` |
| Optional reporting replica | `secrets.database.reporting.existingSecret` (when `secrets.database.reporting.enabled`) | one key named by `urlKey` |
| Migrator (separate from runtime) | `secrets.migrator.existingSecret` | one key named by `urlKey` |
| OIDC | `secrets.oidc.existingSecret` | `GATEWAY_OIDC_ISSUER`, `GATEWAY_OIDC_CLIENT_ID`, and optionally `GATEWAY_OIDC_CLIENT_SECRET` (mounted as a file; leave `clientSecretKey: ""` for public PKCE clients) |
| OIDC issuer's private CA (optional) | `secrets.oidc.ca` (`enabled`, exactly one of `secretName` or `configMapName`, and `key`, default `ca.crt`) | a PEM bundle of root certificates, mounted read-only at `/var/run/omg-secrets/oidc-ca/<key>` as `GATEWAY_OIDC_CA_FILE` ([identity](identity.md#issuers-on-a-private-ca)); read at startup, so roll the pods after changing it |
| Provider keys | `secrets.providers.openaiApiKey`/`anthropicApiKey` | `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` (mounted as files) |
| File-store encryption keys | `secrets.fileStore.existingSecret` | `GATEWAY_FILE_ENCRYPTION_KEYS_ENV` is set to `encryptionKeysEnvVar` (default `GATEWAY_FILE_ENCRYPTION_KEYS`), which receives the Secret key `encryptionKeysKey` (`kid:base64key[,kid:base64key…]`) via `secretKeyRef` |
| CNPG roles (CNPG mode only) | `cnpg.cluster.roles.migrator.existingSecret`, `.runtime.existingSecret` | `kubernetes.io/basic-auth` Secrets (`username`, `password`); CNPG consumes them directly via `bootstrap.initdb.secret` and `managed.roles[].passwordSecret` |

Other provider credentials not covered by the four built-in `_FILE` names use `gateway.extraEnvFrom`
(an `envFrom` entry) plus `gateway.secretEnvAllowlist` (which the chart writes into
`GATEWAY_SECRET_ENV_ALLOWLIST`), exactly as `docs/operations.md` "Container image" describes.

## Choosing a database mode

- **External** (default): set `cnpg.cluster.enabled=false` and point `secrets.database.*` /
  `secrets.migrator.existingSecret` at your own PostgreSQL 17 (managed HA, Patroni, or an existing
  CNPG Cluster you manage outside this chart). See [HA PostgreSQL](postgresql-ha.md).
- **Chart-managed CNPG** (`cnpg.cluster.enabled=true`): for upgrade compatibility the chart still
  defaults to 2 instances and legacy `minSyncReplicas: 1` / `maxSyncReplicas: 1`. This policy can
  become asynchronous and lose acknowledged writes (#149, #391); use the explicit
  [production durability policy](#production-durability-policy-391) below. The chart uses
  `local-ssd` storage, anti-affinity across nodes,
  the tuning starting points from `docs/operations.md` "Tuning starting points" and a `Pooler`
  (PgBouncer, transaction mode, `max_prepared_statements: 200`). Pre-create the two role Secrets in
  [`ci/cnpg-values.yaml`](../deploy/helm/open-model-gateway/ci/cnpg-values.yaml) before installing:

  ```sh
  kubectl create secret generic gateway-migrator-role --type=kubernetes.io/basic-auth \
    --from-literal=username=gateway_migrator --from-literal=password="$(openssl rand -hex 32)"
  kubectl create secret generic gateway-runtime-role --type=kubernetes.io/basic-auth \
    --from-literal=username=gateway_runtime --from-literal=password="$(openssl rand -hex 32)"
  ```

  The chart then builds full `postgres://` URLs in-pod with Kubernetes' own `$(VAR)` dependent
  environment variable substitution (one `secretKeyRef` per username/password, then a literal
  value referencing them): the gateway Deployment's runtime `DATABASE_URL` targets the Pooler
  service when `cnpg.pooler.enabled=true` (or the Cluster's `-rw` service directly when the Pooler
  is disabled), `GATEWAY_LISTEN_DATABASE_URL` and the optional `GATEWAY_REPORTING_DATABASE_URL` target
  the Cluster's own `-rw`/`-ro` services directly (never the pooler — LISTEN needs a session,
  `docs/operations.md`), and the migration Job's `DATABASE_URL` targets `-rw` as the migrator role.
  No chart template ever writes a password into rendered YAML. Because the same Secret value is
  used literally by CNPG to configure the PostgreSQL role and interpolated unencoded into
  `postgres://$(USER):$(PASS)@host:5432/db`, passwords in CNPG role Secrets must contain only
  URL-safe unreserved characters (for example hex from `openssl rand -hex 32`, avoiding
  `: / @ ? # % [ ]` and whitespace); do not percent-encode them in the Secret, as CNPG would
  store the `%` escape literally while the client URL parser would decode it. CloudNativePG
  enables TLS with an operator-managed CA on both PostgreSQL instances and the Pooler by default;
  leaving `cnpg.cluster.sslMode` empty uses the client driver default (`prefer`), `require`
  enforces encrypted transport without CA verification, and `verify-ca`/`verify-full` require
  mounting CNPG's cluster CA certificate.

### Production durability policy (#391)

For CNPG **1.30.1**, the recommended production values are:

```yaml
cnpg:
  cluster:
    enabled: true
    instances: 3
    synchronous:
      method: any
      number: 1
      dataDurability: required
      failoverQuorum: true
    postgresql:
      parameters:
        synchronous_commit: "on"
```

Merge this into your complete values file, retaining role Secrets, storage, resources and
backup settings. Three instances with required anti-affinity need three eligible nodes with
adequate storage. This is a recommendation, **not a silent default change**.

`cnpg.cluster.synchronous` renders **`spec.postgresql.synchronous`**, not PostgreSQL parameters.
CNPG 1.30.1 declares that placement in
[`cluster_types.go:279,1592–1594`](https://github.com/cloudnative-pg/cloudnative-pg/blob/v1.30.1/api/v1/cluster_types.go#L1592-L1594),
and its fields in
[`cluster_types.go:1509–1556`](https://github.com/cloudnative-pg/cloudnative-pg/blob/v1.30.1/api/v1/cluster_types.go#L1509-L1556).
`failoverQuorum` is the native boolean at line 1556; no alpha annotation or feature gate is
needed. Remove any old `alpha.cnpg.io/failoverQuorum` annotation: CNPG 1.30.1 can let it
override the spec ([defaulting source](https://github.com/cloudnative-pg/cloudnative-pg/blob/v1.30.1/api/v1/cluster_defaults.go#L337-L356)).
Verify compatibility before selecting this policy on another operator version.

**Availability trade-off:** `required` keeps the synchronous acknowledgment requirement when
standbys disappear: commits using `synchronous_commit=on` block rather than succeed without a
standby copy. With three instances and `number: 1`, one standby outage is tolerated, but if the
primary and another standby are unavailable, failover quorum can refuse automatic promotion.
With **two instances and `required`, writes cannot resume after promotion until a standby
returns**. Synchronous replication adds latency and does not protect against losing all copies,
unsafe manual promotion, or transactions overriding synchronous commit. Replication is not a backup.

**Explicit upgrade:** remove both `minSyncReplicas` and `maxSyncReplicas` from your supplied
values before setting `synchronous`; even an explicit legacy `0` is refused. When unset,
the template supplies legacy `1/1` as before. Avoid carrying old computed defaults through
`--reuse-values`; use a reviewed complete values file with `--reset-values`, or explicitly
clear inherited legacy keys with `--set cnpg.cluster.minSyncReplicas=null --set cnpg.cluster.maxSyncReplicas=null`.
Review `helm template` output: only the new stanza should remain. No database reset, initdb,
or migration is needed for this replication-policy change; rollout is an operator decision.
**Transition window:** CNPG applies the change by configuration reload and temporarily resets its
quorum metadata while doing so, so automatic failover is unavailable until the new configuration
is applied on every instance. Roll out in a quiet period, then verify on the primary that
`synchronous_standby_names` reflects the new policy and the standbys report `sync_state` quorum/sync
before relying on it or running a failover drill.
The schema requires all four scalar fields and validates their types/enums; the template
mirrors CNPG's webhook and rejects `number >= instances + standbyNamesPre + standbyNamesPost`. Optional `standbyNamesPre` and
`standbyNamesPost` are lists of external application names; CNPG forbids nonempty lists with
`preferred`, and quorum failover requires `number` greater than their combined length.

Before rollout, rehearse primary deletion under load and insufficient-standby/quorum refusal
cases on a disposable cluster. Compare acknowledged requests to durable accounting rows;
internal ledger consistency checks alone cannot detect records lost together. The chart render
tests are not a new failover acceptance result; that drill remains part of #149/#391.
See [HA PostgreSQL](postgresql-ha.md#synchronous-or-asynchronous-replication).

## First install (including chart-managed CNPG)

A first install is one command, so it works as a single Flux `HelmRelease`:

```sh
helm install <release> deploy/helm/open-model-gateway -f <profile>-values.yaml \
  --set migrations.run=true --wait --timeout 10m
```

On a first install the migration Job is a plain resource, not a hook, so it starts alongside the
chart's CNPG `Cluster`/`Pooler`. It first waits for the database to accept connections
(`open-model-gateway wait-for-database`), then migrates and applies the runtime grants. Gateway
pods have a `wait-for-schema` init container (`wait-for-database --schema`, with the runtime
credential), so they wait for the schema instead of crash-looping, and `--wait` completes once they
pass `/health/ready`. Verified on kind with CloudNativePG 1.30.1: about two minutes, no restarts.

The Pooler's instances start before PostgreSQL accepts connections, and each that tried by then
answers its first client afterwards with PgBouncer's cached error ("server login has been
failing, cached error: … (server_login_retry)"). The init container can pass through one instance
while another still answers that way, so `serve` waits that error out instead of exiting: it tries
again once a second while the next attempt would start within 30 s, keeping the connections of its
pool already open, and logs the cached cause each time (#836). Each connection counts as open once
it has answered a query: a PgBouncer pool that has served completes a client's login from the
server parameters it cached and sends the cached error at the first query (PgBouncer 1.25.2),
while one that never logged in holds new clients until its next login attempt, past the pool's 3 s
acquire timeout, and `serve` stops naming `GATEWAY_DATABASE_MAX_CONNECTIONS`. PgBouncer gives the
same answer when PostgreSQL refuses the pooler's own login (a
revoked CONNECT, a `pg_hba` rule), so such a refusal stops `serve` after those 30 s, with that
error, instead of at once. Any other connection error (a wrong password included) still stops it at
once. Later connections can still reach such an instance for a few seconds; they fail like any
database error, without stopping the process.

Every later migrating upgrade is `helm upgrade ... --set migrations.run=true --wait`; there the Job
is a `pre-upgrade` hook, so the schema changes before any new gateway pod starts.

### CNPG bootstrap database ACLs (#315)

For a **fresh, explicitly installed** chart-managed Cluster, `bootstrap.initdb.postInitSQL`
revokes CONNECT on `postgres` and `template1` from PUBLIC and the runtime role.
`postInitApplicationSQL` revokes TEMPORARY on the configured application database from
PUBLIC and runtime. PUBLIC CONNECT on the application database is deliberately retained;
object privileges still come only from `grants apply`. Database and runtime names are SQL
identifier-quoted, including embedded double quotes. The Cluster's database, owner and
managed runtime-role name are also YAML-quoted so punctuation round-trips unchanged.
The hard-coded privilege verifier assumes the default runtime role name `gateway_runtime`;
rendering a custom runtime name does not make it supported by that verifier.

For chart-managed CNPG, the chart always renders `bootstrap.initdb`; recovery/import
bootstrap is not supported by the chart. These are CNPG's **one-time initdb hooks**, run
as `postgres` only on a fresh initdb, not Helm upgrade hooks.
They do not repair an existing Cluster, run after a physical restore, or affect external
databases. Never recreate a Cluster/PVC or rerun initdb to apply this fix. For existing
installations use the [manual ACL remediation](postgresql-ha.md#existing-cnpg-cluster-acl-remediation-315).
The verifier is unchanged: maintenance access and application TEMP still fail closed.

**Why bootstrap seeds roles.** Source inspection uses CloudNativePG **v1.30.1**
(`2a35abb4628f209d149825ef3c38011e0701ff2f`), the operator used for chart validation:

- [Bootstrap documentation](https://github.com/cloudnative-pg/cloudnative-pg/blob/v1.30.1/docs/src/bootstrap.md#executing-queries-after-initialization)
  specifies superuser hooks in postgres → template1 → application order;
  [`ConfigureNewInstance`, initdb.go:308–395](https://github.com/cloudnative-pg/cloudnative-pg/blob/v1.30.1/pkg/management/postgres/initdb.go#L308-L395)
  creates only the application owner before the hooks, then creates the application database.
  The runtime managed role and operational roles do not yet exist.
- [`configureInstancePermissions`, lifecycle/run.go:157–253](https://github.com/cloudnative-pg/cloudnative-pg/blob/v1.30.1/internal/cmd/manager/instance/run/lifecycle/run.go#L157-L253)
  creates/repairs `streaming_replica` at instance startup, including LOGIN/REPLICATION and
  pg_rewind privileges; it does not grant database CONNECT.
- [`SetupMetricsExporterRole`, metrics_exporter_role.go:33–85](https://github.com/cloudnative-pg/cloudnative-pg/blob/v1.30.1/pkg/management/postgres/metrics_exporter_role.go#L33-L85)
  creates/repairs the passwordless LOGIN role `cnpg_metrics_exporter` and `pg_monitor`
  membership at startup/reconciliation, but does not grant CONNECT.
- [`reconcilePgbouncerAuthUser`, instance_controller.go:844–934](https://github.com/cloudnative-pg/cloudnative-pg/blob/v1.30.1/internal/management/controller/instance_controller.go#L844-L934)
  creates `cnpg_pooler_pgbouncer` only after Pooler integration is present. It grants CONNECT
  on its auth database (`postgres`) **only when creating the role**, not on each reconcile;
  it still configures auth_query and function EXECUTE when the role already exists.

Consequently, bootstrap first creates these three operational roles with LOGIN and **NULL
passwords**, explicitly grants each CONNECT on both maintenance databases, and only then
revokes PUBLIC/runtime maintenance CONNECT. CNPG remains responsible for replication,
monitoring and pooler function privileges/certificates. The pooler role must already have
LOGIN because its reconciler does not repair that attribute on an existing role. The roles
are seeded even when the Pooler is disabled, so enabling it later needs no ACL repair.
Runtime is seeded NOLOGIN with no password; CNPG `managed.roles` later enables LOGIN and
sets the password from its separate Secret. No operational role receives application
object privileges. Check this lifecycle and actual metrics/replication/pooler connections
on your installed operator version before production rollout, especially if not 1.30.1.

## Migration Job and runtime grants

`AGENTS.md` forbids migrating or bootstrapping in `serve`. `migrations.run=false` by default; set
`--set migrations.run=true` as an explicit, reviewed operator action on every upgrade that ships a
migration (see `docs/operations.md` "Upgrade and migration procedure" for the full drain sequence —
mixed-schema replicas are not supported, so scale to 0 before a migrating upgrade). The Job is a
plain resource on a first install and a Helm `pre-upgrade` hook on upgrades (see
[First install](#first-install-including-chart-managed-cnpg)). Its steps all use the **migrator**
Secret only (never mounted into the gateway Deployment):

1. `wait-for-database` (init container): waits until PostgreSQL accepts connections.
2. `migrate` (init container): runs `open-model-gateway migrate`.
3. `apply-runtime-grants` (container): runs `open-model-gateway grants apply`, which applies the
   reviewed [`deploy/staging/runtime-grants.sql`](../deploy/staging/runtime-grants.sql) embedded in
   the binary.

Both steps use the gateway image, so there is no second image to pin and no copy of the SQL to keep
in sync.

## Outbound traffic

Two layers decide where gateway pods may connect, and they should agree:

- **The gateway** ([outbound connections](operations.md#outbound-connections)) refuses metadata, link-local and reserved addresses, allows loopback only in development and private networks only from `GATEWAY_EGRESS_PRIVATE_ALLOW`. Set it with `gateway.env`, for example `GATEWAY_EGRESS_PRIVATE_ALLOW: "10.42.0.0/16"` for an in-cluster IdP or S3 store. The SMTP relay must also be on `gateway.smtpHostAllowlist`.
- **The NetworkPolicy** default-denies, then allows DNS, the database, TCP 443 and `networkPolicy.egress.extraEgress` (and renders a separate least-privilege policy for migration Job pods allowing DNS and direct PostgreSQL egress on port 5432 only — targeting CNPG instance pods `cnpg.io/podRole: instance` in CNPG mode — with all ingress denied). By default TCP 443 is restricted with `ipBlock` to public IPv4 (`0.0.0.0/0` excluding unspecified, RFC 1918, CGNAT, loopback, link-local/metadata, benchmarking, multicast and reserved ranges) and global unicast IPv6 (`2000::/3` excluding Teredo, benchmarking, documentation and 6to4), so TCP 443 never opens cluster-internal pods, cloud metadata or the Kubernetes API server. Narrow or customize it:

  ```yaml
  networkPolicy:
    egress:
      # Either: 443 only to these networks (your providers' ranges, an egress
      # proxy, the in-cluster IdP) ...
      # httpsCidrs: ["203.0.113.0/24"]
      # ... or: customize 443 exclusions per address family (only families with
      # listed exclusions are emitted, so IPv4-only exclusions keep IPv6 closed;
      # mandatory non-routable/metadata exclusions such as 169.254.0.0/16,
      # 127.0.0.0/8, 0.0.0.0/8, fe80::/10, ::1/128, ::/128, ::ffff:0:0/96,
      # 64:ff9b::/96 and fd00:ec2::/32 are always merged). Not allowed together with httpsCidrs.
      httpsExceptCidrs: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"]
      # SMTP isn't opened by default (587/465/25): add your relay.
      extraEgress:
        - to: [{ ipBlock: { cidr: 203.0.113.25/32 } }]
          ports: [{ protocol: TCP, port: 587 }]
  ```

  Instance metadata (`169.254.169.254`, `fd00:ec2::254`) and EKS Pod Identity (`169.254.170.23`) listen on port 80, which the default-deny already blocks, and link-local/metadata ranges are also excluded on port 443 both by default and under custom `httpsExceptCidrs`. That matters because the AWS SDK's credential lookup uses its own HTTP client, outside the gateway's policy: with instance-metadata or Pod Identity credentials, add an `extraEgress` rule for that address on port 80. IRSA needs STS on 443 instead (the public endpoint or an STS VPC endpoint), so keep it reachable under `httpsCidrs` or `extraEgress`.

A private destination needs both: its network in `GATEWAY_EGRESS_PRIVATE_ALLOW` and an explicit NetworkPolicy allowance — an `extraEgress` rule (preferred for in-cluster or private targets) or its range listed in `httpsCidrs` (since the default NetworkPolicy excludes private ranges on 443 even when `httpsCidrs` is empty). With AWS PrivateLink (interface endpoints for Bedrock, STS or S3), list the VPC range in both. Over Tailscale, list only the tailnet addresses you need, never all of `100.64.0.0/10`.

### Traces (#98)

`GATEWAY_TRACES_OTLP_URL`, `GATEWAY_TRACES_SAMPLE_RATIO` and `GATEWAY_TRACES_OTLP_HEADERS_ENV` (the collector URL, sample ratio, and the *name* of the variable holding its auth headers; see [operations](operations.md#traces)) are plain, non-secret settings and go in `gateway.env` like any other setting. The variable `GATEWAY_TRACES_OTLP_HEADERS_ENV` names, however, is itself secret-bearing and must come from a Secret through `gateway.extraEnvFrom`, never `gateway.env`:

```yaml
gateway:
  env:
    GATEWAY_TRACES_OTLP_URL: "https://otel-collector.observability.svc.cluster.local:4318/v1/traces"
    GATEWAY_TRACES_SAMPLE_RATIO: "0.01"
    GATEWAY_TRACES_OTLP_HEADERS_ENV: "GATEWAY_TRACES_HEADERS"
  extraEnvFrom:
    - secretRef:
        name: omg-trace-headers
networkPolicy:
  egress:
    extraEgress:
      - to:
          - namespaceSelector:
              matchLabels:
                kubernetes.io/metadata.name: observability
            podSelector:
              matchLabels:
                app: otel-collector
        ports: [{ protocol: TCP, port: 4318 }]
```

The Secret `omg-trace-headers` needs one key named `GATEWAY_TRACES_HEADERS` (matching the name given to `GATEWAY_TRACES_OTLP_HEADERS_ENV` above), holding `Key=Value,Key2=Value2` header pairs such as `Authorization=Bearer ...`. A private collector destination also needs `GATEWAY_EGRESS_PRIVATE_ALLOW` covering its address, exactly like any other private destination above; a collector outside the cluster still needs 4318 reachable under `httpsCidrs`/`httpsExceptCidrs` if those are set and the URL uses HTTPS (plain HTTP to a collector is accepted only on development loopback). This chart's `configmap.yaml`/`deployment.yaml` route every `gateway.env` entry to the gateway container alone: the migration Job never mounts this ConfigMap, so a trace setting placed here never reaches it.

### OTLP metrics (#99)

Metrics push is independent of traces and `GATEWAY_METRICS_ADDR`; it needs no ServiceMonitor or inbound metrics port. Put `GATEWAY_METRICS_OTLP_URL` (full HTTPS `/v1/metrics` URL), `GATEWAY_METRICS_OTLP_INTERVAL_SECONDS` (10–300, default 60), `GATEWAY_METRICS_OTLP_TRAFFIC` (`off` by default) and the optional `GATEWAY_METRICS_OTLP_HEADERS_ENV` secret-variable **name** in `gateway.env`. For example:

```yaml
gateway:
  env:
    GATEWAY_METRICS_OTLP_URL: "https://otel-collector.observability.svc.cluster.local:4318/v1/metrics"
    GATEWAY_METRICS_OTLP_INTERVAL_SECONDS: "60"
    GATEWAY_METRICS_OTLP_TRAFFIC: "off"
    GATEWAY_METRICS_OTLP_HEADERS_ENV: "METRICS_COLLECTOR_HEADERS"
  extraEnvFrom:
    - secretRef:
        name: omg-metrics-headers
```

The Secret's `METRICS_COLLECTOR_HEADERS` key holds `Key=Value,Key2=Value2`; never put its value in `gateway.env` or share it with provider, SMTP, trace or audit credentials. Apply the collector egress rule above for TCP 4318 and allow its private address range in `GATEWAY_EGRESS_PRIVATE_ALLOW`. Production collectors require HTTPS, including in-cluster collectors; plain HTTP is development-only and connects only to canonical loopback after DNS (#313). Each replica has one worker, no retries or spool, and a single 3-second exporter shutdown budget shared by collection and final delivery, concurrent with trace drain. Collector failure does not affect readiness. The exporter's own warnings are fixed-enum outage transitions without destination, headers or server text; a DNS/egress policy refusal logs one fixed, destination-free warning when connectivity changes, not on every attempt (#321). See [OTLP metrics](operations.md#otlp-metrics-99) for privacy classes, caps and outcome metrics. No chart template change is needed.

## Failover timing

`cnpg.cluster.smartShutdownTimeout` (default 15 s) is how long a stopping primary waits for clients
before a fast shutdown. CloudNativePG's own default is 180 s. The Pooler's server connections and
each replica's LISTEN session never disconnect on their own, so with 180 s a failover kept writes
down for about three minutes on bitop-talos; with 15 s the standby was promoted in 18 s under load.
With `instances: 2`, writes later stalled again; the cause of that earlier stall was not established
(#25, #149). See [HA PostgreSQL](postgresql-ha.md#measured-failover).
Interrupted requests whose reservations survive keep their holds and are reconciled as unknown
(#25). The later #149 drill lost 16 acknowledged requests' accounting rows under legacy replication;
reconciliation cannot recover reservations absent from the promoted standby. Drain timing is not a
durability safeguard; use the [explicit policy](#production-durability-policy-391) and verify it.

## PgBouncer caveats (read before enabling the Pooler)

- **Image:** `cnpg.pooler.image` pins PgBouncer by digest (the multi-arch index), PgBouncer 1.25.2,
  CloudNativePG 1.30.1's own default. Without a pin the Pooler would run whatever image the installed
  operator defaults to. The chart refuses a value without a `@sha256:` digest; set another
  digest-pinned PgBouncer (1.21 or newer, for `max_prepared_statements`) to move.
- **Resources:** `cnpg.pooler.resources` applies to the `pgbouncer` container and to the operator's
  `bootstrap-controller` init container, which CloudNativePG keeps when the Pooler template sets it.
  A pod counts the larger of its init and main containers against a quota, and an init container
  without resources takes the namespace's LimitRange defaults (often 1 CPU
  and 1 Gi), so without this each Pooler pod would count that much whatever the pooler's own limits.
- **Prepared statements:** `max_prepared_statements: 200` is required in `cnpg.pooler.parameters`
  for sqlx's named prepared statement cache under transaction-mode pooling (PgBouncer ≥ 1.21,
  which CNPG 1.30's bundled image satisfies). Without it, every admission/settlement query fails.
- **SCRAM auth:** CNPG issues SCRAM-SHA-256 credentials by default for managed roles; the Pooler's
  `auth_query` (CNPG-managed, via the automatic `cnpg_pooler_pgbouncer` role) validates against them
  without a separate secret.
- **LISTEN needs a direct connection.** `GATEWAY_LISTEN_DATABASE_URL` always targets the Cluster's
  `-rw` service, never the Pooler, because LISTEN/NOTIFY does not work through transaction pooling.
- **Reporting replica.** `GATEWAY_REPORTING_DATABASE_URL` (optional) targets the Cluster's `-ro`
  service for reports/usage/logs only; admission, settlement and `/v1/models` always use the primary.

## Pod shutdown and rolling restarts

A stopping gateway pod goes through these steps:

1. **`preStop` sleep** (`gateway.drainSeconds`, default 10 s). Kubernetes removes the pod from the
   Service endpoints, so new connections go to other replicas. The gateway does not know yet and
   serves as usual, including on keep-alive connections that clients opened earlier: those stay
   with this pod.
2. **SIGTERM.** The gateway logs `shutdown requested`, then `draining connections before shutdown`,
   and keeps serving for `GATEWAY_SHUTDOWN_DRAIN_SECONDS` (default 5 s, at most 30). Every HTTP/1.1
   response in this window carries `Connection: close`, so a client closes the connection after
   reading its response instead of sending its next request on it. The listener still accepts, and
   a connection that arrives from a stale endpoint list is answered the same way. Readiness is
   unchanged: the pod is already out of the endpoints.
3. **Graceful shutdown.** The listener closes and the connections no client used during the window
   are closed. In-flight HTTP requests and streams run to completion (inference is bounded by
   `GATEWAY_REQUEST_TIMEOUT_SECONDS`, default 120 s). HTTP/2 connections get GOAWAY. Realtime
   (WebSocket) sessions are not HTTP requests once upgraded: they are not waited for, and end when
   the process exits.
4. **Stop.** Exporters get one shared 3 s budget and the work leases are released (2 s each, up
   to about 22 s against a database that does not answer).

A second SIGTERM or Ctrl-C ends the drain window at once. `GATEWAY_SHUTDOWN_DRAIN_SECONDS=0`
closes idle connections at the signal, which is what the gateway did before the window existed.

**Termination budget.** Steps 1 to 4 must fit in `gateway.terminationGracePeriodSeconds`, or
Kubernetes kills the process. The default, 180 s, is sized for inference: with the defaults, a 120 s
inference accepted at the end of the window, its 3 s settlement, the exporters and a database that
does not answer the lease release need 10 + 5 + 120 + 3 + 3 + 22 = 163 s, and the rest of the exit
(stopping background work, closing the database pool) has 17 s. It is not a bound for every request:
a file upload that is still streaming, a batch creation still reading its input file and a realtime
session (which ends when the process exits) can run longer and are cut off at the limit. A pod that
finishes sooner exits sooner, so the grace period only bounds a slow or stuck pod; such a pod now
gets up to 30 s more than with the former 150 s, its resources still count against a namespace's
quota meanwhile, and `kubectl drain` waits for it. Raise the grace period by as much as you raise
the window, the request timeout or the `preStop` sleep; `tests/helm-chart.test.mjs` fails when the
chart's own settings no longer fit.

**What remains.** A keep-alive connection that no client uses during the window is closed at step 3
without a `Connection: close`. If a client sends a request on it at that instant, the request is
lost: the client sees the socket close (Node's `UND_ERR_SOCKET`). The same goes for a connection
whose stream started before the window and ended just before step 3. This is inherent to HTTP/1.1
keep-alive: only the client can avoid it, by closing idle connections sooner than the window. Node's
`fetch` closes them after 4 s by default (a server's `Keep-Alive: timeout` hint can lengthen that;
the gateway sends none), so the default window covers it. HTTP/1.0 keep-alive responses are not
marked. Make the window longer than your clients' idle keep-alive timeout, and retry
non-idempotent requests only where they are safe to repeat.

Measured on the former k3s multi-replica rehearsal (two replicas, four Node 22 `fetch` clients, one
rolling restart per check, about 2,300 requests each): before the window existed, 3 of 18 checks
lost one request each, about 1 in 14,000 requests. With the default window, 0 of 64,940 requests
failed in 28 checks.

## Connection bounds and the ingress in front

The gateway bounds its own connections ([operations](operations.md#connection-bounds), #947):
- **Request head:** a connection that has not delivered a complete request head within `GATEWAY_HEADER_READ_TIMEOUT_SECONDS` (30 s) is closed.
- **Idle:** a keep-alive connection idle between requests for `GATEWAY_IDLE_TIMEOUT_SECONDS` (120 s) is closed.
- **Write stall:** a connection whose peer reads nothing for `GATEWAY_WRITE_STALL_TIMEOUT_SECONDS` (60 s) is closed.
- **Open connections:** past `GATEWAY_MAX_CONNECTIONS` (512) open connections per pod, a new one is answered `503` and closed.
- **HTTP/1 only:** a connection that opens with the HTTP/2 preface is closed.

The chart sets the four settings in `gateway.env`. Streams, slow uploads and WebSockets are never cut by these timers. The pod does not depend on an ingress for these bounds: with the Service exposed directly, or with the NetworkPolicy off, a client that trickles its headers is still closed.

**What it still expects of the ingress.**
- **Keep-alive ordering.** The ingress keeps a pool of idle backend connections and reuses them. Its idle timeout must be **shorter** than the gateway's. Otherwise the gateway may close a pooled connection just as the ingress sends a request on it, and that request is lost. Traefik's default `serversTransport` `idleConnTimeout` is 90 s, below the gateway's 120 s. If you lower `GATEWAY_IDLE_TIMEOUT_SECONDS`, lower the ingress's idle timeout below it first.
- **Client-side timeouts and volume.** The ingress's own entry-point timeouts (Traefik `respondingTimeouts`) bound slow clients before they reach a pod. It also holds the ingress's own connection limits and rate limits, which are not the gateway's job.
- **Probes at the cap.** A pod at its connection cap answers new connections on the gateway port `503`. So the chart asks readiness there (`/health/ready` on `http`), and a full pod leaves rotation. It asks liveness on the metrics listener (`/health/live` on `metrics`, port 9464, `GATEWAY_METRICS_ADDR`), which has its own small cap that public traffic never reaches. A full pod therefore keeps passing liveness and is not restarted, and its in-flight requests finish. The chart refuses to render liveness on `metrics` unless `GATEWAY_METRICS_ADDR` listens on every address at port 9464, because any other value would fail every probe and restart every pod. To run without a metrics listener, point `gateway.probes.liveness` back at `port: http`; a full pod is then restarted.
- **Who can reach the metrics port.** The metrics port has a cap of 32 and no authentication, so whoever can reach it could hold it full and fail liveness on purpose. With the defaults only the kubelet reaches it: the NetworkPolicy admits no pod to 9464, the Ingress routes only `http`, and kubelet probes are not subject to NetworkPolicy. It becomes reachable from other pods in three cases:
  - you turn the NetworkPolicy off;
  - your CNI does not enforce NetworkPolicy;
  - you open `networkPolicy.ingress.metrics`. With empty `fromPodLabels`, that admits every pod in `fromNamespace`, so name your scraper's labels there.

  The boundary is pods in the cluster, not only the public: keep 9464 to scrapers.
- **Sizing the cap.** Size `GATEWAY_MAX_CONNECTIONS` above what the ingress opens to one pod: its idle pool plus the requests in flight, so that real traffic never reaches the cap. Startup refuses a cap that is not greater than `GATEWAY_MAX_CONCURRENT_REQUESTS`, so raise both together.

## Scaling

- `replicaCount` (or `hpa.enabled=true` with `hpa.minReplicas`/`maxReplicas`) sets gateway replicas.
  CPU-based autoscaling is on by default when `hpa.enabled`; `hpa.customMetrics` accepts a raw
  `autoscaling/v2` metric block (for example `gateway_inflight_requests` through a Prometheus
  Adapter or KEDA, as proposed in the scale design §8.1) once you have a metrics adapter.
  `hpa.behavior.scaleDown.stabilizationWindowSeconds: 600` avoids cutting long-lived streams.
- `pdb.maxUnavailable: 1` and `gateway.topologySpreadConstraints` keep replicas spread across nodes
  during voluntary disruption and rollout.
- **In a namespace with a resource quota, size CPU and memory limits for `maxSurge`.** The chart's
  rolling update (`maxSurge: 1`, `maxUnavailable: 0`) starts a new gateway pod before an old one
  goes, so the quota must hold every pod's limits plus one more gateway pod's. If it does not, the
  surge pod is refused (`exceeded quota`), the Deployment reports `ReplicaFailure`, and the rollout
  waits until its deadline with the old pods still serving. With the chart's default limits (each
  gateway at 2 CPU, the database instance at 2 CPU) two replicas and their surge pod did not fit an
  8-CPU limits quota in the former multi-replica rehearsal (#601), whose values lowered them.
- **A rollout needs database connections for its new pods while the old ones hold theirs.** Each
  new pod opens its whole pool (`GATEWAY_DATABASE_MAX_CONNECTIONS`) before it is ready (#132), so
  size PostgreSQL's `max_connections` (direct) or the Pooler's `max_client_conn` for
  `(replicas + 1 surge pod) × GATEWAY_DATABASE_MAX_CONNECTIONS` plus the pods still draining (a
  Deployment does not count terminating pods against the surge,
  [Updating a Deployment](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/#updating-a-deployment)) and the other sessions ([connection sizing](postgresql-ha.md#connection-sizing)). A pod that cannot
  open its pool fails startup naming that setting and the rollout stops with the old pods serving.
  On a direct connection, a new pod's first burst on a busy workspace is slower, and part of it
  can be shed ([operations](operations.md#bursts-shed-with-scope_busy)); behind the Pooler with
  its server connections warm it was not seen (a new or restarted Pooler is not warm).
- `cnpg.pooler.instances` and `cnpg.pooler.parameters.default_pool_size` size the PgBouncer tier;
  size `max_client_conn` for `(replicaCount + 1) × GATEWAY_DATABASE_MAX_CONNECTIONS` plus headroom
  ([connection sizing](postgresql-ha.md#connection-sizing)).
- Scale the gateway with `kubectl scale` or the HPA; scale CNPG with `cnpg.cluster.instances`
  (requires a migrating upgrade is not pending) — see `docs/operations.md` for connection sizing.

## Backups

`cnpg.cluster.backup.enabled=true` renders a CNPG object-store backup (continuous WAL archiving plus
a scheduled base backup), independent of the application-level dump. `cnpg.cluster.backup.method`
picks one of two mutually exclusive ways to reach the object store (#261):

- **`barmanObjectStore` (default, unchanged since earlier releases).** CNPG's in-tree backup: the
  Cluster gets a `spec.backup.barmanObjectStore` block rendered as-is from
  `cnpg.cluster.backup.barmanObjectStore`, and the `ScheduledBackup` has no `method`/`pluginConfiguration`.
- **`plugin`.** The Barman Cloud plugin, which upstream CNPG now recommends over the in-tree backup.
  The chart additionally renders a `barmancloud.cnpg.io/v1` `ObjectStore` (named `<cluster>-backup-store`,
  or `cnpg.cluster.backup.plugin.objectStoreName`) from `cnpg.cluster.backup.plugin.objectStore`; the
  Cluster gets `spec.plugins: [{name: barman-cloud.cloudnative-pg.io, isWALArchiver: true, parameters:
  {barmanObjectName: <that ObjectStore's name>}}]` and **no** `spec.backup` block; the `ScheduledBackup`
  gets `method: plugin` and `pluginConfiguration.name: barman-cloud.cloudnative-pg.io`, keeping its
  `schedule` and `backupOwnerReference: self`. The [Barman Cloud plugin](https://github.com/cloudnative-pg/plugin-barman-cloud)
  must already be installed cluster-wide, the same way CNPG itself is.

  S3 credentials are **Secret references only**: `s3Credentials.accessKeyId`/`secretAccessKey` are each
  `{name: <Secret>, key: <data key>}`, validated by `values.schema.json` (an inline key string is
  refused at `helm template`/`install` time). The chart never generates or stores that Secret.
  `wal`/`data` (compression, parallelism) and `instanceSidecarConfiguration` (the plugin sidecar's
  resources) are rendered as given; see the plugin's `ObjectStore` CRD for the full field set.

  ```yaml
  cnpg:
    cluster:
      backup:
        enabled: true
        method: plugin
        scheduledBackup:
          schedule: "0 15 3 * * *" # seconds first: 03:15 UTC daily
        plugin:
          objectStore:
            destinationPath: s3://omg-db-backups/
            endpointURL: http://rustfs-svc.object-storage.svc.cluster.local:9000
            retentionPolicy: "14d"
            s3Credentials:
              accessKeyId: { name: omg-backup-s3, key: ACCESS_KEY_ID }
              secretAccessKey: { name: omg-backup-s3, key: ACCESS_SECRET_KEY }
            wal:
              compression: gzip
              maxParallel: 2
            data:
              compression: gzip
              jobs: 2
            instanceSidecarConfiguration:
              resources:
                requests: { cpu: 10m, memory: 64Mi }
                limits: { memory: 256Mi }
  ```

  This mirrors the homelab's own `pi-durable-platform` `ObjectStore`/`ScheduledBackup` pair; the
  bucket, its scoped S3 user and the Secret that backs `s3Credentials` are provisioned outside this
  chart (see that cluster's `tools/provision-*-backups.py`), not by OMG itself.

**Switching an existing cluster between modes is a one-way cutover, not a migration.** Changing
`cnpg.cluster.backup.method` on a running release (for example `barmanObjectStore` → `plugin`)
removes `spec.backup.barmanObjectStore` and adds `spec.plugins` on the live Cluster. WAL archiving
stops and restarts under the new mode, and the plugin does not take over the old backup catalog. Take
a fresh base backup in the new mode right away, keep the old object-store prefix until its retention
passes, and don't rely on point-in-time recovery across the switch. To be able to restore from either
chain during the transition, point the new mode at a different `destinationPath`.

**NetworkPolicy:** this chart's `NetworkPolicy` templates (`networkPolicy.enabled`) govern only the
gateway Deployment's pods (`app.kubernetes.io/component: gateway`) and the migration Job's pods
(`app.kubernetes.io/component: migrate`, DNS and database egress only); they do not select CNPG's
instance pods (`cnpg.io/cluster: <name>`) at all, in either backup mode. If your namespace runs a
default-deny `NetworkPolicy`, add your own rule allowing egress from the CNPG instance pods
(`podSelector: {matchLabels: {cnpg.io/cluster: <release>-db}}`) to the object store's namespace and
port (for example `object-storage`/`9000` for an in-cluster RustFS), the same way
`pi-durable-platform`'s `postgres-egress` policy does — this chart does not render that policy for you.

For the logical, lineage-checked dump/restore workflow this project documents everywhere else, keep
running `scripts/backup.py` (see `docs/operations.md` "Backups and restore") against the Cluster's
`-rw` service from outside the cluster, or as a CronJob you add separately; this chart does not wrap
`scripts/backup.py` in a Job. Either CNPG backup mode above restores through CNPG's own
[bootstrap.recovery](https://cloudnative-pg.io/documentation/current/recovery/) into a fresh Cluster,
not through this chart; after any restore (CNPG or `scripts/backup.py`), re-apply revocations for keys,
membership and platform grants revoked after the backup was taken and expect spend recorded since the
backup to be lost — see #146 and `docs/operations.md` "Backups and restore" for that runbook.

## Troubleshooting

- **`/health/ready` stays 503 after a migrating upgrade:** the Job may still be running, or
  `migrations.run` was left `false`. Check `kubectl logs job/<release>-migrate-<revision>`.
- **Admission/settlement errors referencing prepared statements:** `max_prepared_statements` is
  unset or `0` on the Pooler; see [PgBouncer caveats](#pgbouncer-caveats-read-before-enabling-the-pooler).
- **Gateway pods `CrashLoopBackOff` on `_FILE` secrets:** a variable and its `_FILE` companion are
  both set (the binary refuses to start); check that only one of `GATEWAY_OIDC_CLIENT_SECRET`/`_FILE`
  etc. is present (the chart only ever sets the `_FILE` form).
- **NetworkPolicy blocks egress to a provider or IdP:** by default TCP 443 reaches public IPv4/IPv6
  addresses only (excluding private, link-local/metadata and reserved ranges), and when
  `networkPolicy.egress.httpsCidrs` is set it reaches only those networks. For a private or
  in-cluster destination add an `extraEgress` rule or list the range in `httpsCidrs` alongside
  `GATEWAY_EGRESS_PRIVATE_ALLOW` (see [outbound traffic](#outbound-traffic)).
  Email that never arrives with `connection` errors usually means SMTP isn't opened: add an
  `extraEgress` rule for the relay's port.
- **The gateway refuses a destination** (`gateway_egress_denied_total`, a log naming
  `GATEWAY_EGRESS_PRIVATE_ALLOW`): the address is private or reserved; list its network in
  `GATEWAY_EGRESS_PRIVATE_ALLOW` if it's meant to be reached.
- **CNPG `Cluster`/`Pooler` rejected by the webhook:** usually a missing role Secret
  (`cnpg.cluster.roles.migrator`/`.runtime.existingSecret`) or a `storageClass` that doesn't exist;
  `kubectl describe cluster.postgresql.cnpg.io <release>-db` shows the CNPG-side reason.
- **`kind load docker-image` fails with `ctr: content digest sha256:... not found`:** the published
  image is a multi-platform index with signed SBOM/provenance attestations, and Docker Desktop keeps
  only your platform's content, so kind can't import the whole index. A real cluster pulling from the
  registry is unaffected. For a local kind cluster, either skip `kind load` and let the node pull the
  public image from GHCR (the chart's default `IfNotPresent` pull policy does this), or load a
  single-platform archive:

  ```sh
  # Historical example: v0.9.0 remains at its original registry path.
  # For releases after v0.18.0 use ghcr.io/bitop-dev/open-model-gateway.
  IMAGE=ghcr.io/ncecere/open-model-gateway:v0.9.0
  docker pull "$IMAGE"
  docker save --platform "linux/$(docker version --format '{{.Server.Arch}}')" "$IMAGE" -o omg.tar
  kind load image-archive omg.tar --name <your-kind-cluster>
  ```

## Validation

```sh
helm lint deploy/helm/open-model-gateway
helm lint deploy/helm/open-model-gateway -f deploy/helm/open-model-gateway/ci/external-db-values.yaml
helm lint deploy/helm/open-model-gateway -f deploy/helm/open-model-gateway/ci/cnpg-values.yaml
helm lint deploy/helm/open-model-gateway -f deploy/helm/open-model-gateway/ci/loadtest-values.yaml
npm run test:helm   # renders every profile and asserts security/probe/secret invariants
```

Rendered output from every profile was checked with `kubeconform -strict -kubernetes-version 1.36.0`
and, for the `cnpg` profile, a `kubectl apply --dry-run=server` against a real CNPG 1.30.1 operator
(bitop-talos, read-only — nothing was created or left behind): all 13 resources, including the
`Cluster` and `Pooler`, passed CNPG's validating webhooks. `ServiceMonitor`/`PodMonitor` are skipped
by `kubeconform -ignore-missing-schemas` and by the dry run unless `prometheus-operator` CRDs are
present; both are disabled by default for this reason.

## Loadtest profile (P8)

`loadtest.enabled=true` (see `ci/loadtest-values.yaml`) adds a `mock-upstream` Deployment/Service and
a one-shot `loadgen` Job, built from `tools/mock-upstream` and `tools/loadgen`
(`deploy/loadtest/Dockerfile`). For a cluster, build it on request with the `loadtest-image`
workflow (`gh workflow run loadtest-image.yml -f ref=<branch|tag|commit>`), which publishes
`ghcr.io/bitop-dev/open-model-gateway-loadtest:dev-<first 12 characters of the commit>`; for kind,
build it locally:

```sh
docker build -f deploy/loadtest/Dockerfile -t omg-loadtest:local .
kind load docker-image omg-loadtest:local --name <your-kind-cluster>   # or push to a reachable registry
helm install omg-loadtest deploy/helm/open-model-gateway -f deploy/helm/open-model-gateway/ci/loadtest-values.yaml \
  --set loadtest.image.repository=omg-loadtest --set loadtest.image.tag=local
```

The `loadgen` Job has no Helm hook annotation on purpose (it is a manual, repeatable
trigger, not part of the release lifecycle), so it only renders when
`loadtest.loadgen.enabled=true` is also set; otherwise a plain `helm install`/`upgrade
--wait` would apply and block on it immediately, before mock-upstream or the gateway
have anything to serve. Set `--set loadtest.loadgen.enabled=true` and `helm upgrade`
(or `helm template ... --show-only templates/loadtest-loadgen-job.yaml | kubectl apply
-f-`, then unset it again) once seeded data exists to actually run a load test. The Job
runs `loadgen run` against the gateway Service at `loadtest.loadgen.rate` requests per second
for `duration` seconds (the first `warmup` seconds left out of latency statistics), spread over
`keys` seeded keys; add further `loadgen run` flags with `loadtest.loadgen.extraArgs`. With the
chart-managed CNPG cluster, the Job also gets `LOADGEN_VERIFY_DATABASE_URL` (the runtime role on the
primary, built in-pod from the role Secret), so every run checks settlement against the database.
The profile's NetworkPolicies admit the loadgen Job to the gateway and its metrics port and let the
gateway reach the mock; they assume the `omg-loadtest` namespace. Also
pin `loadtest.mockUpstream.clusterIP` (see `ci/loadtest-values.yaml`) to an address free
in your cluster's service CIDR: the approval model in
`apps/gateway/src/providers/local/endpoints.rs` never resolves DNS, so
`GATEWAY_LOCAL_UPSTREAMS` (computed by the chart from this value) must pin the
mock-upstream Service's actual ClusterIP, not its DNS name.

This profile targets the dedicated `omg-loadtest` namespace and throwaway CNPG Cluster the program
notes describe for P8 (`.local/enterprise-rebuild/enterprise-program.md` "P8 environment"); tear the
release and its namespace down afterward (`helm uninstall`, then delete the PVCs/namespace — CNPG's
default `reclaimPolicy: Retain` on `local-ssd` does not delete the underlying volume automatically).
