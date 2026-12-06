# Spark test platform

How branches, release candidates and test suites run on the Spark test platform. `AGENTS.md` ("Spark test platform") holds the summary; this page is the manual. Read `~/.agents/skills/spark-k3s/SKILL.md` before using the cluster directly.

## Running a branch on the cluster

Branches and release candidates are tested on the Spark test platform: a dedicated single-node k3s cluster (arm64) that the owner provides for this, reached with `kspark` (`kubectl` bound to `~/.kube/spark-k3s.yaml`, namespace-scoped credentials). It is not the homelab. **Plain `kubectl` and `helm` on the coordinator's machine target the production cluster with admin rights: never use them for a test.** `scripts/spark-env.py` passes the Spark kubeconfig to every call, refuses to run unless that file names the Spark server, and only creates, targets or deletes namespaces named `<base>-omg-<name>` (base: the namespace of the Spark credentials, `coder-NN`). Read `~/.agents/skills/spark-k3s/SKILL.md` before using the cluster directly.

1. Push the branch. `.github/workflows/branch-images.yml` builds `ghcr.io/bitop-dev/open-model-gateway:dev-<first 12 characters of the commit>` (linux/amd64) and `dev-<first 12 characters of the commit>-arm64` (linux/arm64, native runner; the Spark is arm64). It does not wait for `ci.yml`, and it skips the staging rehearsal, scan and signature that `image.yml` runs. Release tags are multi-arch already. A branch cut before the arm64 image existed has no `-arm64` tag: rebase it onto `main`, which carries the workflow. If either architecture fails to build, neither tag is published.
2. Create the environment, then forward it. Published release tags through v0.18.0 still use `ghcr.io/ncecere/open-model-gateway`; the script selects that historical path explicitly and never falls back after a failed lookup. New releases and dev images use `bitop-dev`:

   ```sh
   python3 -I scripts/spark-env.py up my-name --ref my-branch   # about 1 minute; first checks the image has linux/arm64 and was built from the ref's commit
   python3 -I scripts/spark-env.py forward my-name              # http://127.0.0.1:3000 and the issuer on 127.0.0.1:18084; leave running
   python3 -I scripts/spark-env.py creds my-name                # the demo accounts
   python3 -I scripts/spark-env.py status [my-name]             # list environments, or pods, jobs and database of one
   python3 -I scripts/spark-env.py down my-name                 # deletes the namespace and everything in it
   ```

   `--ref` is a branch, commit or tag of this clone (fetch it first), or a release such as `v0.16.0`; a dev ref must have both image builds finished, because `dev-<sha12>` (amd64) is now only tagged together with `dev-<sha12>-arm64`. The image (pinned by digest), the Helm chart and the demo issuer come from the ref, so a chart change is tested too; the Spark glue in `deploy/spark` comes from the checkout you run it from. Names are 2-20 characters (lowercase letters, digits, dashes). The script needs `kubectl`, `helm`, `git` and Python 3.12 or newer (standard library only; it needs `tarfile` extraction filters); the Spark kubeconfig is `SPARK_KUBECONFIG`, else `~/.kube/spark-k3s.yaml`.

What it does is `docs/local-demo.md` in Kubernetes, in the order the AGENTS.md invariants require (nothing migrates or bootstraps from `serve`): it creates the migrator and `gateway_runtime` role Secrets, installs the chart's CloudNativePG Cluster and its migrate Job (`migrate`, then `deploy/staging/runtime-grants.sql`; `deploy/spark/values.yaml`), runs `bootstrap-demo`, then starts the gateway (`deploy/spark/demo.yaml`). Sign in at the forwarded address with SSO as `operator@demo.invalid` (Platform Admin), `auditor@demo.invalid`, `alex@demo.invalid`, `blair@demo.invalid`, or `unentitled@demo.invalid` (authenticates, platform access denied); see `docs/local-demo.md` for what each can do.

- To check a candidate end to end on the forwarded environment run the journey suite, `mkdir -p .local/journeys && python3 -I scripts/journeys run --base http://127.0.0.1:3000 --label <ref> --summary .local/journeys/summary.json` (Python 3.12+; feature map, guarantees, the one-run-at-a-time rule and what it leaves behind: `docs/journeys.md`). It refuses a non-loopback base and any sign-in that is not the demo issuer, cleans up after itself, and its summary holds no bodies, cookies or keys.
- The demo is passwordless and loopback-only by design: when `GATEWAY_OIDC_ISSUER` is the demo issuer the gateway requires a loopback listener and a loopback database host, and `bootstrap-demo` seeds the personas under `http://127.0.0.1:18084`. So the gateway, a database forwarder and the demo issuer run in one pod and are reached by `kubectl port-forward` (bound to 127.0.0.1) only; there is no Service or Ingress. Never expose it or register its issuer anywhere: anyone who can reach the issuer can sign in as the platform admin.
- The issuer is forwarded to local port 18084 and the gateway to 3000, so only one omg environment can be forwarded at a time.
- The environment is one gateway pod: the chart's own gateway Deployment is set to zero replicas, so this path proves the chart's CloudNativePG Cluster and migrate Job, migrations, grants and the demo flows, not multi-replica behaviour, the Pooler, the chart's NetworkPolicy or ingress. `up <name> --ref <ref> --mode replicas` and `check <name>` rehearse the chart as shipped instead (two replicas, the Pooler, the PDB, the NetworkPolicy when the platform allows it, a per-environment issuer that is not the demo issuer; docs/verification.md "Multi-replica rehearsal on Spark").
- The platform's rules: the quota is shared by all your namespaces (4 CPU and 16 GiB requested, 40 pods, 100 GiB of volumes), pod security is baseline, there are no NodePort or LoadBalancer Services, pods cannot reach the LAN, and a `Forbidden` is a boundary, not something to work around. Create namespaces one at a time. Only `<base>-omg-<name>` is touched; never deploy, apply or edit anything elsewhere to test a change. Environments have no time limit: only `down` removes them, so always `down` an environment you are done with (the namespace is deleted without waiting; for about two minutes afterwards creating pods can fail with `QuantityLedger ... is not initialized`: wait and retry).
- Postgres is CloudNativePG with the `ghcr.io/cloudnative-pg/postgresql:17.6` image, like CI and `deploy/staging`; storage is `local-path`.
- Example connections and deployments start disabled, as in the local demo, and there is no model server or provider: nothing here is paid or live-provider acceptance.
- Secrets are generated per environment and stay in the cluster. Do not print or commit them.

## Running the test suites on the cluster

`scripts/spark-test.py` runs the suites for a pushed commit as a job in its own namespace (demo environments keep running beside it), with the same safety design as `spark-env.py` (the Spark kubeconfig only, scrubbed child environment, only the namespaces `<base>-omg-test-s1` and `-s2` and only with the label the tool sets, which `spark-env.py` refuses to touch). Details, measurements and limits: `docs/verification.md` ("Tests on the Spark platform").

```sh
python3 -I scripts/spark-test.py run my-name --ref my-branch --suite lib|integration|web|checks|all [--summary result.json] [--test-args "<filter>"] [--fresh] [--fast] [--keep|--detach]
python3 -I scripts/spark-test.py status [my-name]      # the two slots, phase and current step
python3 -I scripts/spark-test.py logs my-name [-f]
python3 -I scripts/spark-test.py result my-name        # after --detach: the result, the failing tests and the JSON summary
python3 -I scripts/spark-test.py down my-name          # deletes the run and its database; the cache volume stays
python3 -I scripts/spark-test.py purge                 # deletes idle slots and their cache volumes
```

When to use what:

- A branch that is **already pushed**: GitHub CI gives the full library result fastest (four parallel shards, about 7 to 13 minutes) and is the merge gate. A Spark library run takes about 45 minutes on 1.8 CPUs.
- Spark is for **additional branch verification**, **extra concurrency** and **targeted reruns** (`--test-args`), and it does not queue behind the local build slot. A Spark run counts as "run the checks" in the execution loop (AGENTS.md, "Execution cadence"); it never replaces green CI on amd64, which the coordinator needs to merge.
- A **suspected flake**: rerun the test alone about 20 times (`--test-args <test>` repeated, or locally), file an issue either way, and require green CI on amd64 before merge. Never merge on the strength of a rerun.

Rules of the tool:

- The ref must already be pushed: the job fetches the public repository at the exact commit the ref resolves to and verifies `HEAD`. Nothing but the job manifest and the script is uploaded.
- **Trust.** The job executes the ref's build scripts, proc-macros, npm commands and tests, with internet egress and a cache volume that persists between runs. Test only refs you would run on your own machine; dependency updates are tested only after their review (AGENTS.md, "Supply chain"); `purge` after a ref you would not run locally. The cache is trusted only as far as the refs that ran in the slot: what cargo, rustup, git and npm cannot verify is reset at the start of each run, `target/` is kept for speed (`--fresh` empties it).
- At most two runs at once (two cache slots): the shared quota leaves room for two runs and one demo environment, and a third `run` is refused with a message instead of a pod stuck Pending. `--fast` raises only the CPU limit when the free quota allows. `run` waits and exits **0 only if every selected suite passed in full**; 1 when a suite failed (a run that executed no tests fails), 2 for an error of the tool or the platform, a killed pod (out of memory, deadline) or a failed setup (for example an unpushed commit), 3 for a pass of a run narrowed by `--test-args` (`passed (partial)`: never a pass of the suite), 4 for `--detach` (started, outcome unknown). A run removes itself after printing its result and saving the sanitised log of a run that did not pass (`.local/spark-test/`); any other exit prints "run kept: `down <name>`".
- `lib` is the gateway library on a disposable CloudNativePG PostgreSQL 17, in four processes one after the other, split as CI's shards (one process of the whole library needs more than 10 GiB); `integration` the gateway's integration targets, the runtime-privilege and ignored probes, the other workspace crates (including datetime PostgreSQL tests through the disposable loopback database) and the doctests; `web` is `npm ci`, typecheck and Vitest; `checks` is `cargo fmt` and both Clippy invocations; `all` is the four. `deploy/spark/test-coverage.json` lists what CI runs that this does not, and every summary repeats it.
- **What an arm64 run does not prove:** amd64 behaviour; the vendored OAuth2/OpenID Connect SDK compatibility matrices (`sdk-compat` in CI); `filestore_s3` and the backup drill (they need Docker); the browser suite, the container and staging tests, the image, scan and signature jobs, `cargo deny`, secret scanning and the Helm job; the other `npm run test:*` scripts of CI's web job (`test:sdk-bases`, `test:demo`, `test:supply-chain`, `test:ci`, `test:conflict-markers`, `test:structure`, `test:rules`, `test:monitoring`, `test:staging`) and `build:web`; a completed `--fast` run or any speed-up from it. Node is the Dockerfile image's 22.23.4 (CI's `setup-node` installs another 22.x patch release) and the pod's Python is 3.11.

## Release candidate gates

Before a release is tagged (AGENTS.md, "Execution cadence"), run the full candidate rehearsal procedure in [`docs/verification.md#release-candidate-spark-environment-and-journeys-592`](verification.md#release-candidate-spark-environment-and-journeys-592) on Spark, never on the production cluster, beside at most one test slot and never beside the demo environment:

1. `python3 -I scripts/spark-env.py up <name> --ref <candidate>`, forward it, create `.local/journeys`, and run the journey suite **twice consecutively plus once with `--shuffle` or `--only`** (all must exit 0):
   `mkdir -p .local/journeys && python3 -I scripts/journeys run --base http://127.0.0.1:3000 --label <tag> --summary .local/journeys/summary.json` ([`docs/journeys.md`](journeys.md)). Attach the summary to the release PR, stop the forward, then run `python3 -I scripts/spark-env.py down <name>`.
2. Rehearse the chart's multi-replica deployment ([`docs/verification.md#multi-replica-rehearsal-on-spark-601`](verification.md#multi-replica-rehearsal-on-spark-601)):
   `python3 -I scripts/spark-env.py up <name> --ref <candidate> --mode replicas`, then `mkdir -p .local/spark-check && python3 -I scripts/spark-env.py check <name> --summary .local/spark-check/<tag>.json`, then `python3 -I scripts/spark-env.py down <name>`. Attach that summary to the release PR too.

A `FAIL` blocks the release. Read every `SKIP` (today: NetworkPolicy and pod eviction, which the platform refuses).
