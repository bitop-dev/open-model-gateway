// Helm chart (deploy/helm/open-model-gateway) rendered-output assertions.
// No cluster is needed: `helm template` renders every profile and this file
// checks security, probe, secret-reference and migration-gating invariants
// with plain text/regex checks (no new YAML-parsing dependency). Pairs with
// `helm lint` (run separately; see docs/kubernetes.md#validation).
import assert from "node:assert/strict";
import { spawnSync } from "./process.mjs";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { test } from "node:test";

const root = fileURLToPath(new URL("..", import.meta.url));
const chart = join(root, "deploy/helm/open-model-gateway");

function helmTemplate(extraArgs = []) {
  const result = spawnSync("helm", ["template", "omg-test", chart, ...extraArgs], {
    encoding: "utf8",
    timeout: 30_000,
  });
  assert.equal(result.status, 0, `helm template ${extraArgs.join(" ")} failed:\n${result.stderr}`);
  return result.stdout;
}

function docsOf(rendered) {
  // Split multi-document YAML without a YAML parser: `---` on its own line,
  // skipping the leading `# Source:` comment Helm prepends to each document.
  return rendered.split(/\n---\n/).map((d) => d.trim()).filter(Boolean);
}

function docsOfKind(rendered, kind) {
  return docsOf(rendered).filter((d) => new RegExp(`^kind: ${kind}$`, "m").test(d));
}

const profiles = {
  "external-db": ["-f", join(chart, "ci/external-db-values.yaml")],
  cnpg: ["-f", join(chart, "ci/cnpg-values.yaml")],
  loadtest: ["-f", join(chart, "ci/loadtest-values.yaml")],
};

for (const [name, args] of Object.entries(profiles)) {
  test(`${name} profile renders`, () => {
    const rendered = helmTemplate(args);
    assert.ok(docsOf(rendered).length > 0, "no documents rendered");
  });
}

test("the CNPG cluster renders a digest-pinned upstream image", () => {
  for (const profile of ["cnpg", "loadtest"]) {
    const [cluster] = docsOfKind(helmTemplate(profiles[profile]), "Cluster");
    assert.match(cluster, /^  imageName: ghcr\.io\/cloudnative-pg\/postgresql:17\.6@sha256:[a-f0-9]{64}$/m);
  }
});

test("inference base URL is optional, display-only configuration", () => {
  const args = ["-f", join(chart, "ci/external-db-values.yaml")];
  const [unset] = docsOfKind(helmTemplate(args), "ConfigMap");
  assert.doesNotMatch(unset, /GATEWAY_INFERENCE_BASE_URL/);
  const [configured] = docsOfKind(helmTemplate([...args, "--set", "gateway.inferenceBaseUrl=https://api.bitop.dev/v1"]), "ConfigMap");
  assert.match(configured, /GATEWAY_INFERENCE_BASE_URL: "https:\/\/api.bitop.dev\/v1"/);
  const prefix = "https://api.example:8443/prefix@blue/v1";
  const [prefixed] = docsOfKind(helmTemplate([...args, "--set", `gateway.inferenceBaseUrl=${prefix}`]), "ConfigMap");
  assert.ok(prefixed.includes(`GATEWAY_INFERENCE_BASE_URL: "${prefix}"`));
  const invalid = spawnSync("helm", ["template", "omg-test", chart, ...args, "--set", "gateway.inferenceBaseUrl=/v1"], { encoding: "utf8" });
  assert.notEqual(invalid.status, 0);
  assert.match(invalid.stderr, /inferenceBaseUrl/);
});

test("loadgen Job passes the arguments `loadgen run` accepts", () => {
  const rendered = helmTemplate(["-f", join(chart, "ci/loadtest-values.yaml"), "--set", "loadtest.loadgen.enabled=true",
    "--set", "loadtest.loadgen.rate=750", "--set", "loadtest.loadgen.duration=120", "--set", "loadtest.loadgen.extraArgs={--readers,4}"]);
  const [job] = docsOfKind(rendered, "Job").filter((doc) => /name: omg-test-[\w-]*loadgen/.test(doc));
  assert.ok(job, "no loadgen Job rendered");
  assert.match(job, /^\s+image: "omg-loadtest:local"$/m);
  const [mock] = docsOfKind(rendered, "Deployment").filter((doc) => /component: loadtest-mock-upstream/.test(doc));
  assert.match(mock, /^\s+image: "omg-loadtest:local"$/m);
  const args = [...job.matchAll(/^\s+- "?([^"\n]*)"?$/gm)].map((m) => m[1]);
  const at = (flag) => args[args.indexOf(flag) + 1];
  assert.equal(args[args.indexOf("run")], "run");
  assert.match(at("--target"), /^http:\/\/omg-test[\w-]*:8080$/);
  assert.equal(at("--rate"), "750");
  assert.equal(at("--duration"), "120");
  assert.match(at("--mock-url"), /^http:\/\/omg-test[\w-]*-mock-upstream:8000$/);
  assert.equal(at("--readers"), "4");
  for (const stale of ["--base-url", "--requests", "--concurrency"]) assert.ok(!args.includes(stale), `${stale} is not a loadgen flag`);
});

test("loadtest profile lets loadgen reach the gateway and the gateway reach the mock", () => {
  const rendered = helmTemplate(["--namespace", "omg-loadtest", "-f", join(chart, "ci/loadtest-values.yaml"), "--set", "loadtest.loadgen.enabled=true"]);
  const [job] = docsOfKind(rendered, "Job").filter((doc) => /component: loadtest-loadgen/.test(doc));
  assert.match(job, /name: LOADGEN_VERIFY_DATABASE_URL\s+value: "postgres:\/\/\$\(OMG_DB_VERIFY_USERNAME\):\$\(OMG_DB_VERIFY_PASSWORD\)@omg-test[\w-]*-rw:5432\//);
  assert.match(job, /secretKeyRef:\s+name: "gateway-runtime-role"/);
  assert.doesNotMatch(job, /password=|:[^$\s]+@/i, "no literal credentials");
  const policies = docsOfKind(rendered, "NetworkPolicy");
  const ingress = policies.find((d) => /name: omg-test[\w-]*-ingress/.test(d));
  assert.match(ingress, /kubernetes.io\/metadata.name: omg-loadtest[\s\S]*component: loadtest-loadgen[\s\S]*port: 8080/);
  assert.match(ingress, /port: 9464/);
  const egress = policies.find((d) => /name: omg-test[\w-]*-egress/.test(d));
  assert.match(egress, /component: loadtest-mock-upstream/);
  assert.match(egress, /port: 8000/);
});

test("CNPG fresh bootstrap restricts database ACLs without locking out operational roles (#315)", () => {
  const base = ["-f", join(chart, "ci/cnpg-values.yaml")];
  const defaults = { databaseName: "gateway", runtimeName: "gateway_runtime", ownerName: "gateway_migrator", database: '"gateway"', runtime: '"gateway_runtime"' };
  const special = {
    databaseName: '"db # tag: value', runtimeName: '"runtime # tag: value', ownerName: '"owner # tag: value',
    database: '"""db # tag: value"', runtime: '"""runtime # tag: value"',
  };
  const cases = [
    { ...defaults, extra: [] },
    { ...defaults, databaseName: "custom-db", runtimeName: 'runtime"role', database: '"custom-db"', runtime: '"runtime""role"',
      extra: ["--set", "cnpg.cluster.database=custom-db", "--set", 'cnpg.cluster.roles.runtime.name=runtime"role'] },
    { ...defaults, extra: ["--set", "cnpg.pooler.enabled=false"] },
    { ...special, extra: [
      "--set-json", `cnpg.cluster.database=${JSON.stringify(special.databaseName)}`,
      "--set-json", `cnpg.cluster.roles.runtime.name=${JSON.stringify(special.runtimeName)}`,
      "--set-json", `cnpg.cluster.roles.migrator.name=${JSON.stringify(special.ownerName)}`,
    ] },
  ];
  for (const { extra, databaseName, runtimeName, ownerName, database, runtime } of cases) {
    const [cluster] = docsOfKind(helmTemplate([...base, ...extra]), "Cluster");
    // Require quoted YAML strings and round-trip punctuation/leading quotes exactly.
    assert.equal(JSON.parse(cluster.match(/^      database: (.+)$/m)[1]), databaseName);
    assert.equal(JSON.parse(cluster.match(/^      owner: (.+)$/m)[1]), ownerName);
    assert.equal(JSON.parse(cluster.match(/^      - name: (.+)$/m)[1]), runtimeName);
    // SQL list entries use JSON-compatible YAML scalars, so escaped SQL identifiers
    // are checked as executed SQL rather than matching their YAML escapes.
    const init = cluster.match(/^      postInitSQL:\n((?:        - .*\n)+)/m)?.[1];
    const app = cluster.match(/^      postInitApplicationSQL:\n((?:        - .*\n)+)/m)?.[1];
    assert.ok(init, "missing fresh-init maintenance ACL SQL");
    assert.ok(app, "missing fresh-init application ACL SQL");
    const statements = section => section.trim().split("\n").map(line => JSON.parse(line.trim().slice(2)));
    const initSQL = statements(init);
    const appSQL = statements(app);
    for (const role of ["cnpg_pooler_pgbouncer", "cnpg_metrics_exporter", "streaming_replica"]) {
      assert.ok(initSQL.includes(`CREATE ROLE ${role} LOGIN PASSWORD NULL;`), `${role} must exist before its grant (CNPG creates it later)`);
    }
    assert.ok(initSQL.includes(`CREATE ROLE ${runtime} NOLOGIN;`), "managed runtime must exist before explicit revokes; CNPG supplies its login/password later");
    const grant = "GRANT CONNECT ON DATABASE postgres, template1 TO cnpg_pooler_pgbouncer, cnpg_metrics_exporter, streaming_replica;";
    const revoke = `REVOKE CONNECT ON DATABASE postgres, template1 FROM PUBLIC, ${runtime};`;
    assert.ok(initSQL.includes(grant));
    assert.ok(initSQL.indexOf(grant) > 3, "create roles before granting CONNECT");
    assert.ok(initSQL.indexOf(revoke) > initSQL.indexOf(grant), "preserve operations before revoking PUBLIC");
    // Pin the complete ordered arrays, not just required statements: an extra
    // later grant must never silently undo these revocations.
    assert.deepEqual(initSQL, [
      "CREATE ROLE cnpg_pooler_pgbouncer LOGIN PASSWORD NULL;",
      "CREATE ROLE cnpg_metrics_exporter LOGIN PASSWORD NULL;",
      "CREATE ROLE streaming_replica LOGIN PASSWORD NULL;",
      `CREATE ROLE ${runtime} NOLOGIN;`,
      "GRANT CONNECT ON DATABASE postgres, template1 TO cnpg_pooler_pgbouncer, cnpg_metrics_exporter, streaming_replica;",
      `REVOKE CONNECT ON DATABASE postgres, template1 FROM PUBLIC, ${runtime};`,
    ]);
    assert.deepEqual(appSQL, [`REVOKE TEMPORARY ON DATABASE ${database} FROM PUBLIC, ${runtime};`]);
    assert.doesNotMatch([...initSQL, ...appSQL].join("\n"), /REVOKE ALL|GRANT TEMP|REVOKE CONNECT ON DATABASE "(?:gateway|custom-db)"/);
  }
  assert.equal(docsOfKind(helmTemplate(profiles["external-db"]), "Cluster").length, 0);
});

// CNPG v1.30.1 api/v1/cluster_types.go:279,1509-1556,1594 defines
// spec.postgresql.synchronous, including the native failoverQuorum boolean.
const requiredSync = { method: "any", number: 1, dataDurability: "required", failoverQuorum: true };
function synchronousArgs(config = requiredSync, extra = []) {
  return [...profiles.cnpg, "--set", "cnpg.cluster.instances=3", "--set-json",
    `cnpg.cluster.synchronous=${JSON.stringify(config)}`, ...extra];
}
function assertHelmRefuses(args, message) {
  const result = spawnSync("helm", ["template", "omg-test", chart, ...args], { encoding: "utf8", timeout: 30_000 });
  assert.notEqual(result.status, 0, `helm accepted invalid configuration: ${args.join(" ")}`);
  assert.match(result.stderr, message);
  assert.doesNotMatch(result.stderr, /nil pointer|wrong type for value/);
}

test("CNPG explicit synchronous replication renders only the native PostgreSQL stanza (#391)", () => {
  for (const config of [requiredSync,
    { method: "first", number: 1, dataDurability: "required", failoverQuorum: false,
      standbyNamesPre: ["remote-a", "remote-b"], standbyNamesPost: ["remote-c"] },
    { method: "any", number: 2, dataDurability: "preferred", failoverQuorum: false },
    { method: "any", number: 2, dataDurability: "required", failoverQuorum: true }]) {
    const [cluster] = docsOfKind(helmTemplate(synchronousArgs(config)), "Cluster");
    const stanza = cluster.match(/^  postgresql:\n    synchronous:\n((?:      .*\n)+)/m)?.[1];
    assert.ok(stanza, "missing spec.postgresql.synchronous");
    if (config === requiredSync) {
      assert.equal(stanza, "      dataDurability: required\n      failoverQuorum: true\n      method: any\n      number: 1\n");
    }
    for (const [field, value] of Object.entries(config)) {
      if (Array.isArray(value)) {
        assert.ok(stanza.includes(`      ${field}:\n${value.map(name => `      - ${name}\n`).join("")}`));
      } else {
        assert.match(stanza, new RegExp(`^      ${field}: ${value}$`, "m"));
      }
    }
    assert.doesNotMatch(cluster, /minSyncReplicas|maxSyncReplicas|alpha\.cnpg\.io/);
    assert.match(cluster, /^    parameters:\n      /m, "existing PostgreSQL parameters must remain");
  }
});

test("CNPG synchronous count validation matches the CNPG 1.30.1 webhook exactly (#391)", () => {
  // internal/webhook/v1/cluster_webhook.go:941-959: number < instances + standbyNamesPre + standbyNamesPost,
  // for EVERY method/dataDurability combination.
  assertHelmRefuses(synchronousArgs({ method: "first", number: 3, dataDurability: "required", failoverQuorum: false }),
    /number must be less than instances plus the external standby names/);
  assertHelmRefuses(synchronousArgs({ method: "any", number: 3, dataDurability: "preferred", failoverQuorum: false }),
    /number must be less than instances plus the external standby names/);
  // Upstream-valid: 3 instances + one external standby name allow number 3 (3 < 4).
  const [cluster] = docsOfKind(helmTemplate(synchronousArgs(
    { method: "any", number: 3, dataDurability: "required", failoverQuorum: false, standbyNamesPost: ["remote-a"] })), "Cluster");
  assert.match(cluster, /^      number: 3$/m);
});

test("CNPG legacy defaults render byte-identically to main (#391)", () => {
  const [defaults] = docsOfKind(helmTemplate(profiles.cnpg), "Cluster");
  assert.match(defaults, /^  imageName: .*\n  minSyncReplicas: 1\n  maxSyncReplicas: 1\n  smartShutdownTimeout:/m);
  assert.doesNotMatch(defaults, /Preserve the legacy|#391/);
});

test("CNPG legacy defaults and explicit legacy values remain unchanged (#391)", () => {
  const [defaults] = docsOfKind(helmTemplate(profiles.cnpg), "Cluster");
  assert.match(defaults, /^  instances: 2$/m);
  assert.match(defaults, /^  minSyncReplicas: 1\n  maxSyncReplicas: 1$/m);
  assert.doesNotMatch(defaults, /^    synchronous:/m);
  for (const n of [0, 2]) {
    const [legacy] = docsOfKind(helmTemplate([...profiles.cnpg, "--set", `cnpg.cluster.minSyncReplicas=${n}`,
      "--set", `cnpg.cluster.maxSyncReplicas=${n}`]), "Cluster");
    assert.match(legacy, new RegExp(`^  minSyncReplicas: ${n}\\n  maxSyncReplicas: ${n}$`, "m"));
    assert.doesNotMatch(legacy, /^    synchronous:/m);
  }
});

test("CNPG refuses synchronous together with either explicit legacy setting, including zero (#391)", () => {
  for (const field of ["minSyncReplicas", "maxSyncReplicas"]) {
    for (const n of [0, 1]) {
      assertHelmRefuses(synchronousArgs(requiredSync, ["--set", `cnpg.cluster.${field}=${n}`]),
        /cnpg\.cluster\.synchronous.*cannot be combined.*minSyncReplicas.*maxSyncReplicas/);
    }
  }
});

test("CNPG upgrade can explicitly clear inherited legacy settings with null (#391)", () => {
  const clear = ["--set", "cnpg.cluster.minSyncReplicas=null", "--set", "cnpg.cluster.maxSyncReplicas=null"];
  const [cluster] = docsOfKind(helmTemplate(synchronousArgs(requiredSync, clear)), "Cluster");
  assert.doesNotMatch(cluster, /minSyncReplicas|maxSyncReplicas/);
  assert.match(cluster, /^    synchronous:/m);
  const [legacy] = docsOfKind(helmTemplate([...profiles.cnpg, ...clear]), "Cluster");
  assert.match(legacy, /^  minSyncReplicas: 1\n  maxSyncReplicas: 1$/m);
});

test("CNPG synchronous schema is strict about fields, enums, counts and list types (#391)", () => {
  const schema = JSON.parse(readFileSync(join(chart, "values.schema.json"), "utf8"));
  const sync = schema.properties.cnpg.properties.cluster.properties.synchronous;
  assert.ok(sync, "synchronous is missing from values.schema.json");
  assert.equal(sync.additionalProperties, false);
  for (const field of Object.keys(requiredSync)) assert.ok(sync.required.includes(field), `${field} must be explicit`);
  const invalid = [{}, "any", false, [],
    ...Object.keys(requiredSync).map(field => Object.fromEntries(Object.entries(requiredSync).filter(([key]) => key !== field))),
    ...[{ method: "quorum" }, { method: 1 }, { number: 0 }, { number: -1 }, { number: 1.5 }, { number: "1" },
      { dataDurability: "best-effort" }, { failoverQuorum: "true" }, { failoverQuorum: 1 },
      { standbyNamesPre: "remote-a" }, { standbyNamesPost: [1] }, { standbyNamesPre: [""] },
      { unexpectedField: true }].map(patch => ({ ...requiredSync, ...patch }))];
  for (const config of invalid) assertHelmRefuses(synchronousArgs(config), /synchronous/);
});

test("CNPG required quorum count must be below the instance count without external names (#391)", () => {
  for (const [instances, number] of [[1, 1], [2, 2], [3, 3], [3, 4]]) {
    assertHelmRefuses(synchronousArgs({ ...requiredSync, number }, ["--set", `cnpg.cluster.instances=${instances}`]),
      /cnpg\.cluster\.synchronous\.number must be less than instances plus the external standby names/);
  }
  // A two-instance required policy is valid but blocks writes after promotion
  // until a standby returns; do not forbid the operator's explicit trade-off.
  helmTemplate(synchronousArgs(requiredSync, ["--set", "cnpg.cluster.instances=2"]));
});

test("CNPG rejects upstream-invalid external standby combinations (#391)", () => {
  for (const field of ["standbyNamesPre", "standbyNamesPost"]) {
    assertHelmRefuses(synchronousArgs({ ...requiredSync, dataDurability: "preferred", [field]: ["remote-a"] }),
      /preferred.*standbyNamesPre.*standbyNamesPost/);
    assertHelmRefuses(synchronousArgs({ ...requiredSync, [field]: ["remote-a"] }),
      /failoverQuorum.*number.*standbyNamesPre.*standbyNamesPost/);
  }
  helmTemplate(synchronousArgs({ ...requiredSync, number: 2, standbyNamesPre: ["remote-a"] }));
});

test("CNPG primary shuts down quickly so failover is not held up by pooled connections", () => {
  const [cluster] = docsOfKind(helmTemplate(["-f", join(chart, "ci/cnpg-values.yaml")]), "Cluster");
  // CNPG's default smart shutdown waits 180 s for clients; pooled and LISTEN sessions never leave.
  assert.match(cluster, /^  smartShutdownTimeout: 15$/m);
  const [tuned] = docsOfKind(helmTemplate(["-f", join(chart, "ci/cnpg-values.yaml"), "--set", "cnpg.cluster.smartShutdownTimeout=40"]), "Cluster");
  assert.match(tuned, /^  smartShutdownTimeout: 40$/m);
});

test("CNPG backups render the barmanObjectStore map as given, and the chart names no nonexistent settings", () => {
  const [cluster] = docsOfKind(helmTemplate(["-f", join(chart, "ci/cnpg-values.yaml"), "--set", "cnpg.cluster.backup.enabled=true",
    "--set", "cnpg.cluster.backup.barmanObjectStore.destinationPath=s3://bucket/omg"]), "Cluster");
  assert.match(cluster, /barmanObjectStore:\s+destinationPath: s3:\/\/bucket\/omg/);
  assert.doesNotMatch(cluster, /plugins:/, "default method is barmanObjectStore, not the plugin");
  const rendered = helmTemplate(["-f", join(chart, "ci/cnpg-values.yaml"), "--set", "cnpg.cluster.backup.enabled=true",
    "--set", "cnpg.cluster.backup.barmanObjectStore.destinationPath=s3://bucket/omg"]);
  assert.doesNotMatch(rendered, /GATEWAY_DRAIN_SECONDS/);
  assert.equal(docsOfKind(rendered, "ObjectStore").length, 0, "barmanObjectStore mode renders no plugin ObjectStore");
  const [scheduled] = docsOfKind(rendered, "ScheduledBackup");
  assert.doesNotMatch(scheduled, /method: plugin|pluginConfiguration/, "default mode's ScheduledBackup is unchanged");
  assert.match(scheduled, /backupOwnerReference: self/);
});

function pluginBackupArgs(extra = []) {
  return ["-f", join(chart, "ci/cnpg-values.yaml"),
    "--set", "cnpg.cluster.backup.enabled=true",
    "--set", "cnpg.cluster.backup.method=plugin",
    "--set", "cnpg.cluster.backup.plugin.objectStore.destinationPath=s3://omg-backups/omg",
    "--set", "cnpg.cluster.backup.plugin.objectStore.endpointURL=http://rustfs-svc.object-storage.svc.cluster.local:9000",
    "--set", "cnpg.cluster.backup.plugin.objectStore.retentionPolicy=14d",
    "--set-json", 'cnpg.cluster.backup.plugin.objectStore.s3Credentials.accessKeyId={"name":"omg-backup-s3","key":"ACCESS_KEY_ID"}',
    "--set-json", 'cnpg.cluster.backup.plugin.objectStore.s3Credentials.secretAccessKey={"name":"omg-backup-s3","key":"ACCESS_SECRET_KEY"}',
    "--set-json", 'cnpg.cluster.backup.plugin.objectStore.wal={"compression":"gzip","maxParallel":2}',
    "--set-json", 'cnpg.cluster.backup.plugin.objectStore.data={"compression":"gzip","jobs":2}',
    "--set-json", 'cnpg.cluster.backup.plugin.objectStore.instanceSidecarConfiguration={"resources":{"requests":{"cpu":"10m","memory":"64Mi"},"limits":{"memory":"256Mi"}}}',
    ...extra];
}

test("CNPG backups in plugin mode render an ObjectStore, Cluster plugins block and ScheduledBackup method: plugin (#261)", () => {
  const rendered = helmTemplate(pluginBackupArgs());

  const [store] = docsOfKind(rendered, "ObjectStore");
  assert.ok(store, "no ObjectStore rendered in plugin mode");
  assert.match(store, /^apiVersion: barmancloud\.cnpg\.io\/v1$/m);
  assert.match(store, /name: omg-test[\w-]*-db-backup-store$/m);
  assert.match(store, /retentionPolicy: "14d"/);
  assert.match(store, /destinationPath: s3:\/\/omg-backups\/omg/);
  assert.match(store, /endpointURL: http:\/\/rustfs-svc\.object-storage\.svc\.cluster\.local:9000/);
  assert.match(store, /accessKeyId:\s+name: "omg-backup-s3"\s+key: "ACCESS_KEY_ID"/);
  assert.match(store, /secretAccessKey:\s+name: "omg-backup-s3"\s+key: "ACCESS_SECRET_KEY"/);
  assert.match(store, /wal:\s+compression: gzip\s+maxParallel: 2/);
  assert.match(store, /data:\s+compression: gzip\s+jobs: 2/);
  assert.match(store, /instanceSidecarConfiguration:\s+resources:/);
  assert.doesNotMatch(store, /ACCESS_KEY_ID_VALUE|AKIA|secretAccessKey:\s*\n\s*-/, "no literal credential value, only secret refs");

  const [cluster] = docsOfKind(rendered, "Cluster");
  assert.match(cluster, /plugins:\s+- name: barman-cloud\.cloudnative-pg\.io\s+isWALArchiver: true\s+parameters:\s+barmanObjectName: omg-test[\w-]*-db-backup-store/);
  assert.doesNotMatch(cluster, /^\s+backup:\s*$/m, "plugin mode renders no in-tree backup: block");

  const [scheduled] = docsOfKind(rendered, "ScheduledBackup");
  assert.match(scheduled, /backupOwnerReference: self/);
  assert.match(scheduled, /method: plugin/);
  assert.match(scheduled, /pluginConfiguration:\s+name: barman-cloud\.cloudnative-pg\.io/);
  assert.match(scheduled, /schedule: "0 0 3 \* \* \*"/);
});

test("CNPG backup plugin mode refuses inline S3 credential strings; only secret refs validate (#261)", () => {
  const inline = spawnSync("helm", ["template", "omg-test", chart,
    ...pluginBackupArgs(["--set", "cnpg.cluster.backup.plugin.objectStore.s3Credentials.accessKeyId=AKIAEXAMPLE"])],
    { encoding: "utf8", timeout: 30_000 });
  assert.notEqual(inline.status, 0, "an inline accessKeyId string must be refused by the schema");
  assert.match(inline.stderr, /accessKeyId|s3Credentials|values don't meet the specifications/i);
});

test("CNPG backup plugin mode without S3 credentials fails with the required-value message, not a template panic (#261)", () => {
  const missing = spawnSync("helm", ["template", "omg-test", chart, "-f", join(chart, "ci/cnpg-values.yaml"),
    "--set", "cnpg.cluster.backup.enabled=true", "--set", "cnpg.cluster.backup.method=plugin",
    "--set", "cnpg.cluster.backup.plugin.objectStore.destinationPath=s3://omg-backups/omg"],
    { encoding: "utf8", timeout: 30_000 });
  assert.notEqual(missing.status, 0, "missing credentials must be refused");
  assert.doesNotMatch(missing.stderr, /nil pointer/, "must not be a raw template panic");
  assert.match(missing.stderr, /s3Credentials\.accessKeyId\.name is required when cnpg\.cluster\.backup\.method is "plugin"/);
});

test("cnpg.cluster.backup.method is validated against its enum (#261)", () => {
  const invalid = spawnSync("helm", ["template", "omg-test", chart, "-f", join(chart, "ci/cnpg-values.yaml"),
    "--set", "cnpg.cluster.backup.enabled=true", "--set", "cnpg.cluster.backup.method=rsync"],
    { encoding: "utf8", timeout: 30_000 });
  assert.notEqual(invalid.status, 0, "an unknown backup method must be refused");
  assert.match(invalid.stderr, /method|values don't meet the specifications/i);
});

test("the default image tag is the release this chart belongs to (v + appVersion)", () => {
  const appVersion = readFileSync(join(chart, "Chart.yaml"), "utf8").match(/^appVersion: "([^"]+)"$/m)[1];
  const tag = readFileSync(join(chart, "values.yaml"), "utf8").match(/^  tag: (\S+)$/m)[1];
  assert.equal(tag, `v${appVersion}`);
});

test("default values fail fast with a clear message instead of rendering an unconfigured database", () => {
  const result = spawnSync("helm", ["template", "omg-test", chart], { encoding: "utf8", timeout: 30_000 });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /secrets\.database\.runtime\.existingSecret is required/);
});

test("gateway Deployment never runs as root and has a read-only root filesystem", () => {
  const rendered = helmTemplate(["-f", join(chart, "ci/external-db-values.yaml")]);
  const [deployment] = docsOfKind(rendered, "Deployment").filter((d) => /app.kubernetes.io\/component: migrate/.test(d) === false);
  assert.match(deployment, /runAsNonRoot: true/);
  assert.match(deployment, /runAsUser: 10001/);
  assert.match(deployment, /readOnlyRootFilesystem: true/);
  assert.match(deployment, /drop:\s*\n?\s*-\s*ALL|drop: \[ALL\]/);
  assert.doesNotMatch(deployment, /allowPrivilegeEscalation: true/);
  assert.doesNotMatch(deployment, /automountServiceAccountToken: true/);
});

// The longest a stopping gateway pod may need, from the rendered chart and the
// gateway's own bounds (docs/kubernetes.md "Pod shutdown and rolling restarts").
function shutdownBudget(rendered) {
  const source = (path) => readFileSync(join(root, "apps/gateway/src", path), "utf8");
  const number = (text, pattern, what) => {
    const match = text.match(pattern);
    assert.ok(match, `${what} not found`);
    return Number(match[1]);
  };
  const deployments = docsOfKind(rendered, "Deployment").filter((d) => /^\s+app\.kubernetes\.io\/component: gateway$/m.test(d));
  assert.equal(deployments.length, 1, "one gateway Deployment");
  const [deployment] = deployments;
  const grace = number(deployment, /^\s+terminationGracePeriodSeconds: (\d+)$/m, "grace period");
  const preStop = number(deployment, /^\s+lifecycle:\n\s+preStop:\n(?:\s+#[^\n]*\n)*\s+sleep:\n\s+seconds: (\d+)$/m, "preStop sleep");
  // The container's own env entry (the last one) overrides the ConfigMap.
  const configMaps = docsOfKind(rendered, "ConfigMap").join("\n");
  const setting = (key, fallback) => {
    const own = [...deployment.matchAll(new RegExp(`-\\s+name: ${key}\\n\\s+value(From)?: "?(\\d*)"?$`, "gm"))].at(-1);
    if (own) {
      assert.ok(!own[1], `${key} comes from a reference the chart cannot read`);
      return Number(own[2]);
    }
    const mapped = configMaps.match(new RegExp(`^  "?${key}"?: "?(\\d+)"?$`, "m"));
    return mapped ? Number(mapped[1]) : fallback;
  };
  const drain = setting("GATEWAY_SHUTDOWN_DRAIN_SECONDS",
    number(source("drain.rs"), /"GATEWAY_SHUTDOWN_DRAIN_SECONDS"\)\s*\.unwrap_or_else\(\|_\| "(\d+)"/, "drain default"));
  const request = setting("GATEWAY_REQUEST_TIMEOUT_SECONDS",
    number(source("config.rs"), /"GATEWAY_REQUEST_TIMEOUT_SECONDS"\)\s*\.unwrap_or_else\(\|_\| "(\d+)"/, "request timeout default"));
  // A request's settlement may run past its upstream deadline.
  const settlement = number(source("inference/mod.rs"), /const SETTLEMENT_DEADLINE: Duration = Duration::from_secs\((\d+)\);/, "settlement deadline");
  // Traces, metrics and operational logs drain at the same time: the longest counts.
  const exporters = Math.max(...["telemetry.rs", "metrics_export.rs", "ops_log.rs"].map((file) =>
    number(source(file), /^const DRAIN: Duration = Duration::from_secs\((\d+)\);/m, `${file} drain`)));
  // The work leases are released one after another.
  const leases = number(source("leases.rs"), /pub const ALL: \[Self; (\d+)\]/, "lease count");
  const release = number(source("leases.rs"), /const RELEASE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs\((\d+)\);/, "lease release");
  return { grace, budget: preStop + drain + request + settlement + exporters + leases * release };
}

test("the default grace period covers a stopping pod's longest documented shutdown, with a margin", () => {
  for (const [name, args] of Object.entries(profiles)) {
    const { grace, budget } = shutdownBudget(helmTemplate(args));
    assert.ok(budget + 10 <= grace, `${name}: a stopping pod may need ${budget} s; the grace period is ${grace} s`);
  }
  // The sum follows what the container really gets: a longer timeout set
  // through extraEnv no longer fits the default grace period.
  const longer = shutdownBudget(helmTemplate([...profiles["external-db"],
    "--set", "gateway.extraEnv[0].name=GATEWAY_REQUEST_TIMEOUT_SECONDS", "--set-string", "gateway.extraEnv[0].value=200"]));
  assert.ok(longer.budget + 10 > longer.grace, `${longer.budget} s`);
  const drained = shutdownBudget(helmTemplate([...profiles["external-db"], "--set-string", "gateway.env.GATEWAY_SHUTDOWN_DRAIN_SECONDS=30"]));
  assert.equal(drained.budget - shutdownBudget(helmTemplate(profiles["external-db"])).budget, 25);
});

test("gateway probes are httpGet, never exec (distroless has no shell)", () => {
  const rendered = helmTemplate(["-f", join(chart, "ci/external-db-values.yaml")]);
  const [deployment] = docsOfKind(rendered, "Deployment");
  for (const probe of ["startupProbe", "livenessProbe", "readinessProbe"]) {
    const section = deployment.slice(deployment.indexOf(`${probe}:`));
    assert.match(section.slice(0, 200), /httpGet:/, `${probe} should be httpGet`);
  }
  assert.doesNotMatch(deployment, /exec:\s*\n\s*command:/);
});

test("liveness is asked on the metrics listener, readiness on the public port (#947)", () => {
  // At GATEWAY_MAX_CONNECTIONS the public listener answers 503 to new
  // connections; liveness asked there would restart a pod that is only
  // full. The metrics listener has its own cap, which public traffic
  // never reaches.
  const rendered = helmTemplate(["-f", join(chart, "ci/external-db-values.yaml")]);
  const [deployment] = docsOfKind(rendered, "Deployment");
  const probe = (name) => deployment.slice(deployment.indexOf(`${name}:`)).slice(0, 200);
  assert.match(probe("livenessProbe"), /path: \/health\/live\s+port: metrics/);
  assert.match(probe("readinessProbe"), /path: \/health\/ready\s+port: http/);
  assert.match(deployment, /- name: metrics\s+containerPort: 9464/);
  const [config] = docsOfKind(rendered, "ConfigMap");
  assert.match(config, /"GATEWAY_METRICS_ADDR": "0\.0\.0\.0:9464"/, "the listener liveness asks is configured");
  // A metrics listener the kubelet cannot reach on 9464 would fail every
  // liveness probe: refused at render time, not found by restarts.
  const base = ["-f", join(chart, "ci/external-db-values.yaml")];
  for (const address of ["", "127.0.0.1:9464", "0.0.0.0:9100"]) {
    assertHelmRefuses([...base, "--set-string", `gateway.env.GATEWAY_METRICS_ADDR=${address}`],
      /GATEWAY_METRICS_ADDR must listen on every address at port 9464/);
  }
  // Pointing liveness back at the public port needs no metrics listener.
  const [publicLiveness] = docsOfKind(helmTemplate([...base, "--set-string", "gateway.env.GATEWAY_METRICS_ADDR=",
    "--set", "gateway.probes.liveness.httpGet.port=http"]), "Deployment");
  assert.match(publicLiveness.slice(publicLiveness.indexOf("livenessProbe:")).slice(0, 200), /port: http/);
});

test("migration Job is absent unless migrations.run=true, and never shares the runtime Secret", () => {
  const withoutMigrate = helmTemplate(["-f", join(chart, "ci/external-db-values.yaml")]);
  assert.equal(docsOfKind(withoutMigrate, "Job").length, 0, "no Job without migrations.run");

  const withMigrate = helmTemplate(["-f", join(chart, "ci/external-db-values.yaml"), "--set", "migrations.run=true"]);
  const jobs = docsOfKind(withMigrate, "Job");
  assert.equal(jobs.length, 1);
  assert.match(jobs[0], /gateway-migrator-db/, "migration Job must use the migrator Secret");
  assert.doesNotMatch(jobs[0], /gateway-runtime-db/, "migration Job must never reference the runtime Secret");
});

test("first install is one step: a plain migration Job waits for the database, gateway pods wait for the schema", () => {
  const values = ["-f", join(chart, "ci/cnpg-values.yaml"), "--set", "migrations.run=true"];
  const [install] = docsOfKind(helmTemplate(values), "Job");
  // Not a pre-install hook: it must run after the chart's CNPG Cluster exists.
  assert.doesNotMatch(install, /helm\.sh\/hook/);
  assert.match(install, /args: \["wait-for-database"\][\s\S]*args: \["migrate"\][\s\S]*args: \["grants", "apply"\]/);

  const [upgrade] = docsOfKind(helmTemplate([...values, "--is-upgrade"]), "Job");
  assert.match(upgrade, /helm\.sh\/hook: pre-upgrade\n/);

  const [deployment] = docsOfKind(helmTemplate(values), "Deployment");
  const init = deployment.slice(deployment.indexOf("initContainers:"), deployment.indexOf("containers:\n        - name: gateway"));
  assert.match(init, /args: \["wait-for-database", "--schema"\]/, "gateway pods wait instead of crash-looping");
  assert.match(init, /OMG_DB_RUNTIME/);
  assert.doesNotMatch(init, /MIGRATOR/, "the migrator credential stays in the Job");
});

test("no secret value is ever written as a literal into rendered YAML (CNPG profile)", () => {
  const rendered = helmTemplate(["-f", join(chart, "ci/cnpg-values.yaml"), "--set", "migrations.run=true"]);
  // Only secretKeyRef/valueFrom and Kubernetes' own $(VAR) substitution may
  // appear; a literal password would show up as a bare high-entropy value
  // next to `password:` or inside a postgres:// URL with real credentials.
  assert.doesNotMatch(rendered, /postgres:\/\/(?!\$\()/, "a postgres:// URL must build from $(VAR), never a literal credential");
  assert.match(rendered, /secretKeyRef:/);
});

test("NetworkPolicy default-denies and scopes ingress to the configured namespace", () => {
  const rendered = helmTemplate(["-f", join(chart, "ci/cnpg-values.yaml")]);
  const policies = docsOfKind(rendered, "NetworkPolicy");
  assert.ok(policies.some((p) => /policyTypes:\s*\[Ingress, Egress\]/.test(p)), "expected a default-deny policy");
  assert.ok(policies.some((p) => /kubernetes\.io\/metadata\.name: traefik/.test(p)));
});

test("CNPG Cluster uses synchronous replication and the local-ssd StorageClass", () => {
  const rendered = helmTemplate(["-f", join(chart, "ci/cnpg-values.yaml")]);
  const [cluster] = docsOfKind(rendered, "Cluster");
  assert.match(cluster, /minSyncReplicas: 1/);
  assert.match(cluster, /storageClass: local-ssd/);
  assert.match(cluster, /podAntiAffinityType: required/);
});

test("CNPG Pooler runs transaction mode with prepared statements enabled", () => {
  const rendered = helmTemplate(["-f", join(chart, "ci/cnpg-values.yaml")]);
  const [pooler] = docsOfKind(rendered, "Pooler");
  assert.match(pooler, /poolMode: transaction/);
  assert.match(pooler, /max_prepared_statements: "200"/);
});

// #836: the PgBouncer image is the chart's digest-pinned value, never the
// operator's default; and the operator's bootstrap-controller init container
// carries the Pooler's resources, so a Pooler pod's effective limits are
// cnpg.pooler.resources (not a namespace's LimitRange defaults).
test("CNPG Pooler pins its image and sizes its init container like the pooler", () => {
  const values = readFileSync(join(chart, "values.yaml"), "utf8");
  const image = /^    image: (ghcr\.io\/cloudnative-pg\/pgbouncer:1\.\d+\.\d+@sha256:[0-9a-f]{64})$/m.exec(values)?.[1];
  assert.ok(image, "cnpg.pooler.image is a digest-pinned PgBouncer");
  for (const extra of [[], ["--set", "cnpg.pooler.resources.limits.cpu=250m", "--set", "cnpg.pooler.resources.requests.cpu=50m"]]) {
    const rendered = helmTemplate(["-f", join(chart, "ci/cnpg-values.yaml"), ...extra]);
    const [pooler] = docsOfKind(rendered, "Pooler");
    const spec = /^    spec:\n((?:      .*\n)+)/m.exec(`${pooler}\n`)?.[1] ?? "";
    const init = /^      initContainers:\n        - name: bootstrap-controller\n          resources:\n((?:            .*\n)+)/m.exec(spec)?.[1];
    const main = /^        - name: pgbouncer\n          image: "(.+)"\n          resources:\n((?:            .*\n)+)/m.exec(spec);
    assert.ok(init && main, spec);
    assert.equal(main[1], image);
    assert.equal(init, main[2], "the init container's resources are the pooler's");
    assert.match(init, extra.length ? /cpu: 250m/ : /cpu: 500m/);
  }
  assertHelmRefuses(["-f", join(chart, "ci/cnpg-values.yaml"), "--set", "cnpg.pooler.image="], /cnpg\.pooler\.image is required/);
  for (const unpinned of ["ghcr.io/cloudnative-pg/pgbouncer:1.25.2", "pgbouncer:latest", `pgbouncer@sha256:${"a".repeat(63)}`, `pgbouncer@sha256:${"A".repeat(64)}`]) {
    assertHelmRefuses(["-f", join(chart, "ci/cnpg-values.yaml"), "--set", `cnpg.pooler.image=${unpinned}`], /cnpg\.pooler\.image must be pinned by digest/);
  }
  // The Pooler disabled: nothing is required of the value.
  assert.doesNotMatch(helmTemplate(["-f", join(chart, "ci/cnpg-values.yaml"), "--set", "cnpg.pooler.enabled=false", "--set", "cnpg.pooler.image=pgbouncer:latest"]), /kind: Pooler/);
});

test("migration Job applies runtime grants with the gateway image itself, from no copied SQL", () => {
  const rendered = helmTemplate(["-f", join(chart, "ci/external-db-values.yaml"), "--set", "migrations.run=true"]);
  const [job] = docsOfKind(rendered, "Job");
  const images = [...job.matchAll(/^\s+image: (.+)$/gm)].map((m) => m[1]);
  assert.ok(images.length >= 2, "migrate and grants steps");
  assert.equal(new Set(images).size, 1, `one image for every step, got ${images.join(", ")}`);
  const version = JSON.parse(readFileSync(join(root, "package.json"), "utf8")).version;
  assert.equal(images[0], `ghcr.io/bitop-dev/open-model-gateway:v${version}`);
  assert.match(job, /args: \["grants", "apply"\]/);
  assert.doesNotMatch(job, /psql|configMap/);
  assert.equal(docsOf(rendered).filter((d) => /runtime-grants/.test(d) && /^kind: ConfigMap$/m.test(d)).length, 0);
  assert.equal(existsSync(join(chart, "files/runtime-grants.sql")), false, "the chart must not carry a copy of runtime-grants.sql");
});

test("sign-in abuse controls (#78) reach the gateway only when set", () => {
  const base = ["-f", join(chart, "ci/cnpg-values.yaml")];
  const unset = helmTemplate(base);
  assert.doesNotMatch(unset, /GATEWAY_TRUSTED_PROXIES|GATEWAY_LOGIN_RATE_PER_MINUTE/);
  const set = helmTemplate([...base, "--set-json", 'gateway.trustedProxies=["10.42.0.0/16","fd00::/8"]', "--set", "gateway.loginRatePerMinute=120"]);
  assert.match(set, /GATEWAY_TRUSTED_PROXIES: "10\.42\.0\.0\/16,fd00::\/8"/);
  assert.match(set, /GATEWAY_LOGIN_RATE_PER_MINUTE: "120"/);
});

test("session lifetime and idle timeout (#80) reach the gateway only when set", () => {
  const base = ["-f", join(chart, "ci/cnpg-values.yaml")];
  assert.doesNotMatch(helmTemplate(base), /GATEWAY_SESSION_(LIFETIME|IDLE_TIMEOUT)/);
  const set = helmTemplate([...base, "--set", "gateway.sessionLifetime=8h", "--set", "gateway.sessionIdleTimeout=off"]);
  assert.match(set, /GATEWAY_SESSION_LIFETIME: "8h"/);
  assert.match(set, /GATEWAY_SESSION_IDLE_TIMEOUT: "off"/);
});

test("SMTP relay host allowlist (#168) reaches the gateway only when set", () => {
  const base = ["-f", join(chart, "ci/cnpg-values.yaml")];
  assert.doesNotMatch(helmTemplate(base), /GATEWAY_SMTP_HOST_ALLOWLIST/);
  const set = helmTemplate([...base, "--set-json", 'gateway.smtpHostAllowlist=["smtp.example.org","127.0.0.1"]']);
  assert.match(set, /GATEWAY_SMTP_HOST_ALLOWLIST: "smtp\.example\.org,127\.0\.0\.1"/);
});

test("HTTPS egress restricts 443 with ipBlock by default, narrows per family, and never leaves IPv6 open (#169, #971)", () => {
  const base = ["-f", join(chart, "ci/cnpg-values.yaml")];
  const egress = args => docsOfKind(helmTemplate([...base, ...args]), "NetworkPolicy").find(p => /name: omg-test-open-model-gateway-egress$/m.test(p));
  const defaults = egress([]);
  assert.match(defaults, /port: 443/);
  // Default 443 egress must never omit `to:` (which would open cluster-internal pods and the Kubernetes API).
  assert.match(
    defaults,
    /cidr: "0\.0\.0\.0\/0"\n\s+except:\n[\s\S]*- "0\.0\.0\.0\/8"[\s\S]*- "10\.0\.0\.0\/8"[\s\S]*- "100\.64\.0\.0\/10"[\s\S]*- "127\.0\.0\.0\/8"[\s\S]*- "169\.254\.0\.0\/16"[\s\S]*- "172\.16\.0\.0\/12"[\s\S]*- "192\.168\.0\.0\/16"[\s\S]*- "198\.18\.0\.0\/15"[\s\S]*- "224\.0\.0\.0\/4"[\s\S]*- "240\.0\.0\.0\/4"/,
  );
  // Default IPv6 restricts to global unicast 2000::/3 minus non-public/translation ranges.
  assert.match(
    defaults,
    /cidr: "2000::\/3"\n\s+except:\n[\s\S]*- "2001::\/32"[\s\S]*- "2001:2::\/48"[\s\S]*- "2001:db8::\/32"[\s\S]*- "2002::\/16"[\s\S]*- "3fff::\/20"/,
  );
  assert.doesNotMatch(defaults, /cidr: "::\/0"/, "default IPv6 rule uses 2000::/3 instead of ::/0");
  const narrowed = egress(["--set-json", 'networkPolicy.egress.httpsCidrs=["203.0.113.0/24","2001:db8::/32"]']);
  assert.match(narrowed, /cidr: "203\.0\.113\.0\/24"/);
  assert.match(narrowed, /cidr: "2001:db8::\/32"/);
  assert.doesNotMatch(narrowed, /except:|0\.0\.0\.0\/0|::\/0|2000::\/3/);
  // Anywhere except the private ranges, per address family, always merging mandatory non-routable exclusions.
  const publicOnly = egress(["--set-json", 'networkPolicy.egress.httpsExceptCidrs=["10.0.0.0/8","192.168.0.0/16","fc00::/7"]']);
  assert.match(
    publicOnly,
    /cidr: "0\.0\.0\.0\/0"\n\s+except:\n\s+- "10\.0\.0\.0\/8"\n\s+- "192\.168\.0\.0\/16"\n\s+- "169\.254\.0\.0\/16"\n\s+- "127\.0\.0\.0\/8"\n\s+- "0\.0\.0\.0\/8"/,
  );
  assert.match(
    publicOnly,
    /cidr: "::\/0"\n\s+except:\n\s+- "fc00::\/7"\n\s+- "fe80::\/10"\n\s+- "::1\/128"\n\s+- "::\/128"\n\s+- "::ffff:0:0\/96"\n\s+- "64:ff9b::\/96"\n\s+- "fd00:ec2::\/32"/,
  );
  // IPv4-only exceptions must not open IPv6 ::/0; IPv6-only must not open IPv4 0.0.0.0/0.
  const ipv4Only = egress(["--set-json", 'networkPolicy.egress.httpsExceptCidrs=["10.0.0.0/8","192.168.0.0/16"]']);
  assert.match(ipv4Only, /cidr: "0\.0\.0\.0\/0"\n\s+except:\n\s+- "10\.0\.0\.0\/8"\n\s+- "192\.168\.0\.0\/16"\n\s+- "169\.254\.0\.0\/16"\n\s+- "127\.0\.0\.0\/8"\n\s+- "0\.0\.0\.0\/8"/);
  assert.doesNotMatch(ipv4Only, /cidr: "::\/0"|cidr: "2000::\/3"/);
  const ipv6Only = egress(["--set-json", 'networkPolicy.egress.httpsExceptCidrs=["fc00::/7"]']);
  assert.match(ipv6Only, /cidr: "::\/0"\n\s+except:\n\s+- "fc00::\/7"\n\s+- "fe80::\/10"\n\s+- "::1\/128"\n\s+- "::\/128"\n\s+- "::ffff:0:0\/96"\n\s+- "64:ff9b::\/96"\n\s+- "fd00:ec2::\/32"/);
  assert.doesNotMatch(ipv6Only, /cidr: "0\.0\.0\.0\/0"/);
  // Duplicate mandatory exclusions in user input are deduplicated cleanly.
  const deduped = egress(["--set-json", 'networkPolicy.egress.httpsExceptCidrs=["169.254.0.0/16","10.0.0.0/8"]']);
  assert.equal(deduped.match(/"169\.254\.0\.0\/16"/g)?.length, 1);
  // Both together could put an exception outside its CIDR, which the API server rejects.
  assert.throws(() => egress(["--set-json", 'networkPolicy.egress.httpsCidrs=["10.0.0.0/8"]', "--set-json", 'networkPolicy.egress.httpsExceptCidrs=["169.254.169.254/32"]']), /applies only when httpsCidrs is empty/);
  for (const doc of [defaults, narrowed, publicOnly, ipv4Only, ipv6Only]) assert.doesNotMatch(doc, /port: 587/, "SMTP is opened only through extraEgress");
});

test("trace export settings (#98 PR 3) reach the gateway container only, never the migrate Job", () => {
  const base = ["-f", join(chart, "ci/external-db-values.yaml")];
  const unset = helmTemplate(base);
  assert.doesNotMatch(unset, /GATEWAY_TRACES_/);

  const set = helmTemplate([
    ...base,
    "--set", "migrations.run=true",
    "--set", "gateway.env.GATEWAY_TRACES_OTLP_URL=https://collector.observability.svc.cluster.local:4318/v1/traces",
    "--set", "gateway.env.GATEWAY_TRACES_SAMPLE_RATIO=0.05",
    "--set", "gateway.env.GATEWAY_TRACES_OTLP_HEADERS_ENV=GATEWAY_TRACES_HEADERS",
  ]);
  const [configMap] = docsOfKind(set, "ConfigMap");
  assert.match(configMap, /"GATEWAY_TRACES_OTLP_URL": "https:\/\/collector\.observability\.svc\.cluster\.local:4318\/v1\/traces"/);
  assert.match(configMap, /"GATEWAY_TRACES_SAMPLE_RATIO": "0\.05"/);
  assert.match(configMap, /"GATEWAY_TRACES_OTLP_HEADERS_ENV": "GATEWAY_TRACES_HEADERS"/);

  const [deployment] = docsOfKind(set, "Deployment").filter((d) => /component: migrate/.test(d) === false);
  assert.match(deployment, /configMapRef:\s+name: omg-test[\w-]*/, "the gateway container must read the ConfigMap via envFrom");

  // The migrate Job never uses envFrom/configMapRef at all (AGENTS.md: the
  // migrator Secret is separate and the Job never shares the gateway's
  // non-secret ConfigMap), so a trace setting placed in gateway.env can
  // never reach it - the one existing jobs/cronjob template in this chart.
  const [job] = docsOfKind(set, "Job");
  assert.ok(job, "no migrate Job rendered");
  assert.doesNotMatch(job, /GATEWAY_TRACES_/, "trace settings must never leak into the migrate Job");
  assert.doesNotMatch(job, /configMapRef/, "the migrate Job must never read the shared ConfigMap");
});

test("the actual secret header value for GATEWAY_TRACES_OTLP_HEADERS_ENV reaches the gateway only through extraEnvFrom, never the ConfigMap", () => {
  const base = ["-f", join(chart, "ci/external-db-values.yaml")];
  const rendered = helmTemplate([
    ...base,
    "--set", "gateway.env.GATEWAY_TRACES_OTLP_HEADERS_ENV=GATEWAY_TRACES_HEADERS",
    "--set-json", 'gateway.extraEnvFrom=[{"secretRef":{"name":"omg-trace-headers"}}]',
  ]);
  const [configMap] = docsOfKind(rendered, "ConfigMap");
  // The ConfigMap may name the variable (GATEWAY_TRACES_OTLP_HEADERS_ENV's
  // value), but must never define GATEWAY_TRACES_HEADERS itself as a key:
  // that would mean the chart put the secret-bearing value in the shared,
  // unencrypted ConfigMap instead of a Secret.
  assert.doesNotMatch(configMap, /^\s*"?GATEWAY_TRACES_HEADERS"?:/m, "the header value's own variable must never become a ConfigMap key");
  assert.match(configMap, /"GATEWAY_TRACES_OTLP_HEADERS_ENV": "GATEWAY_TRACES_HEADERS"/, "the ConfigMap may still name which variable carries the secret");
  const [deployment] = docsOfKind(rendered, "Deployment");
  assert.match(deployment, /secretRef:\s+name: omg-trace-headers/);
});

test("values.yaml documents the trace exporter settings and a 4318 collector egress example (#98 PR 3)", () => {
  const raw = readFileSync(join(chart, "values.yaml"), "utf8");
  assert.match(raw, /GATEWAY_TRACES_OTLP_URL/, "values.yaml must document the trace endpoint setting");
  assert.match(raw, /GATEWAY_TRACES_SAMPLE_RATIO/, "values.yaml must document the sample ratio setting");
  assert.match(raw, /GATEWAY_TRACES_OTLP_HEADERS_ENV/, "values.yaml must document the headers-variable-name setting");
  assert.match(raw, /extraEnvFrom/, "values.yaml must point the headers value at extraEnvFrom/a Secret");
  assert.match(raw, /4318/, "values.yaml must document the OTLP collector's port for extraEgress");
});

test("an extraEgress rule for the OTLP collector port renders in the egress NetworkPolicy", () => {
  const base = ["-f", join(chart, "ci/cnpg-values.yaml")];
  const rendered = helmTemplate([
    ...base,
    "--set-json", 'networkPolicy.egress.extraEgress=[{"to":[{"ipBlock":{"cidr":"10.50.0.10/32"}}],"ports":[{"protocol":"TCP","port":4318}]}]',
  ]);
  const policies = docsOfKind(rendered, "NetworkPolicy");
  const egress = policies.find((p) => /name: omg-test[\w-]*-egress$/m.test(p));
  assert.match(egress, /cidr: 10\.50\.0\.10\/32/);
  assert.match(egress, /port: 4318/);
});

// scripts/spark-env.py installs the chart with deploy/spark/values.yaml (#599). Chart drift that
// would break that path (a renamed value, a changed role Secret key, a new migrate step) fails here.
test("the Spark test platform's values render the database and migrate Job it relies on (#599)", () => {
  const rendered = helmTemplate(["-n", "coder-03-omg-x", "-f", join(root, "deploy/spark/values.yaml"), "--set", "image.repository=ghcr.io/bitop-dev/open-model-gateway", "--set", `image.digest=sha256:${"a".repeat(64)}`]);
  const [gateway] = docsOfKind(rendered, "Deployment");
  assert.match(gateway, /^  replicas: 0$/m, "the chart's gateway stays off; deploy/spark/demo.yaml runs the loopback demo gateway");
  const [cluster] = docsOfKind(rendered, "Cluster");
  assert.match(cluster, /^  name: omg-db$/m);
  assert.match(cluster, /^  instances: 1$/m);
  assert.match(cluster, /^  imageName: ghcr\.io\/cloudnative-pg\/postgresql:17\.\d+@sha256:[0-9a-f]{64}$/m);
  assert.match(cluster, /^      database: "gateway_enterprise_demo"$/m);
  assert.match(cluster, /storageClass: local-path/);
  assert.match(cluster, /^        name: "omg-migrator-role"$/m);
  assert.match(cluster, /^          name: "omg-runtime-role"$/m);
  assert.match(cluster, /^    limits:\n      cpu: "?1"?\n      memory: 1Gi$/m, "one CPU limit, not the chart's two");
  assert.match(cluster, /minSyncReplicas: 0\n  maxSyncReplicas: 0/);
  assert.equal(docsOfKind(rendered, "Pooler").length, 0);
  assert.equal(docsOfKind(rendered, "PodDisruptionBudget").length, 0);
  assert.equal(docsOfKind(rendered, "NetworkPolicy").length, 0);
  const [job] = docsOfKind(rendered, "Job");
  assert.match(job, /^  name: omg-migrate-1$/m);
  assert.match(job, new RegExp(`image: ghcr\\.io/bitop-dev/open-model-gateway@sha256:${"a".repeat(64)}`));
  assert.deepEqual([...job.matchAll(/^\s+args: (\[.*\])$/gm)].map(m => m[1]), ['["wait-for-database"]', '["migrate"]', '["grants", "apply"]'], "wait, migrate, then the runtime grants");
  assert.match(job, /name: OMG_DB_MIGRATOR_USERNAME[\s\S]*name: "omg-migrator-role"/);
});

// AGENTS.md: "Never run migrations or bootstrap automatically in `serve`/the container entrypoint" (#591).
// In every rendered profile, every container and init container of every workload (Deployment,
// StatefulSet, DaemonSet, ReplicaSet, CronJob, Job, Pod) must have command and args strings free of
// migrat(e/ion), grants, bootstrap and provision (matched as substrings, so `sh -c "... migrate"` fails,
// at any depth, so a probe's `exec.command` cannot hide one), with one named exception: the chart's
// migrate Job, which is rendered only when migrations.run is true. The gateway container must run
// exactly args ["serve"] with no command. Plain-text reading, like the rest of this file: containers
// are split by the indentation of the list item that follows `containers:` / `initContainers:`.
const STATE_CHANGING = ["migrat", "grants", "bootstrap", "provision"];
const WORKLOADS = ["Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "CronJob", "Job", "Pod"];

function stripComment(line) {
  let quote = null;
  for (let at = 0; at < line.length; at++) {
    const c = line[at];
    if (quote) {
      if (c === quote && line[at - 1] !== "\\") quote = null;
    } else if (c === '"' || c === "'") {
      quote = c;
    } else if (c === "#" && (at === 0 || /\s/.test(line[at - 1]))) {
      return line.slice(0, at).trimEnd();
    }
  }
  return line;
}

function unquote(text) {
  const t = text.trim();
  if ((t.startsWith('"') && t.endsWith('"') && t.length >= 2) || (t.startsWith("'") && t.endsWith("'") && t.length >= 2)) {
    return t.slice(1, -1);
  }
  return t;
}

function flowItems(text) {
  const inner = text.trim().replace(/^\[/, "").replace(/\]$/, "");
  const items = [];
  let quote = null;
  let current = "";
  for (const c of inner) {
    if (quote) {
      current += c;
      if (c === quote) quote = null;
    } else if (c === '"' || c === "'") {
      quote = c;
      current += c;
    } else if (c === ",") {
      items.push(current);
      current = "";
    } else {
      current += c;
    }
  }
  if (current.trim() !== "") items.push(current);
  return items.map(unquote);
}

const BLOCK_SCALAR = /^[|>][+-]?\d*\s*(?:#.*)?$/;

/** The more-indented lines after `from` (blank lines included), as the text of a block scalar. */
function blockText(lines, from, parentIndent) {
  const body = [];
  for (let next = from; next < lines.length; next++) {
    const line = lines[next];
    if (line.trim() !== "" && line.search(/\S/) <= parentIndent) break;
    body.push(line.trim());
  }
  return { text: body.join("\n").trim(), consumed: body.length };
}

/** The strings under every `command:` / `args:` key of a text, with the key's indentation. */
function keyedWords(lines) {
  const found = [];
  for (let at = 0; at < lines.length; at++) {
    const match = lines[at].match(/^( *)(?:- )?(command|args):(.*)$/);
    if (!match) continue;
    const indent = match[1].length;
    let value = stripComment(match[3]).trim();
    let words;
    if (value.startsWith("[")) {
      let end = at;
      while (!value.includes("]") && end + 1 < lines.length) value += ` ${stripComment(lines[++end]).trim()}`;
      words = flowItems(value);
    } else if (BLOCK_SCALAR.test(value)) {
      words = [blockText(lines, at + 1, indent).text];
    } else if (value === "") {
      words = [];
      for (let next = at + 1; next < lines.length; next++) {
        const line = stripComment(lines[next]);
        if (line.trim() === "") continue;
        const item = line.match(/^( *)- (.*)$/);
        if (!item || item[1].length < indent) break;
        const text = item[2].trim();
        if (BLOCK_SCALAR.test(text)) {
          const block = blockText(lines, next + 1, item[1].length);
          words.push(block.text);
          next += block.consumed;
        } else {
          words.push(unquote(item[2]));
        }
      }
    } else {
      words = [unquote(value)];
    }
    found.push({ key: match[2], indent, words });
  }
  return found;
}

function podContainers(doc) {
  const out = [];
  const lines = doc.split("\n");
  for (let at = 0; at < lines.length; at++) {
    const header = lines[at].match(/^( *)(containers|initContainers|ephemeralContainers):\s*$/);
    if (!header) continue;
    let first = at + 1;
    while (first < lines.length && /^\s*(#.*)?$/.test(lines[first])) first++;
    const itemIndent = lines[first]?.match(/^( *)- /)?.[1];
    if (itemIndent === undefined) continue;
    let current = null;
    for (let end = first; end < lines.length; end++) {
      const line = lines[end];
      if (line.trim() !== "" && line.search(/\S/) < itemIndent.length) break;
      if (line.startsWith(`${itemIndent}- `) && line.search(/\S/) === itemIndent.length) {
        current = { kind: header[2], name: line.match(/- name:\s*"?([^"\s]+)"?/)?.[1] ?? "?", indent: itemIndent.length + 2, lines: [] };
        out.push(current);
      }
      current?.lines.push(line);
    }
  }
  return out;
}

/** Problems of one workload document; the migrate Job is the caller's exception. */
function stateChanging(doc) {
  const found = [];
  for (const container of podContainers(doc)) {
    const keyed = keyedWords(container.lines);
    for (const { key, words } of keyed) {
      for (const word of words) {
        const hit = STATE_CHANGING.find((state) => word.toLowerCase().includes(state));
        if (hit) found.push(`${container.kind} ${container.name}: ${key} ${JSON.stringify(word)} contains ${hit}`);
      }
    }
    if (container.name === "gateway" && container.kind === "containers") {
      const direct = keyed.filter((entry) => entry.indent === container.indent);
      const args = direct.find((entry) => entry.key === "args");
      const command = direct.find((entry) => entry.key === "command");
      if (JSON.stringify(args?.words) !== '["serve"]' || command !== undefined) {
        found.push(`containers gateway: must run exactly args ["serve"] with the image entrypoint`);
      }
    }
  }
  return found;
}

const kindOf = (doc) => doc.match(/^kind: (\w+)$/m)?.[1];
// The chart's migrate Job: kind Job, its exact rendered name (release `omg-test`) and the component label.
const MIGRATE_JOB_NAME = /^  name: omg-test-open-model-gateway-migrate-\d+$/m;
const isMigrateJob = (doc) =>
  kindOf(doc) === "Job" && MIGRATE_JOB_NAME.test(doc) && /^ {4}app\.kubernetes\.io\/component: migrate$/m.test(doc);
// What the migrate Job may do: migrate and apply grants, nothing else.
const MIGRATE_JOB_STEMS = ["migrat", "grants"];

/** The state-changing stems found in any command or args string of a document. */
function stems(doc) {
  const found = new Set();
  for (const container of podContainers(doc)) {
    for (const { words } of keyedWords(container.lines)) {
      for (const word of words) for (const state of STATE_CHANGING) if (word.toLowerCase().includes(state)) found.add(state);
    }
  }
  return [...found].sort();
}
const beyondMigrateJob = (doc) => stems(doc).filter((stem) => !MIGRATE_JOB_STEMS.includes(stem));

const helmProfiles = {
  ...profiles,
  "cnpg with the migrate Job": [...profiles.cnpg, "--set", "migrations.run=true"],
  "external-db with the migrate Job": [...profiles["external-db"], "--set", "migrations.run=true"],
};

for (const [name, args] of Object.entries(helmProfiles)) {
  test(`${name}: no workload container migrates or bootstraps, and the gateway runs only serve (#591)`, () => {
    const docs = docsOf(helmTemplate(args)).filter((doc) => WORKLOADS.includes(kindOf(doc)));
    assert.ok(docs.some((doc) => podContainers(doc).some((c) => c.name === "gateway")), "a gateway workload is rendered");
    for (const doc of docs) {
      if (isMigrateJob(doc)) {
        assert.deepEqual(beyondMigrateJob(doc), [], "the migrate Job only migrates and applies grants");
        continue;
      }
      assert.deepEqual(stateChanging(doc), [], `${kindOf(doc)} ${doc.match(/^  name: (\S+)/m)?.[1]}`);
    }
    for (const doc of docs.filter((d) => kindOf(d) === "Deployment" && podContainers(d).some((c) => c.name === "gateway"))) {
      assert.match(doc, /args: \["wait-for-database", "--schema"\]/, "the init container only waits");
    }
  });
}

test("the migrate Job is the single exception, and it is rendered only when migrations.run is true (#591)", () => {
  for (const [name, args] of Object.entries(helmProfiles)) {
    const jobs = docsOf(helmTemplate(args)).filter(isMigrateJob);
    if (args.includes("migrations.run=true")) {
      assert.equal(jobs.length, 1, `${name}: exactly one migrate Job`);
      const words = stateChanging(jobs[0]);
      assert.ok(words.some((w) => w.includes("migrat")) && words.some((w) => w.includes("grants")), `${name}: ${words}`);
    } else {
      assert.equal(jobs.length, 0, `${name}: no migrate Job without migrations.run`);
    }
  }
});

test("the workload check refuses planted migrate and bootstrap commands (#591)", () => {
  const pod = (init, containers) =>
    [
      "kind: Deployment",
      "spec:",
      "  template:",
      "    spec:",
      "      initContainers:",
      ...init,
      "      containers:",
      ...containers,
    ].join("\n");
  const gateway = (extra = [], args = '["serve"]') => [
    "        - name: gateway",
    "          image: x",
    `          args: ${args}`,
    ...extra,
    "          env:",
    "            - name: GATEWAY_X",
    "              value: y",
  ];
  const wait = (args = '["wait-for-database", "--schema"]') => ["        - name: wait-for-schema", `          args: ${args}`];
  assert.deepEqual(stateChanging(pod(wait(), gateway())), []);
  // Trailing comments and a block list do not hide anything.
  assert.deepEqual(stateChanging(pod(wait(), gateway([], '["serve"] # migrate later'))), []);
  assert.deepEqual(stateChanging(pod(wait('["migrate"] # only on upgrade'), gateway())), ['initContainers wait-for-schema: args "migrate" contains migrat']);
  assert.deepEqual(stateChanging(pod(wait(), gateway([], '["migrate"]'))), [
    'containers gateway: args "migrate" contains migrat',
    'containers gateway: must run exactly args ["serve"] with the image entrypoint',
  ]);
  assert.deepEqual(
    stateChanging(pod(wait(), gateway([], "\n            - serve # first\n            # a comment\n            - bootstrap-demo"))),
    ['containers gateway: args "bootstrap-demo" contains bootstrap', 'containers gateway: must run exactly args ["serve"] with the image entrypoint'],
  );
  // A shell wrapper, in an init container or the gateway.
  const wrapped = ["        - name: seed", "          command: [\"sh\", \"-c\", \"wait && open-model-gateway migrate\"]"];
  assert.deepEqual(stateChanging(pod([...wait(), ...wrapped], gateway())), ['initContainers seed: command "wait && open-model-gateway migrate" contains migrat']);
  assert.deepEqual(stateChanging(pod(wait(), gateway(['          command: ["wrapper", "-c", "serve"]']))), [
    'containers gateway: must run exactly args ["serve"] with the image entrypoint',
  ]);
  // grants, provision, and a mixed-case word.
  for (const word of ["grants", "provision-user", "Bootstrap", "run-migrations"]) {
    assert.equal(stateChanging(pod(wait(`["${word}"]`), gateway())).length, 1, word);
  }
  // A second container, of another name, in the same workload.
  const worker = ["        - name: worker", "          image: x", '          args: ["grants", "apply"]'];
  assert.deepEqual(stateChanging(pod(wait(), [...gateway(), ...worker])), ['containers worker: args "grants" contains grants']);
  // A probe's nested exec.command cannot hide one.
  const probe = ["          livenessProbe:", "            exec:", '              command: ["open-model-gateway", "migrate"]'];
  assert.deepEqual(stateChanging(pod(wait(), gateway(probe))), ['containers gateway: command "migrate" contains migrat']);
  // A second workload kind with a worker container.
  const cron = [
    "kind: CronJob",
    "spec:",
    "  jobTemplate:",
    "    spec:",
    "      template:",
    "        spec:",
    "          containers:",
    "            - name: worker",
    "              image: ghcr.io/x/open-model-gateway:v1",
    '              args: ["migrate"]',
  ].join("\n");
  assert.deepEqual(stateChanging(cron), ['containers worker: args "migrate" contains migrat']);
  assert.ok(WORKLOADS.includes(kindOf(cron)));
  assert.equal(isMigrateJob("kind: Job\nmetadata:\n  labels:\n    app.kubernetes.io/component: migrate\n"), false, "the label alone is not enough");
});

test("block scalars, and an exempt Job that does more than migrate, are caught (#591)", () => {
  const pod = (args) =>
    ["kind: Deployment", "spec:", "  template:", "    spec:", "      containers:", "        - name: worker", "          image: x", `          args:${args}`].join("\n");
  for (const block of [
    "\n            - |-\n              open-model-gateway migrate",
    "\n            - >\n              open-model-gateway\n              migrate",
    "\n            - |\n\n              bootstrap-demo\n            - serve",
    " |\n            open-model-gateway grants apply",
    " >-\n            provision-user",
  ]) {
    assert.ok(stateChanging(pod(block)).length >= 1, JSON.stringify(block));
  }
  assert.deepEqual(stateChanging(pod("\n            - |-\n              serve\n            - --flag")), []);
  const job = (name, label, containers) =>
    [
      "kind: Job",
      "metadata:",
      `  name: ${name}`,
      "  labels:",
      `    app.kubernetes.io/component: ${label}`,
      "spec:",
      "  template:",
      "    spec:",
      "      initContainers:",
      ...containers,
    ].join("\n");
  const step = (name, args) => [`        - name: ${name}`, "          image: x", `          args: ${args}`];
  const good = job("omg-test-open-model-gateway-migrate-1", "migrate", [...step("migrate", '["migrate"]'), ...step("grants", '["grants", "apply"]')]);
  assert.equal(isMigrateJob(good), true);
  assert.deepEqual(beyondMigrateJob(good), []);
  const extra = job("omg-test-open-model-gateway-migrate-1", "migrate", [...step("migrate", '["migrate"]'), ...step("seed", '["bootstrap-demo"]')]);
  assert.equal(isMigrateJob(extra), true);
  assert.deepEqual(beyondMigrateJob(extra), ["bootstrap"]);
  const provision = job("omg-test-open-model-gateway-migrate-1", "migrate", step("p", "\n            - |-\n              provision-user"));
  assert.deepEqual(beyondMigrateJob(provision), ["provision"]);
  // Not the chart's Job: another name, another label, or another kind is not exempt.
  assert.equal(isMigrateJob(job("evil-migrate-1", "migrate", step("m", '["migrate"]'))), false);
  assert.equal(isMigrateJob(job("omg-test-open-model-gateway-migrate-1", "loadgen", step("m", '["migrate"]'))), false);
  assert.equal(isMigrateJob(job("omg-test-open-model-gateway-migrate-1", "migrate", step("m", '["migrate"]')).replace("kind: Job", "kind: CronJob")), false);
  assert.equal(isMigrateJob(job("omg-test-open-model-gateway-migrate-1x", "migrate", step("m", '["migrate"]'))), false);
});

// Repository overrides must reach both workloads: an organization digest is not pullable from the historical account.
test("gateway and migrate steps use the selected repository and digest together", () => {
  for (const owner of ["ncecere", "bitop-dev"]) {
    const repository = `ghcr.io/${owner}/open-model-gateway`;
    const digest = `sha256:${"b".repeat(64)}`;
    const rendered = helmTemplate([...profiles["external-db"], "--set", "migrations.run=true",
      "--set", `image.repository=${repository}`, "--set", `image.digest=${digest}`]);
    const images = [...rendered.matchAll(/^\s+image: (.+)$/gm)].map(match => match[1]);
    assert.ok(images.length >= 3, "gateway, migrate and grants all use this image");
    assert.deepEqual([...new Set(images)], [`${repository}@${digest}`]);
  }
});

test("the OIDC issuer's private CA is mounted for GATEWAY_OIDC_CA_FILE from one Secret or ConfigMap (#826)", () => {
  const base = profiles.cnpg;
  const [plain] = docsOfKind(helmTemplate(base), "Deployment");
  assert.doesNotMatch(plain, /GATEWAY_OIDC_CA_FILE|oidc-ca/);
  for (const [source, flag, volume] of [
    ["Secret", "secrets.oidc.ca.secretName=issuer-ca", /- name: oidc-ca\n\s+secret:\n\s+secretName: "issuer-ca"\n\s+defaultMode: 288\n\s+items:\n\s+- key: "roots\.pem"\n\s+path: "roots\.pem"/],
    ["ConfigMap", "secrets.oidc.ca.configMapName=issuer-ca", /- name: oidc-ca\n\s+configMap:\n\s+name: "issuer-ca"\n\s+items:\n\s+- key: "roots\.pem"\n\s+path: "roots\.pem"/],
  ]) {
    const [deployment] = docsOfKind(
      helmTemplate([...base, "--set", "secrets.oidc.ca.enabled=true", "--set", flag, "--set", "secrets.oidc.ca.key=roots.pem"]),
      "Deployment",
    );
    assert.match(deployment, /- name: GATEWAY_OIDC_CA_FILE\n\s+value: "\/var\/run\/omg-secrets\/oidc-ca\/roots\.pem"/, source);
    assert.match(deployment, /- name: oidc-ca\n\s+mountPath: \/var\/run\/omg-secrets\/oidc-ca\n\s+readOnly: true/, source);
    assert.match(deployment, volume, source);
    // Only the gateway container gets it; the schema-wait init container does not.
    assert.equal(deployment.match(/GATEWAY_OIDC_CA_FILE/g).length, 1, source);
  }
  assertHelmRefuses([...base, "--set", "secrets.oidc.ca.enabled=true"], /exactly one of secretName or configMapName/);
  assertHelmRefuses(
    [...base, "--set", "secrets.oidc.enabled=false", "--set", "secrets.oidc.ca.enabled=true", "--set", "secrets.oidc.ca.secretName=a"],
    /needs secrets\.oidc\.enabled/,
  );
  assertHelmRefuses(
    [...base, "--set", "secrets.oidc.ca.enabled=true", "--set", "secrets.oidc.ca.secretName=a", "--set", "secrets.oidc.ca.configMapName=b"],
    /exactly one of secretName or configMapName/,
  );
});

// The image input buffer's worst case in a gateway container, from the
// rendered chart and the gateway's own bounds (docs/operations.md "Image
// input memory"): a running process and the whole buffer at the measured
// worst-case copy count. Text bodies are not bounded by any buffer, so the check keeps
// this within half the container's memory limit, leaving the rest to them.
function imageMemory(rendered) {
  const source = readFileSync(join(root, "apps/gateway/src/inference/image_buffer.rs"), "utf8");
  const mib = (pattern, what) => {
    const match = source.match(pattern);
    assert.ok(match, `${what} not found`);
    return Number(match[1]);
  };
  const deployments = docsOfKind(rendered, "Deployment").filter((d) => /^\s+app\.kubernetes\.io\/component: gateway$/m.test(d));
  assert.equal(deployments.length, 1, "one gateway Deployment");
  const [deployment] = deployments;
  const limit = deployment.match(/^\s+limits:\n(?:\s+cpu: [^\n]+\n)?\s+memory: (\d+)(Mi|Gi)$/m);
  assert.ok(limit, "gateway memory limit");
  const limitMiB = Number(limit[1]) * (limit[2] === "Gi" ? 1024 : 1);
  const configMaps = docsOfKind(rendered, "ConfigMap").join("\n");
  const setting = (key, fallback) => {
    const own = [...deployment.matchAll(new RegExp(`-\\s+name: ${key}\\n\\s+value(From)?: "?(\\d*)"?$`, "gm"))].at(-1);
    if (own) {
      assert.ok(!own[1], `${key} comes from a reference the chart cannot read`);
      return Number(own[2]);
    }
    const mapped = configMaps.match(new RegExp(`^  "?${key}"?: "?(\\d+)"?$`, "m"));
    return mapped ? Number(mapped[1]) : fallback;
  };
  const MIB = 1024 * 1024;
  const factor = mib(/pub const WORST_COPIES: usize = (\d+);/, "worst-case copies");
  const baseline = mib(/pub const BASELINE_BYTES: usize = (\d+) \* MIB;/, "baseline");
  const budget = setting("GATEWAY_IMAGE_INPUT_BUFFER_BYTES",
    mib(/pub const DEFAULT_BUFFER_BYTES: usize = (\d+) \* MIB;/, "default budget") * MIB) / MIB;
  return { limitMiB, worstMiB: baseline + budget * factor };
}

test("the image input buffer's worst case stays within half the gateway's memory limit", () => {
  for (const [name, args] of Object.entries(profiles)) {
    const { limitMiB, worstMiB } = imageMemory(helmTemplate(args));
    assert.ok(worstMiB * 2 <= limitMiB, `${name}: the image input buffer may hold ${worstMiB} MiB; the limit is ${limitMiB} MiB`);
  }
  // A larger buffer set on the chart no longer fits the default limit.
  const larger = imageMemory(helmTemplate([...profiles["external-db"], "--set-string", `gateway.env.GATEWAY_IMAGE_INPUT_BUFFER_BYTES=${200 * 1024 * 1024}`]));
  assert.ok(larger.worstMiB * 2 > larger.limitMiB, `${larger.worstMiB} MiB`);
});

test("secrets.fileStore wires GATEWAY_FILE_ENCRYPTION_KEYS_ENV to a variable name and injects keys via secretKeyRef (#971)", () => {
  for (const profile of ["cnpg", "external-db"]) {
    const [deployment] = docsOfKind(helmTemplate(profiles[profile]), "Deployment");
    // GATEWAY_FILE_ENCRYPTION_KEYS_ENV holds the target variable's name, never raw key material.
    assert.match(deployment, /- name: GATEWAY_FILE_ENCRYPTION_KEYS_ENV\n\s+value: "GATEWAY_FILE_ENCRYPTION_KEYS"/, profile);
    assert.match(
      deployment,
      /- name: "GATEWAY_FILE_ENCRYPTION_KEYS"\n\s+valueFrom:\n\s+secretKeyRef:\n\s+name: "gateway-filestore-keys"\n\s+key: "GATEWAY_FILE_ENCRYPTION_KEYS"/,
      profile,
    );
  }
  const [custom] = docsOfKind(
    helmTemplate([
      ...profiles.cnpg,
      "--set", "secrets.fileStore.encryptionKeysEnvVar=GATEWAY_FILE_KEYS",
      "--set", "secrets.fileStore.encryptionKeysKey=MASTER_KEYS",
    ]),
    "Deployment",
  );
  assert.match(custom, /- name: GATEWAY_FILE_ENCRYPTION_KEYS_ENV\n\s+value: "GATEWAY_FILE_KEYS"/);
  assert.match(
    custom,
    /- name: "GATEWAY_FILE_KEYS"\n\s+valueFrom:\n\s+secretKeyRef:\n\s+name: "gateway-filestore-keys"\n\s+key: "MASTER_KEYS"/,
  );
  // Quoting env var names prevents YAML 1.2 boolean/null coercion (e.g. TRUE / NULL).
  const [yamlKeyword] = docsOfKind(
    helmTemplate([...profiles.cnpg, "--set-string", "secrets.fileStore.encryptionKeysEnvVar=TRUE"]),
    "Deployment",
  );
  assert.match(yamlKeyword, /- name: "TRUE"\n\s+valueFrom:\n\s+secretKeyRef:/);
  for (const colliding of [
    "GATEWAY_FILE_ENCRYPTION_KEYS_ENV",
    "DATABASE_URL",
    "GATEWAY_LISTEN_DATABASE_URL",
    "GATEWAY_REPORTING_DATABASE_URL",
    "GATEWAY_OIDC_ISSUER",
    "OMG_DB_RUNTIME_PASSWORD",
    "OPENAI_API_KEY_FILE",
    "ANTHROPIC_API_KEY_FILE",
  ]) {
    assertHelmRefuses(
      [...profiles.cnpg, "--set", `secrets.fileStore.encryptionKeysEnvVar=${colliding}`],
      /encryptionKeysEnvVar/,
    );
  }
  assertHelmRefuses(
    [...profiles.cnpg, "--set", "secrets.fileStore.encryptionKeysEnvVar=bad:name"],
    /encryptionKeysEnvVar/,
  );
  assertHelmRefuses(
    [...profiles.cnpg, "--set", "secrets.fileStore.existingSecret="],
    /secrets\.fileStore\.existingSecret is required/,
  );
  // Defining the fileStore target variable in gateway.env (ConfigMap) is refused.
  assertHelmRefuses(
    [
      ...profiles.cnpg,
      "--set", "secrets.fileStore.encryptionKeysEnvVar=CUSTOM_FILE_RING",
      "--set", "gateway.env.CUSTOM_FILE_RING=k1:abc",
    ],
    /CUSTOM_FILE_RING|ConfigMap|secret/i,
  );
});

test("CNPG with pooler disabled routes runtime DATABASE_URL directly to the primary -rw service (#971)", () => {
  const rendered = helmTemplate([...profiles.cnpg, "--set", "cnpg.pooler.enabled=false"]);
  const [deployment] = docsOfKind(rendered, "Deployment");
  const urls = [...deployment.matchAll(/- name: DATABASE_URL\n\s+value: "([^"]+)"/g)].map((m) => m[1]);
  assert.equal(urls.length, 2, "wait-for-schema init container and gateway container both set DATABASE_URL");
  for (const url of urls) {
    assert.match(url, /@omg-test-open-model-gateway-db-rw:5432\/gateway$/);
    assert.doesNotMatch(url, /-pooler:/);
  }
  const egress = docsOfKind(rendered, "NetworkPolicy").find((p) => /name: omg-test-open-model-gateway-egress$/m.test(p));
  assert.doesNotMatch(egress, /cnpg\.io\/poolerName/, "no dead pooler egress rule when pooler is disabled");
  // With pooler enabled, runtime DATABASE_URL still uses the pooler while LISTEN stays on -rw.
  const [pooled] = docsOfKind(helmTemplate(profiles.cnpg), "Deployment");
  assert.match(pooled, /- name: DATABASE_URL\n\s+value: "postgres:\/\/\$\(OMG_DB_RUNTIME_USERNAME\):\$\(OMG_DB_RUNTIME_PASSWORD\)@omg-test-open-model-gateway-pooler:5432\/gateway"/);
  assert.match(pooled, /- name: GATEWAY_LISTEN_DATABASE_URL\n\s+value: "postgres:\/\/\$\(OMG_DB_LISTEN_USERNAME\):\$\(OMG_DB_LISTEN_PASSWORD\)@omg-test-open-model-gateway-db-rw:5432\/gateway"/);
});

test("Chart.yaml declares kubeVersion >=1.30 (for preStop.sleep) and MIT license (#971)", () => {
  const raw = readFileSync(join(chart, "Chart.yaml"), "utf8");
  assert.match(raw, /^kubeVersion: ">=1\.30\.0-0"$/m);
  assert.match(raw, /^  artifacthub\.io\/license: MIT$/m);
  assert.doesNotMatch(raw, /Apache-2\.0/);
});

test("public PKCE OIDC clients omit clientSecretKey cleanly without breaking OIDC or CA mounts (#971)", () => {
  for (const clear of ["secrets.oidc.clientSecretKey=", "secrets.oidc.clientSecretKey=null"]) {
    const [deployment] = docsOfKind(
      helmTemplate([
        ...profiles.cnpg,
        "--set", clear,
        "--set", "secrets.oidc.ca.enabled=true",
        "--set", "secrets.oidc.ca.configMapName=issuer-ca",
      ]),
      "Deployment",
    );
    assert.match(deployment, /- name: GATEWAY_OIDC_ISSUER\n\s+valueFrom:\n\s+secretKeyRef:\n\s+name: "gateway-oidc"/);
    assert.match(deployment, /- name: GATEWAY_OIDC_CLIENT_ID\n\s+valueFrom:\n\s+secretKeyRef:\n\s+name: "gateway-oidc"/);
    assert.doesNotMatch(deployment, /GATEWAY_OIDC_CLIENT_SECRET_FILE/, clear);
    assert.doesNotMatch(deployment, /name: oidc-secret/, clear);
    assert.match(deployment, /- name: GATEWAY_OIDC_CA_FILE\n\s+value: "\/var\/run\/omg-secrets\/oidc-ca\/ca\.crt"/, clear);
  }
  assertHelmRefuses(
    [...profiles.cnpg, "--set", "secrets.oidc.existingSecret="],
    /secrets\.oidc\.existingSecret is required/,
  );
});

test("migrate Job includes serviceAccountName, imagePullSecrets, nodeSelector and tolerations (#971)", () => {
  const rendered = helmTemplate([
    ...profiles.cnpg,
    "--set", "migrations.run=true",
    "--set-json", 'image.pullSecrets=[{"name":"regcred"}]',
    "--set-json", 'gateway.nodeSelector={"kubernetes.io/arch":"arm64"}',
    "--set-json", 'gateway.tolerations=[{"key":"workload","operator":"Equal","value":"gateway","effect":"NoSchedule"}]',
  ]);
  const [job] = docsOfKind(rendered, "Job");
  assert.match(job, /^      serviceAccountName: "omg-test-open-model-gateway"$/m);
  assert.match(job, /^      imagePullSecrets:\n        - name: regcred$/m);
  assert.match(job, /^      nodeSelector:\n        kubernetes\.io\/arch: arm64$/m);
  assert.match(job, /^      tolerations:\n        - effect: NoSchedule\n          key: workload\n          operator: Equal\n          value: gateway$/m);

  // Explicit migrations.serviceAccountName/nodeSelector/tolerations override gateway defaults when set.
  const [overrideJob] = docsOfKind(
    helmTemplate([
      ...profiles.cnpg,
      "--set", "migrations.run=true",
      "--set", "migrations.serviceAccountName=omg-migrator-sa",
      "--set-json", 'gateway.nodeSelector={"pool":"gateway"}',
      "--set-json", 'migrations.nodeSelector={"pool":"migrate"}',
      "--set-json", 'migrations.tolerations=[{"key":"migrate-only","operator":"Exists","effect":"NoSchedule"}]',
    ]),
    "Job",
  );
  assert.match(overrideJob, /^      serviceAccountName: "omg-migrator-sa"$/m);
  assert.match(overrideJob, /^      nodeSelector:\n        pool: migrate$/m);
  assert.match(overrideJob, /^      tolerations:\n        - effect: NoSchedule\n          key: migrate-only\n          operator: Exists$/m);
});

test("NetworkPolicy includes least-privilege egress coverage for migrate Jobs (#971)", () => {
  const cnpgPolicies = docsOfKind(helmTemplate(profiles.cnpg), "NetworkPolicy");
  const cnpgMigrate = cnpgPolicies.find((p) => /name: omg-test-open-model-gateway-migrate$/m.test(p));
  assert.ok(cnpgMigrate, "expected a migrate NetworkPolicy when networkPolicy.enabled=true");
  assert.match(cnpgMigrate, /app\.kubernetes\.io\/component: migrate/);
  assert.match(cnpgMigrate, /policyTypes: \[Ingress, Egress\]/);
  assert.match(cnpgMigrate, /port: 53/);
  assert.match(cnpgMigrate, /cnpg\.io\/cluster: omg-test-open-model-gateway-db\n\s+cnpg\.io\/podRole: instance[\s\S]*port: 5432/);
  assert.doesNotMatch(cnpgMigrate, /port: 443|cnpg\.io\/poolerName|ingress:/, "migrate needs DNS and direct primary DB only");

  const extPolicies = docsOfKind(helmTemplate(profiles["external-db"]), "NetworkPolicy");
  const extMigrate = extPolicies.find((p) => /name: omg-test-open-model-gateway-migrate$/m.test(p));
  assert.ok(extMigrate, "expected a migrate NetworkPolicy in external-db mode");
  assert.match(extMigrate, /port: 5432/);
  assert.doesNotMatch(extMigrate, /port: 6432|port: 443/, "migrations connect directly to PostgreSQL, never a transaction-mode pooler");

  // Spark replicas values continue to render cleanly with NetworkPolicy both enabled and disabled.
  for (const enabled of ["true", "false"]) {
    const sparkRendered = helmTemplate([
      "-f", join(root, "deploy/spark/replicas/values.yaml"),
      "--set", `networkPolicy.enabled=${enabled}`,
    ]);
    assert.equal(docsOfKind(sparkRendered, "NetworkPolicy").length > 0, enabled === "true");
  }
});

test("values.schema.json validates barmanObjectStore, rejects typos, and blocks secrets and YAML injection in gateway.env (#971)", () => {
  // barmanObjectStore: inline S3 credential strings, typo fields, and blank destinationPath are refused.
  assertHelmRefuses(
    [
      ...profiles.cnpg,
      "--set", "cnpg.cluster.backup.enabled=true",
      "--set", "cnpg.cluster.backup.barmanObjectStore.destinationPath=s3://bucket/omg",
      "--set", "cnpg.cluster.backup.barmanObjectStore.s3Credentials.accessKeyId=AKIAEXAMPLE",
    ],
    /accessKeyId|s3Credentials|values don't meet the specifications/i,
  );
  assertHelmRefuses(
    [
      ...profiles.cnpg,
      "--set", "cnpg.cluster.backup.enabled=true",
      "--set", "cnpg.cluster.backup.barmanObjectStore.destinationPath=s3://bucket/omg",
      "--set", "cnpg.cluster.backup.barmanObjectStore.unknownTypoField=true",
    ],
    /barmanObjectStore|unknownTypoField|additionalProperties|values don't meet the specifications/i,
  );
  for (const extra of [[], ["--set-string", "cnpg.cluster.backup.barmanObjectStore.destinationPath=   "]]) {
    assertHelmRefuses(
      [...profiles.cnpg, "--set", "cnpg.cluster.backup.enabled=true", ...extra],
      /barmanObjectStore\.destinationPath is required/,
    );
  }

  // Top-level and nested typos are rejected.
  for (const typo of [
    "gatway.replicaCount=2",
    "networkPolciy.enabled=false",
    "cnpg.clusetr.enabled=true",
    "secrets.filestore.enabled=true",
    "migrations.enabled=true",
  ]) {
    assertHelmRefuses([...profiles.cnpg, "--set", typo], /additionalProperties|values don't meet the specifications/i);
  }

  // YAML key injection in gateway.env is rejected.
  for (const injected of [
    '{"BAD KEY":"x"}',
    '{"BAD:KEY":"x"}',
    '{"BAD\\nINJECTED: yes":"x"}',
    '{"1STARTS_WITH_DIGIT":"x"}',
  ]) {
    assertHelmRefuses(
      [...profiles.cnpg, "--set-json", `gateway.env=${injected}`],
      /gateway\.env|values don't meet the specifications/i,
    );
  }

  // Invalid Secret/ConfigMap keys (including path traversal) are rejected.
  for (const badKey of [
    "secrets.oidc.clientSecretKey=..",
    "secrets.oidc.clientSecretKey=.",
    "secrets.oidc.clientSecretKey=../escape",
    "secrets.oidc.ca.key=dir/ca.crt",
    "secrets.providers.openaiApiKey.key=bad key",
    "secrets.fileStore.encryptionKeysKey=bad:key",
  ]) {
    assertHelmRefuses([...profiles.cnpg, "--set", badKey], /values don't meet the specifications/i);
  }

  // Plaintext secrets in gateway.env (ConfigMap) are rejected, including bare, infixed, lowercase, AWS, and OTLP header variants.
  for (const badEnv of [
    "gateway.env.DATABASE_URL=postgres://user:pw@host:5432/db",
    "gateway.env.database_url=postgres://user:pw@host:5432/db",
    "gateway.env.GATEWAY_OIDC_CLIENT_SECRET=shh",
    "gateway.env.gateway_oidc_client_secret=shh",
    "gateway.env.SECRET=shh",
    "gateway.env.MY_SECRET_VALUE=shh",
    "gateway.env.PASSWORD=pw",
    "gateway.env.MY_CUSTOM_PASSWORD=pw",
    "gateway.env.OPENAI_API_KEY=sk-test",
    "gateway.env.ANTHROPIC_API_KEY=sk-ant-test",
    "gateway.env.AWS_ACCESS_KEY_ID=AKIAEXAMPLE",
    "gateway.env.AWS_SECRET_ACCESS_KEY=secret",
    "gateway.env.GATEWAY_FILE_ENCRYPTION_KEYS=k1:abc",
    "gateway.env.SCIM_TOKEN=tok",
    "gateway.env.AUTH_TOKEN_V2=tok",
    "gateway.env.OTEL_EXPORTER_OTLP_HEADERS=Authorization=Bearer x",
    "gateway.env.OTEL_EXPORTER_OTLP_TRACES_HEADERS=Authorization=Bearer x",
    "gateway.env.GATEWAY_TRACES_OTLP_HEADERS=Authorization=Bearer x",
    "gateway.env.GATEWAY_SECRET_ENV_ALLOWLIST=PROVIDER_CREDS",
    "gateway.env.GATEWAY_SMTP_SECRET_ENV_ALLOWLIST=SMTP_CREDS",
  ]) {
    assertHelmRefuses([...profiles.cnpg, "--set", badEnv], /gateway\.env|values don't meet the specifications/i);
  }
  // Putting the secret variable named by a GATEWAY_*_ENV pointer or allowlist into gateway.env is rejected.
  assertHelmRefuses(
    [
      ...profiles.cnpg,
      "--set", "gateway.env.GATEWAY_TRACES_OTLP_HEADERS_ENV=GATEWAY_TRACES_HEADERS",
      "--set", "gateway.env.GATEWAY_TRACES_HEADERS=Authorization=Bearer secret",
    ],
    /GATEWAY_TRACES_HEADERS.*extraEnvFrom|secret/i,
  );
  assertHelmRefuses(
    [
      ...profiles.cnpg,
      "--set-json", 'gateway.secretEnvAllowlist=["PROVIDER_CREDS"]',
      "--set", "gateway.env.PROVIDER_CREDS=literal-secret",
    ],
    /PROVIDER_CREDS.*extraEnvFrom|secret/i,
  );
  // Defense in depth: even with --skip-schema-validation, gateway.env allowlist bypasses
  // (including comma-delimited or whitespace-padded entries in secretEnvAllowlist/smtpSecretEnvAllowlist)
  // are rejected by configmap.yaml, and schema rejects invalid allowlist entries up front.
  for (const badAllowlist of [
    'gateway.secretEnvAllowlist=["A,B"]',
    'gateway.secretEnvAllowlist=[" A "]',
    'gateway.smtpSecretEnvAllowlist=["X, Y"]',
  ]) {
    assertHelmRefuses([...profiles.cnpg, "--set-json", badAllowlist], /values don't meet the specifications/i);
  }
  for (const args of [
    ["--set", "gateway.env.GATEWAY_SECRET_ENV_ALLOWLIST=PROVIDER_CREDS", "--set", "gateway.env.PROVIDER_CREDS=literal-secret"],
    ["--set-json", 'gateway.secretEnvAllowlist=["A, PROVIDER_CREDS"]', "--set", "gateway.env.PROVIDER_CREDS=literal-secret"],
    ["--set-json", 'gateway.smtpSecretEnvAllowlist=[" SMTP_CREDS "]', "--set", "gateway.env.SMTP_CREDS=literal-secret"],
  ]) {
    const bypass = spawnSync(
      "helm",
      ["template", "omg-test", chart, ...profiles.cnpg, "--skip-schema-validation", ...args],
      { encoding: "utf8", timeout: 30_000 },
    );
    assert.notEqual(bypass.status, 0, args.join(" "));
    assert.match(bypass.stderr, /PROVIDER_CREDS|SMTP_CREDS|GATEWAY_SECRET_ENV_ALLOWLIST/);
  }

  // External-db secretKeyRef names and keys are YAML-quoted in both Deployment and migrate Job.
  const extRendered = helmTemplate([...profiles["external-db"], "--set", "migrations.run=true"]);
  const [extDep] = docsOfKind(extRendered, "Deployment");
  assert.match(extDep, /name: "gateway-runtime-db"\n\s+key: "DATABASE_URL"/);
  assert.match(extDep, /name: "gateway-runtime-db"\n\s+key: "GATEWAY_LISTEN_DATABASE_URL"/);
  assert.match(extDep, /name: "gateway-reporting-db"\n\s+key: "GATEWAY_REPORTING_DATABASE_URL"/);
  const [extJob] = docsOfKind(extRendered, "Job");
  assert.match(extJob, /name: "gateway-migrator-db"\n\s+key: "DATABASE_URL"/);
});

test("/tmp uses Memory-backed emptyDir and mounted secret volumes set decimal defaultMode 288 (0440) with fsGroup (#971)", () => {
  const [deployment] = docsOfKind(helmTemplate(profiles["external-db"]), "Deployment");
  assert.match(deployment, /- name: tmp\n\s+emptyDir:\n\s+medium: Memory\n\s+sizeLimit: 16Mi/);
  for (const volume of ["oidc-secret", "openai-secret", "anthropic-secret"]) {
    assert.match(deployment, new RegExp(`- name: ${volume}\\n\\s+secret:\\n\\s+secretName: "[^"\\n]+"\\n\\s+defaultMode: 288`), volume);
  }
  // Secret volume mounts require fsGroup so the non-root gateway can read root-owned 0440 files.
  assertHelmRefuses(
    [...profiles["external-db"], "--set", "gateway.podSecurityContext.fsGroup=null"],
    /fsGroup/,
  );
  // Without any mounted secret volume, null fsGroup is accepted.
  helmTemplate([
    ...profiles.cnpg,
    "--set", "secrets.oidc.clientSecretKey=",
    "--set", "gateway.podSecurityContext.fsGroup=null",
  ]);
});

test("NOTES.txt uses singular grammar when CNPG pooler is disabled (#971)", () => {
  const notes = readFileSync(join(chart, "templates/NOTES.txt"), "utf8");
  assert.match(notes, /and Pooler \([^)]+\) were\{\{ else \}\}A CNPG Cluster \([^)]+\) was\{\{ end \}\} rendered\./);
});

test("CNPG password URL-character rules, TLS defaults, and default 443 egress are accurately documented (#971)", () => {
  const values = readFileSync(join(chart, "values.yaml"), "utf8");
  const docs = readFileSync(join(root, "docs/kubernetes.md"), "utf8");
  assert.doesNotMatch(values, /CNPG does not enable TLS on the client port by default/i);
  assert.match(values, /URL-safe|unreserved/i);
  assert.doesNotMatch(docs, /openssl rand -base64/, "base64 generates '/' which breaks postgres:// URLs");
  assert.doesNotMatch(docs, /URL-encode it yourself/, "percent-encoding breaks CNPG password equality");
  assert.match(docs, /openssl rand -hex 32/);
  assert.doesNotMatch(docs, /and, if `httpsCidrs` is set, in `httpsCidrs`/, "default NetworkPolicy blocks private ranges even when httpsCidrs is empty");
});
