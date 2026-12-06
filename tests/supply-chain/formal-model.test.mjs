import assert from "node:assert/strict";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { bashPath, runBash } from "../bash-preflight.mjs";
import { jobsOf, parseStrict, readLocalFromRepo, root, stepsOf, toData } from "./lib.mjs";

bashPath();

const workflowPath = ".github/workflows/formal-model.yml";
const checkerPath = "spec/formal/check.sh";
const checker = readLocalFromRepo(checkerPath);
const workflow = toData(parseStrict(readLocalFromRepo(workflowPath), workflowPath));

function checkWorkflow(data) {
  assert.deepEqual(data.permissions, { contents: "read" }, "workflow token must be contents: read");
  assert.ok(data.concurrency?.group, "workflow must set a concurrency group");
  assert.equal(typeof data.concurrency["cancel-in-progress"], "string");
  const paths = ["spec/formal/**", workflowPath, ".github/scripts/fetch-verified.sh"];
  for (const event of ["pull_request", "push"]) assert.deepEqual(data.on[event].paths, paths);

  assert.doesNotMatch(JSON.stringify(data), /\bsecrets\s*(?:\.|\[)/i, "workflow must not request secrets");
  assert.ok(jobsOf(data).length, "workflow needs at least one job");
  for (const [name, job] of jobsOf(data)) {
    if (job.permissions !== undefined) {
      assert.deepEqual(job.permissions, { contents: "read" }, `${name} must use a read-only token`);
    }
    assert.ok(Number.isInteger(job["timeout-minutes"]) && job["timeout-minutes"] > 0, `${name} needs a timeout`);
    const checkout = stepsOf(job).filter(step => step.uses?.startsWith("actions/checkout@"));
    assert.equal(checkout.length, 1, `${name} must check out the repository`);
    assert.match(checkout[0].uses, /^actions\/checkout@[0-9a-f]{40}$/, "checkout must be SHA-pinned");
    assert.deepEqual(checkout[0].with, { "persist-credentials": false });
  }
}

function checkScript(text) {
  const shell = text.replace(/^\s*#.*$/gm, "").replace(/\\\n\s*/g, " ");
  assert.match(shell, /^IMAGE='mirror\.gcr\.io\/library\/eclipse-temurin@sha256:[0-9a-f]{64}'$/m, "TLC image needs a mirror digest");
  assert.match(shell, /^JAR_URL='https:\/\/[^']+\/releases\/download\/v\d+\.\d+\.\d+\/tla2tools\.jar'$/m);
  assert.match(shell, /^JAR_SHA256='[0-9a-f]{64}'$/m);
  assert.match(shell, /^JAR_SHA1='[0-9a-f]{40}'$/m);
  assert.match(shell, /^\s*bash "\$repo\/\.github\/scripts\/fetch-verified\.sh" "\$JAR_URL" "\$JAR_SHA256" "\$jar"$/m, "jar must use fetch-verified.sh");
  for (const sha of [1, 256]) {
    assert.ok(shell.includes(`"$(sha${sha}sum "$jar" | cut -d' ' -f1)" == "$JAR_SHA${sha}"`), `must check the jar's SHA-${sha}`);
  }

  const runs = shell.split("\n").filter(line => /\bdocker run\b/.test(line));
  assert.equal(runs.length, 1, "expected one TLC docker run");
  const [options, program] = runs[0].split(' "$IMAGE" java ');
  assert.match(program ?? "", /\btlc2\.TLC\b/, "TLC must run the pinned image");
  for (const flag of [
    "--network none", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges",
    "--tmpfs /tmp:rw,size=256m,noexec,nosuid,nodev",
  ]) {
    assert.ok(` ${options} `.includes(` ${flag} `), `TLC sandbox must set ${flag}`);
  }
}

test("formal model workflow uses a read-only token, pinned checkout, timeouts and concurrency", () => {
  checkWorkflow(workflow);
});

test("formal model workflow refuses a write token or floating checkout", () => {
  const writer = structuredClone(workflow);
  writer.jobs.check.permissions = { contents: "read", "id-token": "write" };
  assert.throws(() => checkWorkflow(writer), /read-only token/);
  const floating = structuredClone(workflow);
  floating.jobs.check.steps[0].uses = "actions/checkout@v7";
  assert.throws(() => checkWorkflow(floating), /SHA-pinned/);
});

test("TLC runs with verified inputs and sandboxing", () => {
  checkScript(checker);
});

for (const [label, patch, reason] of [
  ["floating image tag", text => text.replace(/@sha256:[0-9a-f]{64}/, ":latest"), /mirror digest/],
  ["Docker Hub image", text => text.replace("mirror.gcr.io/library/", "docker.io/library/"), /mirror digest/],
  ["unverified download", text => text.replace(/bash "\$repo\/\.github\/scripts\/fetch-verified\.sh"[^\n]+/, 'curl "$JAR_URL" -o "$jar"'), /fetch-verified.sh/],
  ...["--network none", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges",
    "--tmpfs /tmp:rw,size=256m,noexec,nosuid,nodev"].map(flag =>
    [`missing ${flag}`, text => text.replace(flag, ""), /TLC sandbox/]),
]) {
  test(`formal checker refuses ${label}`, () => assert.throws(() => checkScript(patch(checker)), reason));
}

test("TLC refuses aliased repository and colon paths before creating directories", t => {
  const temp = mkdtempSync(join(tmpdir(), "formal-model-"));
  t.after(() => rmSync(temp, { recursive: true, force: true }));
  const repo = join(temp, "repo");
  mkdirSync(join(repo, "spec/formal"), { recursive: true });
  copyFileSync(join(root, checkerPath), join(repo, checkerPath));
  symlinkSync(repo, join(temp, "alias"));
  const colon = join(temp, "outside:ro");
  mkdirSync(colon);
  symlinkSync(colon, join(temp, "colon-alias"));

  for (const [path, reason] of [
    [join(temp, "alias", "new", "work"), /outside the repository/],
    [`${temp}/alias/spec/../work`, /outside the repository/],
    [join(temp, "colon-alias"), /must not contain ':'/],
  ]) {
    const result = runBash([join(repo, checkerPath), "lease"], {
      env: { ...process.env, TLA_WORK: path }, encoding: "utf8",
    });
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, reason);
  }
  for (const path of [join(repo, "new"), join(repo, "work"), join(colon, "tools"), join(colon, "state")]) {
    assert.equal(existsSync(path), false, `created ${path} before validation`);
  }
});
