// Behaviour of the secret-scan job's scan step and of the local hook (#596). The step's
// `run:` text is taken from ci.yml and executed under the preflight-checked Bash in a
// temporary git repository, with a stand-in gitleaks on PATH that records its arguments
// (always), or with the real pinned scanner when GITLEAKS_BIN names one (below). Secrets
// are made up at run time.
import assert from "node:assert/strict";
import { spawnSync } from "../process.mjs";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { randomBytes } from "node:crypto";
import { brotliCompressSync } from "node:zlib";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { bashPath, runBash } from "../bash-preflight.mjs";
import { CONFIG_FILE, EXTRAS, HOOK, RULES_IN_CANARY, SCAN_DIR, SKIPPED_AWS, ZEROS, commitAll, copy, entropy, fakes, gitEnv, git, makeRepo, pinOf, readCalls, scanStep } from "./secret-scan-lib.mjs";
import { root } from "./lib.mjs";

bashPath();

const SCRIPT = scanStep(copy()).run;
const REAL = process.env.GITLEAKS_BIN;
const stubEnv = {};

function runStep(repo, env, extra = {}) {
  const r = runBash(["--noprofile", "--norc", "-e", "-o", "pipefail", "-c", extra.script ?? SCRIPT], {
    cwd: repo.dir, encoding: "utf8", timeout: 120_000,
    env: { ...gitEnv(), PATH: `${repo.bin}:${process.env.PATH}`, STUB_LOG: repo.log, ...stubEnv, ...extra.stub, ...env },
  });
  return { ...r, calls: readCalls(repo.log) };
}
const withRepo = (fn, options) => {
  const repo = makeRepo(options);
  try { return fn(repo); } finally { repo.cleanup(); }
};
const prEnv = (repo, over = {}) => ({ EVENT_NAME: "pull_request", BASE_SHA: repo.c1, HEAD_SHA: repo.c3, BEFORE_SHA: "", AFTER_SHA: repo.c3, ...over });
const pushEnv = (repo, over = {}) => ({ EVENT_NAME: "push", BASE_SHA: "", HEAD_SHA: "", BEFORE_SHA: repo.c1, AFTER_SHA: repo.c3, ...over });
// The range scan (git) and the tree scan (dir ".") are the calls on "."; the others are canaries.
const rangeScan = calls => calls.filter(c => c.argv[0] === "git" && c.argv.at(-1) === ".");
const treeScan = calls => calls.filter(c => c.argv[0] === "dir" && c.argv.at(-1) === ".");
const extrasScan = calls => calls.filter(c => c.argv[0] === "dir" && c.argv.at(-1).endsWith("/extras"));
const canaryScans = calls => calls.filter(c => c.argv.at(-1) !== "." && !c.argv.at(-1).endsWith("/extras"));
const BASE_CONFIG = /\/base-config\.toml$/;
// What the stand-in saw of a file: secret-scan-dir.py's copy, which starts with a GIF line.
const content = copy => copy?.replace(/^GIF89a\n/, "");
const logOpts = call => call.argv.find(a => a.startsWith("--log-opts="));

// ---- ranges ----

test("a pull request is scanned over base..head with merge commits and binary-looking files included", () => withRepo(repo => {
  const r = runStep(repo, prEnv(repo));
  assert.equal(r.status, 0, r.stderr);
  const [range] = rangeScan(r.calls);
  assert.equal(logOpts(range), `--log-opts=-m --text ${repo.c1}..${repo.c3}`);
  assert.equal(range.argv[0], "git");
  assert.equal(range.argv.at(-1), ".");
}));

test("a push is scanned over before..after", () => withRepo(repo => {
  const r = runStep(repo, pushEnv(repo));
  assert.equal(r.status, 0, r.stderr);
  assert.equal(logOpts(rangeScan(r.calls)[0]), `--log-opts=-m --text ${repo.c1}..${repo.c3}`);
}));

for (const [label, before] of [["a new ref (all-zero before)", ZEROS], ["a force push whose old tip is gone", "1234567890abcdef1234567890abcdef12345678"]]) {
  test(`${label} is scanned from the whole history of the pushed commit`, () => withRepo(repo => {
    const r = runStep(repo, pushEnv(repo, { BEFORE_SHA: before }));
    assert.equal(r.status, 0, r.stderr);
    assert.equal(logOpts(rangeScan(r.calls)[0]), `--log-opts=-m --text ${repo.c3}`);
  }));
}

test("an empty range scans no history, still scans the tree, and says so", () => withRepo(repo => {
  const r = runStep(repo, prEnv(repo, { BASE_SHA: repo.c3 }));
  assert.equal(r.status, 0, r.stderr);
  assert.equal(rangeScan(r.calls).length, 0);
  assert.equal(treeScan(r.calls).length, 2, "the tree, with this checkout's config and the base's");
  assert.match(r.stdout, /holds no commits/);
}));

test("an unexpected event is refused", () => withRepo(repo => {
  for (const event of ["issue_comment", "pull_request_target", ""]) {
    const r = runStep(repo, prEnv(repo, { EVENT_NAME: event }));
    assert.equal(r.status, 1, event);
    assert.match(r.stderr, /unexpected event/);
    assert.equal(rangeScan(r.calls).length + treeScan(r.calls).length, 0);
  }
}));

const BAD_SHAS = [
  ["empty", ""], ["not hex", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"], ["short", "abc123"], ["upper case", "ABCDEF1234567890ABCDEF1234567890ABCDEF12"],
  ["a ref name", "main"], ["with options", "--all"], ["well formed but not in the checkout", "1234567890abcdef1234567890abcdef12345678"], ["with spaces", "abc def"],
];
for (const [label, bad] of BAD_SHAS) {
  test(`a pull request with a ${label} base or head sha fails before scanning history`, () => withRepo(repo => {
    for (const over of [{ BASE_SHA: bad }, { HEAD_SHA: bad }]) {
      const r = runStep(repo, prEnv(repo, over));
      assert.notEqual(r.status, 0, JSON.stringify(over));
      assert.equal(rangeScan(r.calls).length, 0);
      assert.equal(treeScan(r.calls).length, 0);
    }
  }));
}
for (const [label, bad] of BAD_SHAS.filter(([, v]) => v !== "1234567890abcdef1234567890abcdef12345678")) {
  test(`a push with a ${label} before sha fails closed`, () => withRepo(repo => {
    const r = runStep(repo, pushEnv(repo, { BEFORE_SHA: bad }));
    assert.notEqual(r.status, 0);
    assert.equal(rangeScan(r.calls).length, 0);
  }));
}
test("a push with a bad after sha fails closed", () => withRepo(repo => {
  for (const [, bad] of BAD_SHAS) assert.notEqual(runStep(repo, pushEnv(repo, { AFTER_SHA: bad })).status, 0, bad);
}));

// ---- the base's config and the scheduled scan (#603) ----

// secret-scan-dir.py hands the scanner the config as an absolute path.
const configOf = c => (BASE_CONFIG.test(c.config) ? "base" : c.config.endsWith(`/${CONFIG_FILE}`) ? CONFIG_FILE : c.config);
const configsOf = calls => [...new Set([...rangeScan(calls), ...extrasScan(calls), ...treeScan(calls)].map(configOf))];

test("a pull request is also scanned with the base's own config, read from its git objects", () => withRepo(repo => {
  // The head widens its config; the base's text is what the second pass reads.
  writeFileSync(join(repo.dir, CONFIG_FILE), `${readFileSync(join(repo.dir, CONFIG_FILE), "utf8")}\n# widened\n`);
  const head = commitAll(repo.dir, "widen");
  const r = runStep(repo, prEnv(repo, { HEAD_SHA: head }));
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(configsOf(r.calls), [".gitleaks.toml", "base"]);
  for (const scans of [rangeScan, extrasScan, treeScan]) assert.equal(scans(r.calls).length, 2);
  const base = r.calls.find(c => BASE_CONFIG.test(c.config ?? ""));
  assert.equal(base.config_text, git(repo.dir, "show", `${repo.c1}:${CONFIG_FILE}`) + "\n");
  assert.doesNotMatch(base.config_text, /# widened/);
  assert.match(r.stdout, new RegExp(`also scanning with the \\.gitleaks\\.toml of the base ${repo.c1}`));
}));

test("a push is also scanned with the config of the commit before it", () => withRepo(repo => {
  const r = runStep(repo, pushEnv(repo, { BEFORE_SHA: repo.c2 }));
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(configsOf(r.calls), [".gitleaks.toml", "base"]);
  assert.match(r.stdout, new RegExp(`of the base ${repo.c2}`));
}));

for (const [label, before] of [["a first push (all-zero before)", ZEROS], ["a forced push whose old tip is gone", "1234567890abcdef1234567890abcdef12345678"]]) {
  test(`${label} has no base and says it scans with this checkout's config only`, () => withRepo(repo => {
    const r = runStep(repo, pushEnv(repo, { BEFORE_SHA: before }));
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(configsOf(r.calls), [".gitleaks.toml"]);
    assert.match(r.stdout, /no base commit/);
  }));
}

test("a base without a .gitleaks.toml is scanned with this checkout's config and says so", () => withRepo(repo => {
  git(repo.dir, "rm", "-q", CONFIG_FILE);
  const base = commitAll(repo.dir, "no config");
  writeFileSync(join(repo.dir, CONFIG_FILE), readFileSync(join(root, CONFIG_FILE), "utf8"));
  const head = commitAll(repo.dir, "config again");
  const r = runStep(repo, prEnv(repo, { BASE_SHA: base, HEAD_SHA: head }));
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(configsOf(r.calls), [".gitleaks.toml"]);
  assert.match(r.stdout, new RegExp(`the base ${base} has no \\.gitleaks\\.toml`));
}));

for (const event of ["schedule", "workflow_dispatch"]) {
  test(`a ${event} run scans the whole history of origin/main and every tag, with tag messages`, () => withRepo(repo => {
    git(repo.dir, "update-ref", "refs/remotes/origin/main", repo.c3);
    git(repo.dir, "tag", "-a", "v0", "-m", "release message", repo.c2);
    const r = runStep(repo, { EVENT_NAME: event, BASE_SHA: "", HEAD_SHA: "", BEFORE_SHA: "", AFTER_SHA: repo.c3 }, { stub: { STUB_TREE: "1" } });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(logOpts(rangeScan(r.calls)[0]), `--log-opts=-m --text ${repo.c3} --tags`);
    assert.deepEqual(configsOf(r.calls), [".gitleaks.toml"]);
    const extras = extrasScan(r.calls)[0].tree;
    assert.match(extras["tags.txt"], /tag v0\nrelease message/);
    for (const message of ["config", "one", "two"]) assert.match(extras["messages.txt"], new RegExp(`\\n${message}\\n`));
    assert.match(r.stdout, /whole history of origin\/main and 1 tags/);
  }));
}

test("a scheduled run without origin/main in the checkout fails before scanning", () => withRepo(repo => {
  const r = runStep(repo, { EVENT_NAME: "schedule", BASE_SHA: "", HEAD_SHA: "", BEFORE_SHA: "", AFTER_SHA: repo.c3 });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /origin\/main is not in this checkout/);
  assert.equal(rangeScan(r.calls).length + treeScan(r.calls).length, 0);
}));

test("the extras of a pull request hold the messages and paths of its commits only", () => withRepo(repo => {
  const r = runStep(repo, prEnv(repo), { stub: { STUB_TREE: "1" } });
  assert.equal(r.status, 0, r.stderr);
  const extras = extrasScan(r.calls)[0].tree;
  assert.match(extras["messages.txt"], /\none\n/);
  assert.match(extras["messages.txt"], /\ntwo\n/);
  assert.doesNotMatch(extras["messages.txt"], /\nconfig\n/);
  assert.equal(content(extras["names.txt"]), "a.txt\nb.txt\n");
  assert.equal(extras["tags.txt"], undefined, "tag messages are the scheduled scan's");
}));

test("an extras canary that is not detected, or misses one source, fails the job before the real scans", () => withRepo(repo => {
  for (const stub of [{ STUB_CANARY_EXTRAS: "miss" }, ...["messages.txt", "tags.txt", "names.txt", "utf16/", "archives/"].map(s => ({ STUB_EXTRAS_SKIP: s }))]) {
    const r = runStep(repo, prEnv(repo), { stub });
    assert.equal(r.status, 1, JSON.stringify(stub));
    assert.match(r.stderr, /canary \(extras\)/);
    assert.equal(rangeScan(r.calls).length, 0);
  }
}));

test("a finding in the extras or under the base's config fails the job", () => withRepo(repo => {
  for (const stub of [{ STUB_SCAN_EXTRAS: "find" }, { STUB_SCAN_BASE: "find" }]) {
    const r = runStep(repo, prEnv(repo), { stub });
    assert.notEqual(r.status, 0, JSON.stringify(stub));
    assert.match(r.stdout, /finding rule=generic-api-key/);
  }
}));

// ---- canaries ----

test("a canary that is not detected fails the job, in dir mode and in git mode", () => withRepo(repo => {
  for (const mode of ["DIR", "GIT"]) {
    const r = runStep(repo, prEnv(repo), { stub: { [`STUB_CANARY_${mode}`]: "miss" } });
    assert.equal(r.status, 1, mode);
    assert.match(r.stderr, new RegExp(`canary \\(${mode.toLowerCase()}\\)`));
    assert.equal(rangeScan(r.calls).length, 0);
    assert.equal(treeScan(r.calls).length, 0);
  }
}));
for (const rule of RULES_IN_CANARY) {
  test(`a canary that misses ${rule} fails the job`, () => withRepo(repo => {
    const r = runStep(repo, prEnv(repo), { stub: { STUB_CANARY_SKIP: rule } });
    assert.equal(r.status, 1);
    assert.match(r.stderr, new RegExp(`rule ${rule} did not fire`));
    assert.equal(rangeScan(r.calls).length, 0);
  }));
}

// The options of a call: everything between the mode and the path, minus --log-opts, with the
// temporary report template path replaced.
const options = call => {
  const rest = call.argv.slice(1, -1).filter(a => !a.startsWith("--log-opts="));
  return rest.map((a, i) => (rest[i - 1] === "--report-template" ? "<template>" : a));
};

// The scanned directory a call stands for: secret-scan-dir.py scans pass NNNN of a copy.
const scanned = call => call.argv.at(-1).replace(/^.*\/secret-scan-dir-[^/]+\/\d{4}\//, "");
const REPORT = ["--report-format", "--report-template", "--report-path"];

test("the canaries use the same invocation form and options as the real scans", () => withRepo(repo => {
  const r = runStep(repo, prEnv(repo));
  const canaries = canaryScans(r.calls);
  // The dir canary's long file is cut into pieces, scanned in one call per pass.
  assert.deepEqual([...new Set(canaries.map(c => `${c.argv[0]} ${scanned(c).replace(/^.*\//, "")}`))], ["dir dir-canary", "git git-canary", "dir extras-canary"]);
  assert.ok(canaries.filter(c => scanned(c) === "dir-canary").length > 1, "the canary's long file is read in pieces");
  assert.equal(logOpts(canaries.find(c => c.argv[0] === "git")), "--log-opts=-m --text HEAD");
  // The same options everywhere, but the report: directory scans write the JSON report that
  // secret-scan-dir.py reads, git scans print with the template.
  const scanOptions = call => options(call).filter((a, i, all) => a !== "--config" && all[i - 1] !== "--config" && !REPORT.includes(a) && !REPORT.includes(all[i - 1]));
  const expected = scanOptions(rangeScan(r.calls)[0]);
  for (const call of [...canaries, ...rangeScan(r.calls), ...extrasScan(r.calls), ...treeScan(r.calls)]) {
    assert.deepEqual(scanOptions(call), expected);
    assert.equal(options(call).filter(a => a === "--config").length, 1);
    assert.equal(call.argv[call.argv.indexOf("--report-format") + 1], call.argv[0] === "dir" ? "json" : "template");
  }
  for (const call of canaries) assert.equal(configOf(call), CONFIG_FILE);
}));

test("the canary data is planted in a temporary directory and not left behind", () => withRepo(repo => {
  const r = runStep(repo, prEnv(repo));
  for (const call of canaryScans(r.calls)) assert.ok(!existsSync(call.argv.at(-1)), call.argv.at(-1));
  assert.deepEqual(git(repo.dir, "status", "--porcelain"), "");
}));

// ---- scans ----

test("the tree is scanned last, from a copy of the repository root", () => withRepo(repo => {
  const r = runStep(repo, prEnv(repo), { stub: { STUB_TREE: "1" } });
  assert.equal(r.status, 0, r.stderr);
  const last = r.calls.at(-1);
  assert.deepEqual([last.argv[0], last.argv.at(-1)], ["dir", "."]);
  assert.match(last.cwd, /\/secret-scan-dir-[^/]+\/0000\/tree$/);
  assert.deepEqual(Object.keys(last.tree).filter(f => !f.startsWith(".")).sort(), ["a.txt", "b.txt"], "the repository's files, at their own paths");
  assert.equal(treeScan(r.calls).length, 2);
}));

test("a finding in the history scan or the tree scan fails the job", () => withRepo(repo => {
  const history = runStep(repo, prEnv(repo), { stub: { STUB_SCAN_GIT: "find" } });
  assert.notEqual(history.status, 0);
  assert.match(history.stdout, /finding rule=generic-api-key/);
  assert.equal(treeScan(history.calls).length, 0, "the job ends at the first failure");
  const tree = runStep(repo, prEnv(repo), { stub: { STUB_SCAN_DIR: "find" } });
  assert.notEqual(tree.status, 0);
  assert.match(tree.stdout, /finding rule=generic-api-key/);
}));

test("a history scan that never reports scanned commits fails the job", () => withRepo(repo => {
  const r = runStep(repo, prEnv(repo), { stub: { STUB_COUNT: "0" } });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /did not report scanning any commits/);
}));

test("the reports name the rule, file, line and commit and never the matched text", () => withRepo(repo => {
  const r = runStep(repo, prEnv(repo));
  const template = rangeScan(r.calls)[0].template;
  assert.match(template, /RuleID.*File.*StartLine.*Commit/s);
  assert.doesNotMatch(template, /\.(Match|Secret|Line|Fingerprint|Context|Tags|Entropy|Message|Author|Email)\b/);
  assert.equal(new Set(r.calls.filter(c => c.template).map(c => c.template)).size, 1);
}));

// ---- a neutered step is noticed by its behaviour ----

// Runs a version of the step through the cases that must end in a failure, and the one that
// must end in success; returns what went wrong. The structural checks in secret-scan.test.mjs
// read the text; these read what it does.
function behaviourViolations(script) {
  return withRepo(repo => {
    const out = [];
    const must = (label, env, stub) => {
      const r = runStep(repo, env, { script, stub });
      if (r.status === 0) out.push(`${label} did not fail the job`);
    };
    const ok = runStep(repo, prEnv(repo), { script });
    if (ok.status !== 0) out.push(`the clean case fails: ${ok.stderr.slice(0, 200)}`);
    must("a dir canary that is not detected", prEnv(repo), { STUB_CANARY_DIR: "miss" });
    must("a dir canary that misses the key across a read boundary", prEnv(repo), { STUB_CANARY_LONG: "miss" });
    must("a git canary that is not detected", prEnv(repo), { STUB_CANARY_GIT: "miss" });
    for (const rule of RULES_IN_CANARY) must(`a canary that misses ${rule}`, prEnv(repo), { STUB_CANARY_SKIP: rule });
    must("a finding in the history", prEnv(repo), { STUB_SCAN_GIT: "find" });
    must("a finding in the tree", prEnv(repo), { STUB_SCAN_DIR: "find" });
    must("a history scan with no commit count", prEnv(repo), { STUB_COUNT: "0" });
    must("a history scan whose git log failed", prEnv(repo), { STUB_GIT_ERR: "1" });
    must("an empty base sha", prEnv(repo, { BASE_SHA: "" }));
    must("an empty head sha", prEnv(repo, { HEAD_SHA: "" }));
    must("an unknown base sha", prEnv(repo, { BASE_SHA: "1234567890abcdef1234567890abcdef12345678" }));
    must("a malformed before sha", pushEnv(repo, { BEFORE_SHA: "main" }));
    must("an unexpected event", prEnv(repo, { EVENT_NAME: "issue_comment" }));
    must("an extras canary that is not detected", prEnv(repo), { STUB_CANARY_EXTRAS: "miss" });
    for (const source of ["messages.txt", "tags.txt", "names.txt", "utf16/", "archives/"]) must(`an extras canary that misses ${source}`, prEnv(repo), { STUB_EXTRAS_SKIP: source });
    must("a finding in the extras", prEnv(repo), { STUB_SCAN_EXTRAS: "find" });
    must("a finding under the base's config only", prEnv(repo), { STUB_SCAN_BASE: "find" });
    must("a finding under the base's config on a push", pushEnv(repo), { STUB_SCAN_BASE: "find" });
    must("a scheduled scan without origin/main", { ...prEnv(repo), EVENT_NAME: "schedule" });
    const calls = readCalls(repo.log);
    if (!calls.some(c => c.argv[0] === "dir" && c.argv.at(-1) === ".")) out.push("the tree is never scanned");
    // A head that widens its config (the stand-in then finds nothing under that config) must
    // still fail under the base's config, which lacks the widening.
    writeFileSync(join(repo.dir, CONFIG_FILE), `${readFileSync(join(repo.dir, CONFIG_FILE), "utf8")}\n# widened\n`);
    const widened = commitAll(repo.dir, "widen");
    must("a config widened by the change itself", prEnv(repo, { HEAD_SHA: widened }), { STUB_FIND_UNLESS: "# widened" });
    return out;
  });
}

const stepText = () => SCRIPT;
const BEHAVIOUR_MUTATIONS = [
  // Two guards each (three for the dir canary, whose read-boundary check also fails): a canary
  // that finds nothing both exits and leaves the checks nothing to read.
  ["the dir canary's exit and checks removed", t => t.replace(/(canary \(dir\): nothing was detected[^\n]*\n)\s*exit 1/, "$1").replace("expect_rules dir", "true dir").replace('grep -q "finding rule=aws-access-token file=${work}/dir-canary/long.txt line=4630 " <<<"${report}" ||', "true ||")],
  ["the git canary's exit and rule check removed", t => t.replace(/(canary \(git\): nothing was detected[^\n]*\n)\s*exit 1/, "$1").replace("expect_rules git", "true git")],
  ["only the dir canary's exit removed (the rule check still fails the job)", t => t.replace(/(canary \(dir\): nothing was detected[^\n]*\n)\s*exit 1/, "$1"), true],
  ["the canary rule check made a no-op", t => t.replace('grep -q "finding rule=${rule} " <<<"$2" ||', "true ||")],
  ["the canary rule check never run", t => t.replace("expect_rules dir", "true dir").replace("expect_rules git", "true git")],
  ["the canary rule list shortened", t => t.replace("omg-url-credentials generic-api-key private-key", "generic-api-key")],
  ["the range scan's status ignored", t => t.replace('[ "${status}" -eq 0 ] || exit "${status}"', "true")],
  ["the scanner error check removed", t => t.replace(/\n\s*if grep -Eq '\(\^\| \)\(ERR\|FTL\) '[^\n]*/, "")],
  ["the commit count check removed", t => t.replace(/grep -Eq '\[0-9\]\+ commits scanned'[^\n]*\n/, "")],
  ["sha validation made a no-op", t => t.replace('[[ "$1" =~ ^[0-9a-f]{40}$ ]] && git cat-file -e "$1^{commit}" 2>/dev/null', "true")],
  ["the tree scan removed", t => t.replace(/\n\s*python3 -I "\$\{scandir\}" gitleaks "\$\{common\[@\]\}" --config "\$\{config\}" \.\n/, "\n")],
  ["the base config never added", t => t.replace(/\n\s*configs\+=\("\$\{work\}\/base-config\.toml"\)/, "")],
  ["the base config taken from the head", t => t.replace('git cat-file blob "${base}:.gitleaks.toml"', 'git cat-file blob "HEAD:.gitleaks.toml"')],
  ["the push base not used", t => t.replace('range="${BEFORE_SHA}..${AFTER_SHA}"; base="${BEFORE_SHA}";', 'range="${BEFORE_SHA}..${AFTER_SHA}";')],
  ["the extras scan removed", t => t.replace(/\n\s*python3 -I "\$\{scandir\}" gitleaks "\$\{common\[@\]\}" --config "\$\{config\}" "\$\{work\}\/extras"/, "")],
  ["the read-boundary canary check removed", t => t.replace('grep -q "finding rule=aws-access-token file=${work}/dir-canary/long.txt line=4630 " <<<"${report}" ||', "true ||")],
  ["the extras canary's exit removed", t => t.replace(/(canary \(extras\): nothing was detected[^\n]*\n)\s*exit 1/, "$1").replace('grep -q "finding rule=aws-access-token file=${work}/extras-canary/${source}" <<<"${report}" ||', "true ||")],
  ["the extras canary's source check removed", t => t.replace('grep -q "finding rule=aws-access-token file=${work}/extras-canary/${source}" <<<"${report}" ||', "true ||")],
  ["the scheduled range check removed", t => t.replace("'refs/remotes/origin/main^{commit}'", "'HEAD^{commit}'")],
  ["the event check removed", t => t.replace(/\*\)\n\s*echo "unexpected event \$\{EVENT_NAME\}" >&2\n\s*exit 1/, "*)\n              range=HEAD")],
  ["the empty base accepted", t => t.replace('is_commit "${BASE_SHA}" ||', 'true ||')],
];

test("the real step passes its behavioural checks", () => assert.deepEqual(behaviourViolations(stepText()), []));
for (const [label, mutate, redundant] of BEHAVIOUR_MUTATIONS) {
  test(`a step with ${label} is ${redundant ? "still safe" : "noticed by its behaviour"}`, () => {
    const mutated = mutate(stepText());
    assert.notEqual(mutated, stepText(), "the mutation changed the step");
    assert.equal(behaviourViolations(mutated).length > 0, !redundant);
  });
}

// ---- the real scanner ----
// These run when GITLEAKS_BIN names the pinned gitleaks (npm run test:supply-chain with
// GITLEAKS_BIN=/path/to/gitleaks). They are not registered otherwise: the CI job proves the
// same with its canaries, which run the real scanner in git mode with a -diff file. To run
// them in CI, fetch the pinned release with fetch-verified.sh in the `web` job and export
// GITLEAKS_BIN before `npm run test:supply-chain`.
if (REAL) {
  const version = spawnSync(REAL, ["version"], { encoding: "utf8" }).stdout.trim();
  test("GITLEAKS_BIN is the pinned scanner", () => assert.equal(version, pinOf(copy().jobs["secret-scan"]).version));

  const real = fn => () => withRepo(fn, { real: REAL });
  const failsWith = (r, rule) => {
    assert.notEqual(r.status, 0, r.stderr);
    assert.match(r.stdout, new RegExp(`finding rule=${rule} `));
  };
  const noLeak = (r, ...values) => {
    for (const v of values) for (const piece of [v, v.slice(4, 30)]) { assert.ok(!r.stdout.includes(piece) && !r.stderr.includes(piece), "a secret reached the log"); }
  };

  test("real: every made-up AWS key is reported, and the skipped shapes the generator avoids are not", () => {
    const dir = mkdtempSync(join(tmpdir(), "secret-scan-aws-"));
    try {
      // 20,000 keys (a 1-in-6,000 skip shows in nearly every run), twenty to a small file:
      // the made-up keys are under test, not the scanner's handling of large files.
      const keys = Array.from({ length: 20_000 }, () => fakes.aws());
      mkdirSync(join(dir, "made"));
      for (let i = 0; i < keys.length; i += 20) writeFileSync(join(dir, "made", `k${i}.txt`), keys.slice(i, i + 20).map(k => `aws = ${k}\n`).join(""));
      // A fresh key beside the skipped shapes: the scan of that directory found it, so the
      // shapes' absence is the rule's doing, not an empty scan.
      const control = fakes.aws();
      mkdirSync(join(dir, "skipped"));
      writeFileSync(join(dir, "skipped", "k.txt"), [...SKIPPED_AWS, control].map(k => `aws = ${k}\n`).join(""));
      const reported = sub => {
        const report = join(dir, `${sub}.json`);
        spawnSync(REAL, ["dir", join(dir, sub), "--config", join(root, CONFIG_FILE), "--no-banner", "--log-level", "error", "--report-format", "json", "--report-path", report], { encoding: "utf8" });
        return new Set(JSON.parse(readFileSync(report, "utf8")).filter(f => f.RuleID === "aws-access-token").map(f => f.Secret));
      };
      const made = reported("made");
      // Made up, and not reported: they may be named, with what the scanner checks.
      const missed = keys.filter(k => !made.has(k)).map(k => `${k} (entropy ${entropy(k).toFixed(4)})`);
      assert.deepEqual(missed, [], "made-up keys the scanner did not report");
      const skipped = reported("skipped");
      assert.ok(skipped.has(control), "the fresh key beside the skipped shapes was not reported");
      assert.equal(SKIPPED_AWS.filter(k => skipped.has(k)).length, 0, "a skipped shape was reported: the generator's rule is out of date");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // ---- read boundaries (#944) ----
  // The pinned gitleaks reads 100,000 bytes, then up to 25,000 more for a blank line, and
  // cuts mid-line without one: a key across the cut is in neither part. In a plain file the
  // first cut is at byte 125,000; inside an archive or a decompressed stream it falls where
  // the decompressor's reads end. So a plain file holds one key across byte 125,000, and the
  // others hold a made-up key on every line (no blank line), every one of which is reported.
  const FILLER = "x = abcdefghijklmnopqrstuv\n"; // 27 bytes, like "aws = <20-character key>\n"
  const acrossTheCut = key => `${FILLER.repeat(4629)}aws = ${key}\n${FILLER.repeat(200)}`; // the key at bytes 124,989-125,008, line 4630
  const keyLines = n => Array.from({ length: n }, () => `aws = ${fakes.aws()}\n`).join("");
  // The lines reported for the files whose printed name matches `file`.
  const linesOf = (stdout, file) => new Set([...stdout.matchAll(/^finding rule=aws-access-token file=(.*) line=(\d+) commit=/gm)].filter(m => file.test(m[1])).map(m => Number(m[2])));
  const allLines = n => Array.from({ length: n }, (_, i) => i + 1);
  // Only the tree is scanned: the change's commits are the base, so the range is empty.
  const treeOnly = (repo, head) => prEnv(repo, { BASE_SHA: head, HEAD_SHA: head, AFTER_SHA: head });

  test("real: a key across a read boundary in a tracked file is found by the tree scan, at its line (#944)", real(repo => {
    const key = fakes.aws();
    writeFileSync(join(repo.dir, "big.txt"), acrossTheCut(key));
    const head = commitAll(repo.dir, "big");
    const r = runStep(repo, treeOnly(repo, head));
    assert.match(r.stdout, /range .* holds no commits/);
    failsWith(r, "aws-access-token");
    assert.match(r.stdout, /^finding rule=aws-access-token file=big\.txt line=4630 commit=$/m);
    noLeak(r, key);
  }));

  test("real: keys across read boundaries inside one very long line are found, on that line (#944)", real(repo => {
    const [key, cut] = [fakes.aws(), fakes.aws()];
    // One line of 200 KB, no newline: one key across byte 125,000 (gitleaks' own cut) and one
    // across byte 98,304 (where secret-scan-dir.py cuts the line into its first piece).
    const words = n => "word ".repeat(n / 5);
    writeFileSync(join(repo.dir, "minified.txt"), `${words(98_290)}aws ${cut} ${words(26_670)}aws ${key} ${words(75_000)}`);
    const text = readFileSync(join(repo.dir, "minified.txt"), "utf8");
    assert.ok(text.indexOf(cut) < 98_304 && text.indexOf(cut) + 20 > 98_304 && text.indexOf(key) < 125_000 && text.indexOf(key) + 20 > 125_000);
    const head = commitAll(repo.dir, "minified");
    const r = runStep(repo, treeOnly(repo, head));
    failsWith(r, "aws-access-token");
    assert.equal([...r.stdout.matchAll(/^finding rule=aws-access-token file=minified\.txt line=1 commit=$/gm)].length, 2, "both keys, on line 1");
    noLeak(r, key, cut);
  }));

  test("real: every file-name part that hides a plain file from gitleaks dir is renamed by secret-scan-dir.py (#944)", () => {
    // gitleaks dir reads nothing of a plain file whose name contains an archive extension.
    // Every part of one to three letters or digits is tried on the pinned scanner; the ones
    // that hide a file must all be in the script's HIDING list.
    const dir = mkdtempSync(join(tmpdir(), "secret-scan-names-"));
    try {
      const key = fakes.aws();
      const chars = "abcdefghijklmnopqrstuvwxyz0123456789";
      const parts = [...chars];
      for (const a of chars) for (const b of chars) { parts.push(a + b); for (const c of chars) parts.push(a + b + c); }
      // Each part inside a name (n.<part>.txt) and at its end (f.<part>).
      mkdirSync(join(dir, "in"));
      for (const part of parts) {
        writeFileSync(join(dir, "in", `n.${part}.txt`), `aws = ${key}\n`);
        writeFileSync(join(dir, "in", `f.${part}`), `aws = ${key}\n`);
      }
      const report = join(dir, "report.json");
      const scan = spawnSync(REAL, ["dir", join(dir, "in"), "--config", join(root, CONFIG_FILE), "--no-banner", "--no-color", "--log-level", "debug", "--report-format", "json", "--report-path", report], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
      const read = new Set(JSON.parse(readFileSync(report, "utf8")).map(f => f.File.replace(/^.*\//, "")));
      // Files the scanner skips on purpose by its global path allowlist (images, executables):
      // read or not, a rename changes nothing about them.
      for (const m of scan.stderr.matchAll(/skipping file: global allowlist path=\S*\/([^/\s]+)/g)) read.add(m[1]);
      const script = readFileSync(join(root, SCAN_DIR), "utf8");
      const list = name => [...script.match(new RegExp(`^${name} = \\(([^)]*)\\)`, "m"))[1].matchAll(/"([^"]+)"/g)].map(m => m[1]);
      const [hiding, final] = [list("HIDING"), list("FINAL")];
      // What hidden_by_name in the script decides for an ASCII name.
      const renamed = name => hiding.some(h => name.includes(h)) || final.some(f => name.endsWith(f));
      const unread = parts.flatMap(p => [`n.${p}.txt`, `f.${p}`]).filter(name => !read.has(name));
      assert.ok(unread.length > 0, "the control: some parts hide a file");
      assert.deepEqual(unread.filter(name => !renamed(name)), [], "names that hide a file and that the script would not rename");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("real: every key of an archive member, and a plain file named like an archive, are found by the tree scan (#944)", real(repo => {
    const lines = 5000;
    // The member's text goes through a file: one argument may not pass 128 KiB.
    writeFileSync(join(repo.base, "member.txt"), keyLines(lines));
    pyWrite(repo.dir, `
import io, sys, tarfile
dir, text = sys.argv[1], open(sys.argv[2], "rb").read()
with tarfile.open(f"{dir}/bundle.tar.gz", "w:gz") as t:
    info = tarfile.TarInfo("creds.txt"); info.size = len(text); t.addfile(info, io.BytesIO(text))
`, join(repo.base, "member.txt"));
    // gitleaks dir reads nothing of a plain file named with an archive extension.
    const key = fakes.aws();
    writeFileSync(join(repo.dir, "notes.gz.txt"), `aws = ${key}\n`);
    const head = commitAll(repo.dir, "archive and archive-like name");
    const r = runStep(repo, treeOnly(repo, head));
    failsWith(r, "aws-access-token");
    assert.deepEqual([...linesOf(r.stdout, /^bundle\.tar\.gz!creds\.txt$/)].sort((x, y) => x - y), allLines(lines), "every line of the member");
    assert.match(r.stdout, /^finding rule=aws-access-token file=notes\.gz\.txt line=1 commit=$/m, "the file named like an archive");
    noLeak(r, key);
  }));

  test("real: a file that starts with a signature, UTF-16 in a zip, a zlib stream, a long key block and a path rule are found by the tree scan (#944)", real(repo => {
    // gitleaks dir reads nothing of a file whose first bytes look like a PDF or a zip (so
    // nothing of a piece that happens to start so), no UTF-16 inside an archive, and splits
    // a key block wider than a piece's overlap.
    const keys = Array.from({ length: 3 }, () => fakes.aws());
    writeFileSync(join(repo.dir, "signed.txt"), `%PDF-1.7\naws = ${keys[0]}\n`);
    pyWrite(repo.dir, `
import sys, zipfile, zlib
dir, key, other = sys.argv[1], sys.argv[2], sys.argv[3]
with zipfile.ZipFile(f"{dir}/wide.zip", "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("wide.txt", ("\\ufeffaws = " + key + "\\n").encode("utf-16-le"))
open(f"{dir}/data.zz", "wb").write(zlib.compress(("aws = " + other + "\\n").encode()))
`, keys[1], keys[2]);
    // A made-up PEM block of about 18 KiB, across the end of the first piece.
    const body = Array.from({ length: 290 }, (_, i) => `${"QUJD".repeat(15)}${String(i).padStart(4, "0")}`).join("\n");
    writeFileSync(join(repo.dir, "key.txt"), `${"z".repeat(90_000)}\n-----BEGIN ${"PRIVATE"} KEY-----\n${body}\n-----END ${"PRIVATE"} KEY-----\n`);
    // A rule on the path alone (the default pkcs12-file) reports line 0.
    writeFileSync(join(repo.dir, "store.p12"), "made up\n");
    const head = commitAll(repo.dir, "signatures");
    const r = runStep(repo, treeOnly(repo, head));
    failsWith(r, "aws-access-token");
    for (const [label, line] of [["signed.txt", 2], ["wide.zip!wide.txt", 1], ["data.zz!data", 1]]) {
      assert.ok(linesOf(r.stdout, new RegExp(`^${label.replaceAll(".", "\\.")}$`)).has(line), label);
    }
    assert.match(r.stdout, /^finding rule=private-key file=key\.txt line=2 commit=$/m, "the key block across a piece's end");
    assert.match(r.stdout, /^finding rule=pkcs12-file file=store\.p12 line=0 commit=$/m, "a rule on the path alone");
    noLeak(r, ...keys);
  }));

  test("real: bzip2 and xz, encoded runs past a piece's end, path rules in archives, bytes after an archive, NUL-padded text and an ignore file are all handled by the tree scan (#944)", real(repo => {
    const k = () => fakes.aws();
    const keys = {};
    const put = (name, key) => { keys[name] = key; return key; };
    // Compressed single files and a compressed tar.
    pyWrite(repo.dir, `
import bz2, io, lzma, sys, tarfile
dir, a, b, c = sys.argv[1:5]
open(f"{dir}/one.bz2", "wb").write(bz2.compress(("aws = " + a + "\\n").encode()))
open(f"{dir}/one.xz", "wb").write(lzma.compress(("aws = " + b + "\\n").encode()))
raw = io.BytesIO()
with tarfile.open(fileobj=raw, mode="w") as t:
    text = ("aws = " + c + "\\n").encode(); info = tarfile.TarInfo("inner.txt"); info.size = len(text); t.addfile(info, io.BytesIO(text))
open(f"{dir}/pack.tar.bz2", "wb").write(bz2.compress(raw.getvalue()))
`, put("one.bz2!one", k()), put("one.xz!one", k()), put("pack.tar.bz2!inner.txt", k()));
    // A base64 or hex run on one line, behind 0 to 3 separators, with the key encoded past
    // byte 98,304, where the line is cut into its first piece.
    const filler = "lorem ipsum ".repeat(6700);
    for (const offset of [0, 1, 2, 3]) {
      const key = put(`b64-${offset}.txt`, k());
      writeFileSync(join(repo.dir, `b64-${offset}.txt`), `${";".repeat(offset)}${Buffer.from(`${filler}aws = ${key} ${filler.slice(0, 40_000)}`).toString("base64")}\n`);
    }
    const hexKey = put("hex-1.txt", k());
    writeFileSync(join(repo.dir, "hex-1.txt"), `;${Buffer.from(`${filler.slice(0, 50_000)}aws = ${hexKey} ${filler.slice(0, 30_000)}`).toString("hex")}\n`);
    // A rule on a file's name (nuget.config) inside a zip; text after a zip's end.
    const password = `${"Xk9mQ2vZ"}${"r7pLw4"}`;
    pyWrite(repo.dir, `
import sys, zipfile
dir, password, tail = sys.argv[1:4]
with zipfile.ZipFile(f"{dir}/nuget.zip", "w") as z:
    z.writestr("cfg/nuget.config", '<configuration><packageSourceCredentials><feed><add key="ClearTextPassword" value="' + password + '" /></feed></packageSourceCredentials></configuration>\\n')
with zipfile.ZipFile(f"{dir}/app.zip", "w") as z:
    z.writestr("a.txt", "nothing\\n")
open(f"{dir}/app.zip", "ab").write(("\\naws = " + tail + "\\n").encode())
`, password, put("app.zip", k()));
    // ASCII then UTF-16LE without a byte order mark; UTF-32LE with one.
    writeFileSync(join(repo.dir, "header.dat"), Buffer.concat([Buffer.from("HEADER v1\n"), Buffer.from(`aws = ${put("header.dat", k())}\n`, "utf16le")]));
    const wide32 = `﻿aws = ${put("wide32.txt", k())}\n`;
    writeFileSync(join(repo.dir, "wide32.txt"), Buffer.from([...wide32].flatMap(ch => [ch.codePointAt(0) & 0xff, (ch.codePointAt(0) >> 8) & 0xff, 0, 0])));
    // Members named like files the scanner's path allowlist skips, and one with a long name:
    // in an archive, nothing excused them before, and nothing does now.
    pyWrite(repo.dir, `
import sys, zipfile
dir, lock, mod, long = sys.argv[1:5]
with zipfile.ZipFile(f"{dir}/vendored.zip", "w") as z:
    z.writestr("package-lock.json", "aws = " + lock + "\\n")
    z.writestr("node_modules/x/a.js", "aws = " + mod + "\\n")
    z.writestr("d/" + "n" * 300 + ".txt", "aws = " + long + "\\n")
`, put("vendored.zip!package-lock.json", k()), put("vendored.zip!node_modules/x/a.js", k()), put(`vendored.zip!d/${"n".repeat(300)}.txt`, k()));
    // A base64 run after "=", with the key encoded past byte 98,304.
    writeFileSync(join(repo.dir, "assign.env"), `DATA=${Buffer.from(`${filler}aws = ${put("assign.env", k())} ${filler.slice(0, 40_000)}`).toString("base64")}\n`);
    // An ignore file aimed at a copy's line: it must not silence the original.
    writeFileSync(join(repo.dir, "ignored.txt"), `aws = ${put("ignored.txt", k())}\n`);
    writeFileSync(join(repo.dir, ".gitleaksignore"), "ignored.txt:aws-access-token:1\nignored.txt:aws-access-token:2\n");
    const head = commitAll(repo.dir, "formats");
    const r = runStep(repo, treeOnly(repo, head));
    failsWith(r, "aws-access-token");
    const lines = [...r.stdout.matchAll(/^finding rule=aws-access-token file=(.*) line=\d+ commit=$/gm)].map(m => m[1]);
    const reported = new Set(lines);
    assert.deepEqual(Object.keys(keys).filter(name => !reported.has(name)), [], "files whose key was not reported");
    assert.equal(lines.filter(name => name === "header.dat").length, 1, "a key read in two copies of one file is printed once");
    assert.match(r.stdout, /^finding rule=nuget-config-password file=nuget\.zip!cfg\/nuget\.config line=1 commit=$/m, "a rule on a name inside an archive");
    noLeak(r, ...Object.values(keys), password);
  }));

  test("real: allowlist-shaped names in archives, encoded runs in any context, concatenated archives and text before a zip are found by the tree scan (#944)", real(repo => {
    const keys = {};
    const put = (name, key) => { keys[name] = key; return key; };
    const k = () => fakes.aws();
    // Names a path allowlist would skip once copied (a folder named like a binary, a name
    // left after the compression suffix), and archives the reader stops early in.
    writeFileSync(join(repo.base, "texts.json"), JSON.stringify({ env: `aws = ${put("r.zip!a.bin/.env", k())}\n`, pdf: `aws = ${put("dump.pdf.gz!dump.pdf", k())}\n`,
      second: `aws = ${put("two.tar.gz!two.tar", k())}\n` }));
    pyWrite(repo.dir, `
import gzip, io, json, sys, tarfile, zipfile
dir, texts = sys.argv[1], json.load(open(sys.argv[2]))
with zipfile.ZipFile(f"{dir}/r.zip", "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("a.bin/.env", texts["env"])
open(f"{dir}/dump.pdf.gz", "wb").write(gzip.compress(texts["pdf"].encode()))
def tgz(name, text):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as t:
        info = tarfile.TarInfo(name); info.size = len(text); t.addfile(info, io.BytesIO(text))
    return gzip.compress(raw.getvalue())
open(f"{dir}/two.tar.gz", "wb").write(tgz("a.txt", b"nothing\\n") + tgz("b.txt", texts["second"].encode()))
`, join(repo.base, "texts.json"));
    // Encoded runs whose context offsets them (a two-letter JSON key, a backtick, hex after a
    // quote), each long enough to be cut into pieces.
    const filler = "lorem ipsum ".repeat(6700);
    const b64 = key => Buffer.from(`${"z".repeat(300)}\naws = ${key}\n${filler.slice(0, 75_000)}`).toString("base64");
    writeFileSync(join(repo.dir, "kk.json"), `{"kk":"${b64(put("kk.json", k()))}"}\n`);
    writeFileSync(join(repo.dir, "tick.go"), `v := \`${b64(put("tick.go", k()))}\`\n`);
    const hex = key => Buffer.from(`${"z".repeat(301)}\naws = ${key}\n${filler.slice(0, 50_000)}`).toString("hex");
    writeFileSync(join(repo.dir, "quoted.hex"), `"${hex(put("quoted.hex", k()))}"\n`);
    // UTF-16 text with a zip after it.
    pyWrite(repo.dir, `
import io, sys, zipfile
dir, key = sys.argv[1], sys.argv[2]
inner = io.BytesIO()
with zipfile.ZipFile(inner, "w") as z: z.writestr("x.txt", "nothing\\n")
open(f"{dir}/wide-then-zip.dat", "wb").write(("\\ufeffaws = " + key + "\\n").encode("utf-16-le") + inner.getvalue())
`, put("wide-then-zip.dat", k()));
    const head = commitAll(repo.dir, "contexts");
    const r = runStep(repo, treeOnly(repo, head));
    failsWith(r, "aws-access-token");
    const reported = new Set([...r.stdout.matchAll(/^finding rule=aws-access-token file=(.*) line=\d+ commit=$/gm)].map(m => m[1]));
    assert.deepEqual(Object.keys(keys).filter(name => !reported.has(name)), [], "files whose key was not reported");
    noLeak(r, ...Object.values(keys));
  }));

  test("real: hex after a run character, a tar member of a type Python does not know, and a long key in a file read whole are found by the tree scan (#944)", real(repo => {
    const keys = {};
    const put = (name, key) => { keys[name] = key; return key; };
    // Hex one byte into a base64 run, the key past the first piece: only a piece cut an even
    // number of bytes from the hex run's start decodes it.
    const filler = "lorem ipsum ".repeat(9000);
    const hex = key => Buffer.from(`${filler.slice(0, 60_000)}\naws = ${key}\n${filler.slice(0, 40_000)}`).toString("hex");
    for (const prefix of ["k", "kkk"]) writeFileSync(join(repo.dir, `${prefix}.hex`), `${prefix}${hex(put(`${prefix}.hex`, fakes.aws()))}\n`);
    // A tar member of type Z (Go reads it as a file) holding a gzip.
    pyWrite(repo.dir, `
import gzip, io, sys, tarfile
inner = gzip.compress(sys.argv[2].encode())
info = tarfile.TarInfo("a.gz"); info.size = len(inner); info.type = b"Z"
out = io.BytesIO()
with tarfile.open(fileobj=out, mode="w") as t: t.addfile(info, io.BytesIO(inner))
open(f"{sys.argv[1]}/typed.tar", "wb").write(out.getvalue())
`, `aws = ${put("typed.tar!a.gz!a", fakes.aws())}\n`);
    // A private key of about 35 KB, longer than the overlap, in a file of 99,900 bytes,
    // which gitleaks reads whole.
    const line = "x = abcdefghijklmnopqrstuv\n";
    const body = Array.from({ length: 540 }, () => randomBytes(48).toString("base64")).join("\n");
    const pem = ["-----BEGIN", " PRIVATE KEY-----\n", body, "\n-----END", " PRIVATE KEY-----\n"].join("");
    const before = line.repeat(Math.floor(64_000 / line.length));
    const file = before + pem + line.repeat(Math.floor((99_900 - before.length - pem.length) / line.length));
    assert.ok(file.length <= 99_993 && file.length > 98_304, file.length);
    writeFileSync(join(repo.dir, "long-key.txt"), file);
    const head = commitAll(repo.dir, "contexts");
    const r = runStep(repo, treeOnly(repo, head));
    failsWith(r, "aws-access-token");
    const reported = new Set([...r.stdout.matchAll(/^finding rule=aws-access-token file=(.*) line=\d+ commit=$/gm)].map(m => m[1]));
    assert.deepEqual(Object.keys(keys).filter(name => !reported.has(name)), [], "files whose key was not reported");
    assert.match(r.stdout, /^finding rule=private-key file=long-key\.txt line=\d+ commit=$/m);
    noLeak(r, ...Object.values(keys));
  }));

  test("real: tar entries as Go's reader gives them, and archive names matched anywhere, are found by the tree scan (#944)", real(repo => {
    // Each key is compressed, so the archive's own bytes do not show it: only reading the
    // entry the way gitleaks does finds it.
    const keys = {};
    const put = (name, key) => { keys[name] = key; return key; };
    writeFileSync(join(repo.base, "keys.json"), JSON.stringify({
      x: `aws = ${put("x.tar!inner.zip!k.txt", fakes.aws())}\n`, g: `aws = ${put("gs.tar!s.gz!s", fakes.aws())}\n`,
      v7: `aws = ${put("old.tar.txt!s.gz!s", fakes.aws())}\n`, zz: `aws = ${put("a.zz.txt!a.zz.txt", fakes.aws())}\n`,
    }));
    pyWrite(repo.dir, `
import gzip, io, json, sys, tarfile, zipfile, zlib
dir, keys = sys.argv[1], json.load(open(sys.argv[2]))
pad = lambda b: b + bytes(-len(b) % 512)
def header(name, size, kind):
    info = tarfile.TarInfo(name); info.size = size; info.type = kind
    return info.tobuf(tarfile.USTAR_FORMAT)
def v7_header(name, size):
    block = bytearray(512); block[:len(name)] = name
    for at, value in ((100, b"0000644\\0"), (108, b"0000000\\0"), (116, b"0000000\\0"), (124, b"%011o\\0" % size), (136, b"%011o\\0" % 0)):
        block[at:at + len(value)] = value
    block[148:156], block[156] = b" " * 8, ord("0")
    block[148:156] = b"%06o\\0 " % sum(block)
    return bytes(block)
# A member of type X (Python: Solaris pax metadata; Go: a file) holding a zip after a NUL.
inner = io.BytesIO()
with zipfile.ZipFile(inner, "w", zipfile.ZIP_DEFLATED) as z: z.writestr("k.txt", keys["x"])
member = b"\\0" + inner.getvalue()
open(f"{dir}/x.tar", "wb").write(header("inner.zip", len(member), b"X") + pad(member) + header("other.txt", 6, b"0") + pad(b"hello\\n") + bytes(1024))
# A global pax size of 0 (Python applies it to every member; Go to none).
out = io.BytesIO()
with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT, pax_headers={"size": "0"}) as t:
    body = gzip.compress(keys["g"].encode()); info = tarfile.TarInfo("s.gz"); info.size = len(body); t.addfile(info, io.BytesIO(body))
open(f"{dir}/gs.tar", "wb").write(out.getvalue())
# A V7 tar (no ustar mark) named with ".tar" inside its name.
body = gzip.compress(keys["v7"].encode())
open(f"{dir}/old.tar.txt", "wb").write(v7_header(b"s.gz", len(body)) + pad(body) + bytes(1024))
# zlib named with ".zz" inside its name.
open(f"{dir}/a.zz.txt", "wb").write(zlib.compress(keys["zz"].encode()))
`, join(repo.base, "keys.json"));
    const head = commitAll(repo.dir, "tars");
    const r = runStep(repo, treeOnly(repo, head));
    failsWith(r, "aws-access-token");
    const reported = new Set([...r.stdout.matchAll(/^finding rule=aws-access-token file=(.*) line=\d+ commit=$/gm)].map(m => m[1]));
    assert.deepEqual(Object.keys(keys).filter(name => !reported.has(name)), [], "files whose key was not reported");
    noLeak(r, ...Object.values(keys));
  }));

  test("real: compressed data with text after it fails the scan, naming it (#944)", real(repo => {
    // gzip stops at the end of its members; what follows is neither compressed nor read as
    // text by the scanner, so the scan stops rather than skip it.
    pyWrite(repo.dir, `
import gzip, sys
open(f"{sys.argv[1]}/after.gz", "wb").write(gzip.compress(b"nothing\\n") + b"\\n" + sys.argv[2].encode())
`, `aws = ${fakes.aws()}\n`);
    const head = commitAll(repo.dir, "after");
    const r = runStep(repo, treeOnly(repo, head));
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /after\.gz: an archive that cannot be opened/);
  }));

  test("real: compressed data named with a format nothing here reads fails the scan, naming it (#944)", real(repo => {
    // gitleaks decodes brotli named so (also inside a name); this script cannot, so the scan
    // stops rather than read it as bytes.
    writeFileSync(join(repo.dir, "notes.br.txt"), brotliCompressSync(Buffer.from(`aws = ${fakes.aws()}\n`.repeat(40))));
    const head = commitAll(repo.dir, "brotli");
    const r = runStep(repo, treeOnly(repo, head));
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /notes\.br\.txt: a file named like a compressed format this script cannot open/);
  }));

  test("real: every key of a UTF-16 file named like an archive, and of a long path list, is found in the extras (#944)", real(repo => {
    // Neither is read by the history scan (it does not decode UTF-16 or read file names): the
    // extras are the only scan of these keys.
    const lines = 5000;
    writeFileSync(join(repo.dir, "wide.zip.txt"), Buffer.from(keyLines(lines), "utf16le"));
    mkdirSync(join(repo.dir, "named"));
    for (let i = 0; i < lines; i++) writeFileSync(join(repo.dir, "named", `${fakes.aws()}.txt`), "");
    const head = commitAll(repo.dir, "extras");
    assert.ok(git(repo.dir, "ls-files", "named").length > 125_000, "the path list passes the first read boundary");
    const r = runStep(repo, prEnv(repo, { HEAD_SHA: head, AFTER_SHA: head }));
    failsWith(r, "aws-access-token");
    assert.equal(linesOf(r.stdout, /./).size > 0 && [...r.stdout.matchAll(/commit=[0-9a-f]{40}$/gm)].length, 0, "the history scan found nothing");
    assert.deepEqual([...linesOf(r.stdout, /\/extras\/utf16\/\d+-wide\.zip\.txt/)].sort((x, y) => x - y), allLines(lines), "every line of the decoded UTF-16 file");
    assert.equal(linesOf(r.stdout, /\/extras\/names\.txt$/).size, lines, "every key-named path");
  }));

  test("real: a clean range passes with the canaries", real(repo => {
    const r = runStep(repo, prEnv(repo));
    assert.equal(r.status, 0, r.stderr + r.stdout);
  }));

  test("real: a secret added in a commit and removed in the next is found", real(repo => {
    const key = fakes.aws();
    writeFileSync(join(repo.dir, "k.txt"), `aws = ${key}\n`);
    commitAll(repo.dir, "add");
    git(repo.dir, "rm", "-q", "k.txt");
    const head = commitAll(repo.dir, "remove");
    const r = runStep(repo, prEnv(repo, { HEAD_SHA: head, AFTER_SHA: head }));
    failsWith(r, "aws-access-token");
    noLeak(r, key);
  }));

  test("real: a secret added in a merge commit and removed in the next is found", real(repo => {
    git(repo.dir, "checkout", "-q", "-b", "side", repo.c2);
    writeFileSync(join(repo.dir, "s.txt"), "side\n");
    commitAll(repo.dir, "side");
    git(repo.dir, "checkout", "-q", "main");
    writeFileSync(join(repo.dir, "m.txt"), "main\n");
    commitAll(repo.dir, "main");
    git(repo.dir, "merge", "--no-ff", "--no-commit", "-q", "side");
    const key = fakes.aws();
    writeFileSync(join(repo.dir, "merged.txt"), `aws = ${key}\n`);
    commitAll(repo.dir, "merge");
    git(repo.dir, "rm", "-q", "merged.txt");
    const head = commitAll(repo.dir, "drop");
    const r = runStep(repo, prEnv(repo, { HEAD_SHA: head, AFTER_SHA: head }));
    failsWith(r, "aws-access-token");
    noLeak(r, key);
  }));

  test("real: a secret in a file marked -diff, or holding a NUL byte, is found", real(repo => {
    writeFileSync(join(repo.dir, ".gitattributes"), "*.dat -diff\n");
    const key = fakes.gateway();
    writeFileSync(join(repo.dir, "hidden.dat"), `token = ${key}\n`);
    writeFileSync(join(repo.dir, "nul.cfg"), Buffer.concat([Buffer.from("\0\0"), Buffer.from(`token = ${fakes.session()}\n`)]));
    commitAll(repo.dir, "hidden");
    git(repo.dir, "rm", "-q", "hidden.dat", "nul.cfg");
    const head = commitAll(repo.dir, "remove");
    const r = runStep(repo, prEnv(repo, { HEAD_SHA: head, AFTER_SHA: head }));
    failsWith(r, "omg-gateway-key");
    assert.match(r.stdout, /file=nul\.cfg/);
    noLeak(r, key);
  }));

  // An allowlist entry for `value` in `file`, as the config requires them (#596).
  const allowEntry = (file, value) => `
[[allowlists]]
description = "Fixture in ${file} for a secret-scan test."
condition = "AND"
targetRules = ["aws-access-token"]
paths = ['''^${file.replace(".", "\\.")}$''']
regexes = ['''^${value}$''']
`;
  const appendConfig = (repo, text) => writeFileSync(join(repo.dir, CONFIG_FILE), readFileSync(join(repo.dir, CONFIG_FILE), "utf8") + text);

  test("real: a change that excuses its own new secret in .gitleaks.toml fails under the base's config (#603)", real(repo => {
    const key = fakes.aws();
    writeFileSync(join(repo.dir, "planted.txt"), `aws = ${key}\n`);
    appendConfig(repo, allowEntry("planted.txt", key));
    const head = commitAll(repo.dir, "widen and plant");
    // Under its own config the change passes: the entry is valid and excuses the key.
    const own = spawnSync(REAL, ["git", "--config", CONFIG_FILE, "--no-banner", "--log-level", "warn", `--log-opts=-m --text ${repo.c3}..${head}`, "."], { cwd: repo.dir, encoding: "utf8" });
    assert.equal(own.status, 0, own.stdout + own.stderr);
    const r = runStep(repo, prEnv(repo, { HEAD_SHA: head, AFTER_SHA: head }));
    failsWith(r, "aws-access-token");
    assert.match(r.stdout, /also scanning with the \.gitleaks\.toml of the base/);
    noLeak(r, key);
  }));

  test("real: a base config the scanner cannot read fails the job (#603)", real(repo => {
    writeFileSync(join(repo.dir, CONFIG_FILE), "this is [not toml\n");
    const base = commitAll(repo.dir, "broken config");
    writeFileSync(join(repo.dir, CONFIG_FILE), readFileSync(join(root, CONFIG_FILE), "utf8"));
    writeFileSync(join(repo.dir, "c.txt"), "clean\n");
    const head = commitAll(repo.dir, "fixed config");
    const r = runStep(repo, prEnv(repo, { BASE_SHA: base, HEAD_SHA: head, AFTER_SHA: head }));
    assert.notEqual(r.status, 0, r.stdout + r.stderr);
  }));

  test("real: an allowlist entry that lands before its fixture passes both configs (#603)", real(repo => {
    const key = fakes.aws();
    appendConfig(repo, allowEntry("fixture.txt", key));
    const entry = commitAll(repo.dir, "allowlist entry first");
    writeFileSync(join(repo.dir, "fixture.txt"), `aws = ${key}\n`);
    const head = commitAll(repo.dir, "then the fixture");
    const r = runStep(repo, prEnv(repo, { BASE_SHA: entry, HEAD_SHA: head, AFTER_SHA: head }));
    assert.equal(r.status, 0, r.stdout + r.stderr);
  }));

  // Builds archive and UTF-16 fixtures with Python's standard library.
  const pyWrite = (dir, program, ...args) => {
    const r = spawnSync("python3", ["-I", "-c", program, dir, ...args], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
  };
  const ARCHIVES = `
import io, sys, tarfile, zipfile
dir, line = sys.argv[1], sys.argv[2].encode()
def tar(name, members, mode):
    with tarfile.open(f"{dir}/{name}", mode) as t:
        for member, data in members:
            info = tarfile.TarInfo(member); info.size = len(data); t.addfile(info, io.BytesIO(data))
tar("bundle.tgz", [("creds.txt", line)], "w:gz")
inner = io.BytesIO()
with zipfile.ZipFile(inner, "w", zipfile.ZIP_DEFLATED) as z: z.writestr("deep.txt", line)
tar("nested.tar.gz", [("n/inner.zip", inner.getvalue())], "w:gz")
`;

  for (const [label, plant] of [
    ["a commit message", (repo, key) => { writeFileSync(join(repo.dir, "x.txt"), "x\n"); git(repo.dir, "add", "-A"); git(repo.dir, "commit", "-q", "-m", `rotate aws = ${key}`); }],
    ["a file name", (repo, key) => { writeFileSync(join(repo.dir, `${key}.txt`), "x\n"); commitAll(repo.dir, "name"); }],
    ["a UTF-16 file", (repo, key) => { writeFileSync(join(repo.dir, "wide.txt"), Buffer.from(`aws = ${key}\n`, "utf16le")); commitAll(repo.dir, "wide"); }],
    ["a .tgz archive", (repo, key) => { pyWrite(repo.dir, ARCHIVES, `aws = ${key}\n`); git(repo.dir, "rm", "-q", "--cached", "--ignore-unmatch", "nested.tar.gz"); rmSync(join(repo.dir, "nested.tar.gz")); commitAll(repo.dir, "tgz"); }],
    ["a zip inside a .tar.gz", (repo, key) => { pyWrite(repo.dir, ARCHIVES, `aws = ${key}\n`); rmSync(join(repo.dir, "bundle.tgz")); commitAll(repo.dir, "nested"); }],
  ]) {
    test(`real: a secret only in ${label} is found, also after it is removed (#603)`, real(repo => {
      const key = fakes.aws();
      plant(repo, key);
      for (const file of git(repo.dir, "ls-files").split("\n").filter(f => !["a.txt", "b.txt", CONFIG_FILE, EXTRAS, SCAN_DIR].includes(f))) git(repo.dir, "rm", "-q", "--", file);
      const head = git(repo.dir, "status", "--porcelain") ? commitAll(repo.dir, "remove") : git(repo.dir, "rev-parse", "HEAD");
      const r = runStep(repo, prEnv(repo, { HEAD_SHA: head, AFTER_SHA: head }));
      failsWith(r, "aws-access-token");
      noLeak(r, key);
    }));
  }

  test("real: a secret in a tag message is found by the scheduled scan (#603)", real(repo => {
    const key = fakes.aws();
    git(repo.dir, "update-ref", "refs/remotes/origin/main", repo.c3);
    git(repo.dir, "tag", "-a", "v0", "-m", `release with aws = ${key}`, repo.c2);
    const r = runStep(repo, { EVENT_NAME: "schedule", BASE_SHA: "", HEAD_SHA: "", BEFORE_SHA: "", AFTER_SHA: repo.c3 });
    failsWith(r, "aws-access-token");
    assert.match(r.stdout, /file=[^ ]*\/extras\/tags\.txt/);
    noLeak(r, key);
  }));

  test("real: a secret fused to an identifier does not reach the log, only rule, file, line and commit", real(repo => {
    const key = fakes.gateway();
    const line = `some_identifier_before_it${key}\n`;
    writeFileSync(join(repo.dir, "fused.txt"), line);
    writeFileSync(join(repo.dir, "api.txt"), `export const apiKey = "${key.slice(4, 40)}${"Zx".repeat(8)}";\n`);
    const head = commitAll(repo.dir, "fused");
    const r = runStep(repo, prEnv(repo, { HEAD_SHA: head, AFTER_SHA: head }));
    assert.notEqual(r.status, 0);
    assert.match(r.stdout, /finding rule=omg-gateway-key file=fused\.txt line=1 commit=[0-9a-f]{40}/);
    noLeak(r, key);
    assert.ok(!r.stdout.includes("some_identifier_before_it") && !r.stderr.includes("some_identifier_before_it"), "the matched line reached the log");
  }));

  test("real: an unreachable or empty sha fails before gitleaks runs on the range", real(repo => {
    assert.notEqual(runStep(repo, prEnv(repo, { BASE_SHA: "" })).status, 0);
    assert.notEqual(runStep(repo, prEnv(repo, { BASE_SHA: "1234567890abcdef1234567890abcdef12345678" })).status, 0);
  }));

  test("real: each new rule finds its made-up value in the tree", real(repo => {
    const values = { session: fakes.session(), file: fakes.fileKey(), url: fakes.url(), pem: fakes.pem() };
    for (const [name, value] of Object.entries(values)) writeFileSync(join(repo.dir, `${name}.cfg`), `${value}\n`);
    const r = runStep(repo, prEnv(repo, { BASE_SHA: repo.c3, HEAD_SHA: repo.c3, AFTER_SHA: repo.c3 }));
    for (const rule of ["omg-session-cookie", "omg-file-encryption-key", "omg-url-credentials", "private-key"]) assert.match(r.stdout, new RegExp(`finding rule=${rule} `), rule);
    noLeak(r, ...Object.values(values).filter(v => !v.includes("\n")));
  }));

  test("real: an allowlisted fixture key is excused only as a whole", real(repo => {
    // The config's audit_export.rs entry is anchored to the whole key; a different key that
    // contains the same text in a header line is not excused.
    const begin = ["-----BEGIN", "PRIVATE", "KEY-----"].join(" ");
    const end = ["-----END", "PRIVATE", "KEY-----"].join(" ");
    const known = readFileSync(join(root, "apps/gateway/src/audit_export.rs"), "utf8").match(new RegExp(`SERVER_KEY: &str = "(${begin}\\n[\\s\\S]*?${end})`))[1];
    const lines = known.split("\n");
    const planted = [lines[0], `${lines[1]}`, ...fakes.pem().split("\n").slice(1, 3), "-----END PRIVATE KEY-----"].join("\n");
    const dir = join(repo.dir, "apps/gateway/src");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "audit_export.rs"), `const SERVER_KEY: &str = "${known}";\n`);
    const ok = runStep(repo, prEnv(repo, { BASE_SHA: repo.c3, HEAD_SHA: repo.c3, AFTER_SHA: repo.c3 }));
    assert.equal(ok.status, 0, ok.stdout + ok.stderr);
    writeFileSync(join(dir, "audit_export.rs"), `const SERVER_KEY: &str = "${planted}";\n`);
    failsWith(runStep(repo, prEnv(repo, { BASE_SHA: repo.c3, HEAD_SHA: repo.c3, AFTER_SHA: repo.c3 })), "private-key");
  }));
}

// ---- the local hook ----

const tools = JSON.parse(spawnSync("python3", ["-I", "-c", "import json, shutil, sys; print(json.dumps([sys.executable, shutil.which('git')]))"], { encoding: "utf8" }).stdout);
const toolPath = [...new Set(tools.map(dirname))].join(":");

function hook(repo, args, { stub = {}, bin } = {}) {
  const env = { PATH: `${repo.bin}:${toolPath}`, HOME: repo.base, STUB_LOG: repo.log, STUB_NO_CANARY: "1", STUB_TREE: "1", GITLEAKS_BIN: bin ?? join(repo.bin, "gitleaks"), ...stub };
  const r = spawnSync("python3", ["-I", join(root, HOOK), ...args], { cwd: repo.dir, encoding: "utf8", env: { ...gitEnv(), ...env } });
  return { ...r, calls: readCalls(repo.log) };
}
const version = () => pinOf(copy().jobs["secret-scan"]).version;

test("the hook script pins the same scanner version as the CI job and keeps no second copy of the download", () => {
  const text = readFileSync(join(root, HOOK), "utf8");
  assert.ok(text.includes(`PINNED_VERSION = "${version()}"`));
  assert.doesNotMatch(text, /https:\/\/github\.com\/gitleaks\/gitleaks\/releases\/download|[0-9a-f]{64}/, "the URL and checksum live only in ci.yml and docs/verification.md");
  assert.ok(text.includes("docs/verification.md#secret-scanning"));
  assert.ok(text.includes(copy().jobs["secret-scan"].steps.find(s => s.name?.startsWith("Scan")).run.match(/printf '%s\\n' '(\{\{ range \. \}\}[^']*)'/)[1]), "the report template is the one in ci.yml");
});

test("the hook fails closed with install instructions when the scanner is missing", () => withRepo(repo => {
  const r = hook(repo, ["staged"], { bin: join(repo.base, "absent") });
  assert.equal(r.status, 2);
  assert.match(r.stderr, new RegExp(`gitleaks ${version().replaceAll(".", "\\.")} is not installed`));
  assert.match(r.stderr, /docs\/verification\.md#secret-scanning/);
  assert.equal(r.stdout, "");
  assert.equal(r.calls.length, 0);
}));

test("the hook refuses a scanner of another version", () => withRepo(repo => {
  const r = hook(repo, ["staged"], { stub: { STUB_VERSION: "8.0.0" } });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /version 8\.0\.0/);
  assert.deepEqual(r.calls.map(c => c.argv), [["version"]]);
}));

test("GITLEAKS_BIN given as a bare name is looked up on PATH", () => withRepo(repo => {
  writeFileSync(join(repo.dir, "x.txt"), "x\n");
  git(repo.dir, "add", "x.txt");
  const r = hook(repo, ["staged"], { bin: "gitleaks" });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.calls[0].argv[0], "version");
}));

test("staged mode scans the staged blobs themselves, in a temporary directory that is removed", () => withRepo(repo => {
  writeFileSync(join(repo.dir, ".gitattributes"), "*.dat -diff\n");
  writeFileSync(join(repo.dir, "hidden.dat"), "staged content\n");
  git(repo.dir, "add", ".gitattributes", "hidden.dat");
  writeFileSync(join(repo.dir, "hidden.dat"), "changed after staging\n");
  writeFileSync(join(repo.dir, "unstaged.txt"), "not staged\n");
  const r = hook(repo, ["staged"]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.calls[0].argv[0], "version");
  const scan = r.calls[1];
  assert.equal(scan.argv[0], "dir");
  assert.equal(scan.argv.at(-1), ".");
  assert.equal(scan.argv[scan.argv.indexOf("--config") + 1], join(repo.dir, CONFIG_FILE));
  for (const flag of ["--redact", "--no-banner", "--ignore-gitleaks-allow"]) assert.ok(scan.argv.includes(flag), flag);
  assert.deepEqual(Object.keys(scan.tree).sort(), [".gitattributes", "hidden.dat"], "only the staged files, from the index");
  assert.equal(content(scan.tree["hidden.dat"]), "staged content\n", "the staged version, not the working copy");
  assert.notEqual(scan.cwd, repo.dir);
  assert.match(scan.cwd, /\/secret-scan-dir-[^/]+\/0000\/tree$/, "through secret-scan-dir.py");
  assert.ok(!existsSync(scan.cwd), "the exported files are removed");
  assert.equal(scan.argv[scan.argv.indexOf("--report-format") + 1], "json");
  assert.ok(!existsSync(scan.argv[scan.argv.indexOf("--report-path") + 1]), "the report is removed");
}));

test("staged mode with nothing staged scans nothing", () => withRepo(repo => {
  const r = hook(repo, ["staged"]);
  assert.equal(r.status, 0);
  assert.deepEqual(r.calls.map(c => c.argv[0]), ["version"]);
}));

test("the hook fails on a finding, says what to do, and still removes its temporary directory", () => withRepo(repo => {
  writeFileSync(join(repo.dir, "x.txt"), "x\n");
  git(repo.dir, "add", "x.txt");
  const r = hook(repo, ["staged"], { stub: { STUB_SCAN_DIR: "find" } });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /rotate/i);
  assert.match(r.stdout, /finding rule=generic-api-key/);
  assert.ok(!existsSync(r.calls[1].cwd));
}));

test("the history command scans what CI scans for a push of the checked-out commit and no other refs", () => withRepo(repo => {
  const r = hook(repo, ["history"]);
  assert.equal(r.status, 0, r.stderr);
  const scan = r.calls[1];
  assert.equal(scan.argv[0], "git");
  assert.ok(scan.argv.includes("--log-opts=-m --text HEAD"));
  assert.ok(!scan.argv.some(a => /--all\b|--branches|--remotes|--tags/.test(a)));
}));

test("the hook refuses an unknown command", () => withRepo(repo => {
  assert.notEqual(hook(repo, ["everything"]).status, 0);
  assert.notEqual(hook(repo, []).status, 0);
}));

if (REAL) {
  test("real: the hook finds every key of a staged file without blank lines (#944)", () => withRepo(repo => {
    const lines = 5000;
    writeFileSync(join(repo.dir, "staged.txt"), Array.from({ length: lines }, () => `aws = ${fakes.aws()}\n`).join(""));
    git(repo.dir, "add", "staged.txt");
    const r = hook(repo, ["staged"]);
    assert.equal(r.status, 1, r.stderr);
    const found = new Set([...r.stdout.matchAll(/^finding rule=aws-access-token file=staged\.txt line=(\d+) /gm)].map(m => Number(m[1])));
    assert.deepEqual([...found].sort((a, b) => a - b), Array.from({ length: lines }, (_, i) => i + 1));
  }, { real: REAL }));

  test("real: the hook blocks a staged secret in a -diff file and prints no part of the value", () => withRepo(repo => {
    writeFileSync(join(repo.dir, ".gitattributes"), "*.dat -diff\n");
    const key = fakes.gateway();
    writeFileSync(join(repo.dir, "hidden.dat"), `prefix_before_${key}\n`);
    git(repo.dir, "add", "-A");
    const r = hook(repo, ["staged"], { stub: { STUB_TREE: "0" } });
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.stdout, /finding rule=omg-gateway-key file=hidden\.dat line=1/);
    for (const piece of [key, key.slice(4, 30), "prefix_before_"]) assert.ok(!r.stdout.includes(piece) && !r.stderr.includes(piece));
  }, { real: REAL }));
}
