// Shared helpers for the secret-scanning tests (#596): the workflow job, the config, a stand-in
// gitleaks on PATH that records its arguments, and temporary git repositories. Every secret
// here is built from pieces at run time; none is written into the repository.
import assert from "node:assert/strict";
import { spawnSync } from "../process.mjs";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { randomInt } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadWorkflow, root, stepsOf } from "./lib.mjs";
import { gitEnv } from "../git.mjs";
export { gitEnv } from "../git.mjs";

export const CONFIG_FILE = ".gitleaks.toml";
export const HOOK = "scripts/secret-scan.py";
export const EXTRAS = ".github/scripts/secret-scan-extras.py";
export const SCAN_DIR = ".github/scripts/secret-scan-dir.py";
export const HISTORY_WORKFLOW = "secret-scan-history";
export const ZEROS = "0".repeat(40);
export const SCAN_STEP = "Scan the commits and the tree for secrets";
export const INSTALL_STEP = "Install gitleaks (pinned release, SHA-256 verified)";
export const FETCH = "bash .github/scripts/fetch-verified.sh";
export const ASSET = /^https:\/\/github\.com\/gitleaks\/gitleaks\/releases\/download\/v(\d+\.\d+\.\d+)\/gitleaks_\1_linux_x64\.tar\.gz$/;
export const RULES_IN_CANARY = ["aws-access-token", "omg-gateway-key", "omg-session-cookie", "omg-file-encryption-key", "omg-url-credentials", "generic-api-key", "private-key"];

export const copy = () => structuredClone(loadWorkflow("ci"));
export const copyHistory = () => structuredClone(loadWorkflow(HISTORY_WORKFLOW));
export const jobOf = data => data.jobs["secret-scan"];
export const stepNamed = (data, name) => stepsOf(jobOf(data)).find(s => s.name === name);
export const scanStep = data => stepNamed(data, SCAN_STEP);
export const installStep = data => stepNamed(data, INSTALL_STEP);

export function pinOf(job) {
  const calls = stepsOf(job).filter(s => typeof s.run === "string" && s.run.includes("fetch-verified.sh"));
  if (calls.length !== 1) return null;
  const m = calls[0].run.match(/fetch-verified\.sh (\S+) ([0-9a-f]{64}) "\$\{RUNNER_TEMP\}\/gitleaks\.tar\.gz"/);
  const asset = m && m[1].match(ASSET);
  return asset ? { url: m[1], version: asset[1], sha256: m[2] } : null;
}

export function readConfig(text) {
  const dir = mkdtempSync(join(tmpdir(), "gitleaks-config-"));
  try {
    writeFileSync(join(dir, "c.toml"), text);
    const r = spawnSync("python3", ["-I", "-c", "import json, sys, tomllib; print(json.dumps(tomllib.load(open(sys.argv[1], 'rb'))))", join(dir, "c.toml")], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    return JSON.parse(r.stdout);
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

// ---- git ----

export function git(dir, ...args) {
  const r = spawnSync("git", args, { cwd: dir, encoding: "utf8", env: gitEnv() });
  assert.equal(r.status, 0, `git ${args.join(" ")}: ${r.stderr}`);
  return r.stdout.trim();
}
export const commitAll = (dir, message) => { git(dir, "add", "-A"); git(dir, "commit", "-q", "-m", message); return git(dir, "rev-parse", "HEAD"); };

// Random made-up credentials, generated per call.
// Drawn with the platform's cryptographic generator: these are made up, but secret-shaped.
const pick = (alphabet, n) => Array.from({ length: n }, () => alphabet[randomInt(alphabet.length)]).join("");
const HEX = "0123456789abcdef";
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
// Shannon entropy in bits per character, as gitleaks computes it (for ASCII text).
export const entropy = text => [...new Set(text)].reduce((h, c) => {
  const p = text.split(c).length - 1;
  return h - (p / text.length) * Math.log2(p / text.length);
}, 0);
// The pinned gitleaks' default global allowlist regex, which applies to every rule's secret:
// by operator precedence it skips one that starts with "true", contains "false" or ends in
// "null", in any case.
const GLOBAL_ALLOWED = /^true|false|null$/i;
// Whether the pinned gitleaks reports this AWS key ID. Its aws-access-token rule skips a
// key whose entropy is 3.0 or less (about 1 random key in 6,000) and one ending in EXAMPLE,
// and the global allowlist one containing FALSE or ending in NULL. The margin over 3.0
// keeps JavaScript and Go arithmetic from disagreeing.
export const awsReported = key => entropy(key) >= 3.25 && !GLOBAL_ALLOWED.test(key) && !/EXAMPLE$/.test(key);
// AWS-shaped keys the pinned gitleaks does not report, built so that no key-shaped literal
// sits in the tree: entropy 2.928213 and one ending in NULL (both skipped among 300,000
// made-up keys), one containing FALSE, and AWS's documentation example.
export const SKIPPED_AWS = ["AKIA" + "2BE2KSA3AKGAEESS", "AKIA" + "AGZKGBS65KLPNULL", `AKIA${"ZQ7X".repeat(2)}FALSE${"M2K"}`, "AKIA" + "IOSFODNN7EXAMPLE"];
// Draws until the pinned scanner would report the value (each check is on the rule's secret).
const drawn = (make, reported) => {
  for (;;) {
    const value = make();
    if (reported(value)) return value;
  }
};
const unlisted = secret => !GLOBAL_ALLOWED.test(secret);
export const fakes = {
  aws: () => drawn(() => `AKIA${pick("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)}`, awsReported),
  gateway: () => `omg_${pick(HEX, 32)}.${pick(HEX, 64)}`,
  session: () => `omg_session=${pick(HEX, 64)}`,
  fileKey: () => `GATEWAY_FILE_KEYS=${drawn(() => `k${pick("0123456789", 4)}:${pick(B64, 43)}=`, unlisted)}`,
  // omg-url-credentials also skips a password of entropy 3.0 or less.
  url: () => `postgres://svc:${drawn(() => pick(B64, 20), p => unlisted(p) && entropy(p) >= 3.25)}@db.internal:5432/app`,
  pem: () => drawn(() => ["-----BEGIN", " PRIVATE KEY-----\n", Array.from({ length: 3 }, () => pick(B64, 64)).join("\n"), "\n-----END", " PRIVATE KEY-----\n"].join(""), unlisted),
};

// A repository with a config and three commits, a bin directory with a gitleaks on PATH
// (the stand-in, or the real scanner when `real` names one) and a log of its calls.
export function makeRepo({ real } = {}) {
  const base = mkdtempSync(join(tmpdir(), "secret-scan-fixture-"));
  const dir = join(base, "repo");
  const bin = join(base, "bin");
  mkdirSync(dir);
  mkdirSync(bin);
  git(dir, "init", "-q", "-b", "main");
  copyFileSync(join(root, CONFIG_FILE), join(dir, CONFIG_FILE));
  // The step runs the extras script from the checkout, as in CI.
  mkdirSync(join(dir, ".github/scripts"), { recursive: true });
  copyFileSync(join(root, EXTRAS), join(dir, EXTRAS));
  copyFileSync(join(root, SCAN_DIR), join(dir, SCAN_DIR));
  const c1 = commitAll(dir, "config");
  writeFileSync(join(dir, "a.txt"), "one\n");
  const c2 = commitAll(dir, "one");
  writeFileSync(join(dir, "b.txt"), "two\n");
  const c3 = commitAll(dir, "two");
  const log = join(base, "stub.log");
  if (real) symlinkSync(real, join(bin, "gitleaks"));
  else installStub(join(bin, "gitleaks"));
  return { base, dir, bin, log, c1, c2, c3, cleanup: () => rmSync(base, { recursive: true, force: true }) };
}

// The stand-in records its arguments, working directory and the report template it was
// given, and behaves as the environment says (STUB_*): canary scans (a path other than ".")
// find every rule or none; the real scans find one rule or nothing.
const STUB = `#!/usr/bin/env python3
import atexit, json, os, sys
a = sys.argv[1:]
rec = {"argv": a, "cwd": os.getcwd()}
if "--report-template" in a:
    rec["template"] = open(a[a.index("--report-template") + 1]).read()
if "--config" in a:
    rec["config"] = a[a.index("--config") + 1]
    if os.path.exists(rec["config"]):
        rec["config_text"] = open(rec["config"]).read()
if os.environ.get("STUB_TREE") == "1" and a[:1] == ["dir"]:
    tree = {}
    top = a[-1] if os.path.isdir(a[-1]) else "."
    for folder, _, names in os.walk(top):
        for name in names:
            path = os.path.join(folder, name)
            tree[os.path.relpath(path, top)] = open(path, "rb").read().decode("latin-1")
    rec["tree"] = tree
open(os.environ["STUB_LOG"], "a").write(json.dumps(rec) + "\\n")
if a == ["version"]:
    print(os.environ.get("STUB_VERSION", "8.30.1"))
    sys.exit(0)
mode, path = a[0], a[-1]
RULES = ${JSON.stringify(RULES_IN_CANARY)}
# Findings are printed with the report template, or written as the JSON report that
# secret-scan-dir.py asks for (a file relative to the scanned directory, as gitleaks names it).
found = []
def files_under(top, prefix=""):
    """Files of the scanned directory, as gitleaks names them (relative to it)."""
    out = []
    for folder, _, names in os.walk(top):
        for name in names:
            rel = os.path.relpath(os.path.join(folder, name), top)
            if rel.startswith(prefix) or os.path.basename(os.path.dirname(rel)).startswith(prefix):
                out.append(rel)
    return sorted(out)
def finding(rule, file=None, line=1):
    # Without a file named: the first file of the scanned directory, as secret-scan-dir.py
    # accepts only files it wrote; with the template, any name.
    if file is None:
        some = files_under(path if path != "." else ".")
        file = some[0] if some and "--report-format" in a and a[a.index("--report-format") + 1] == "json" else "x.txt"
    found.append((rule, file, line))
def report():
    if "--report-format" in a and a[a.index("--report-format") + 1] == "json":
        rows = [{"RuleID": r, "File": f if os.path.isabs(f) or path == "." else os.path.join(path, f), "StartLine": n, "Commit": ""} for r, f, n in found]
        open(a[a.index("--report-path") + 1], "w").write(json.dumps(rows))
    else:
        for r, f, n in found:
            print("finding rule=%s file=%s line=%d commit=" % (r, f, n))
atexit.register(report)
if path.endswith("/extras-canary"):
    if os.environ.get("STUB_CANARY_EXTRAS") == "miss":
        sys.exit(0)
    # One finding in each source the canary planted: utf16/ holds the decoded file, and
    # archives/ the archive (gitleaks names its member archive!member).
    for source, prefix in [("messages.txt", "messages.txt"), ("tags.txt", "tags.txt"), ("names.txt", "names.txt"), ("utf16/", "utf16/"), ("archives/", "archives/")]:
        some = files_under(path, prefix)
        if some and not source.startswith(os.environ.get("STUB_EXTRAS_SKIP", "-")):
            finding("aws-access-token", os.path.join(path, some[0]))
    sys.exit(1)
if path.endswith("/extras"):
    if os.environ.get("STUB_SCAN_EXTRAS") == "find":
        finding("generic-api-key")
        sys.exit(1)
    sys.exit(0)
if path == "." and os.environ.get("STUB_FIND_UNLESS") and os.environ["STUB_FIND_UNLESS"] not in rec.get("config_text", ""):
    finding("aws-access-token")
    sys.exit(1)
if path == "." and os.environ.get("STUB_SCAN_BASE") == "find" and rec.get("config", "").endswith("/base-config.toml"):
    finding("generic-api-key")
    sys.exit(1)
# secret-scan-dir.py's extra passes scan "." in a directory of pieces. The key across a read
# boundary in the dir canary is found, as by gitleaks, only in a piece it reads in one part,
# at its line in the piece.
if os.path.basename(os.path.dirname(os.getcwd())).startswith("secret-scan-dir-") and os.path.basename(os.getcwd()).isdigit():
    if os.path.exists("long.txt") and os.environ.get("STUB_CANARY_LONG") != "miss" and os.environ.get("STUB_CANARY_SKIP") != "aws-access-token":
        data = open("long.txt", "rb").read()
        if b"aws = AKIA" in data and len(data) <= 100000:
            finding("aws-access-token", "long.txt", data[: data.index(b"aws = AKIA")].count(b"\\n") + 1)
    sys.exit(1 if found else 0)
if path != "." and os.environ.get("STUB_NO_CANARY") != "1":
    if os.environ.get("STUB_CANARY_" + mode.upper(), "find") == "miss":
        sys.exit(0)
    for rule in RULES:
        if rule != os.environ.get("STUB_CANARY_SKIP"):
            finding(rule)
    sys.exit(1)
if mode == "git" and os.environ.get("STUB_GIT_ERR") == "1":
    sys.stderr.write("6:50PM ERR [git] fatal: bad object\\n")
if mode == "git" and os.environ.get("STUB_COUNT", "1") == "1":
    sys.stderr.write("INF 3 commits scanned.\\n")
if os.environ.get("STUB_SCAN_" + mode.upper(), "clean") == "find":
    finding("generic-api-key")
    sys.stderr.write("WRN leaks found: 1\\n")
    sys.exit(1)
sys.exit(0)
`;
function installStub(file) {
  writeFileSync(file, STUB);
  chmodSync(file, 0o755);
}
export const readCalls = log => (existsSync(log) ? readFileSync(log, "utf8").trim().split("\n").filter(Boolean).map(line => JSON.parse(line)) : []);
