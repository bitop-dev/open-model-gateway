import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import test from "node:test";
import { runBash } from "./bash-preflight.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const text = (path) => readFileSync(join(root, path), "utf8");
const json = (path) => JSON.parse(text(path));
const cargoVersion = text("apps/gateway/Cargo.toml").match(/^version = "([^"]+)"$/m)[1];
// An explicit qualification target catches a consistently stale metadata set.
const target = process.env.GATEWAY_RELEASE_VERSION ?? cargoVersion;
assert.match(target, /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/);

test("gateway and browser manifests agree with the release target", () => {
  assert.equal(cargoVersion, target);
  assert.equal(json("package.json").version, target);
  assert.equal(json("apps/web/package.json").version, target);
  assert.equal(json("docs/openapi/management.openapi.json").info.version, target);
});

test("Cargo and npm lockfiles retain the release package versions", () => {
  const cargoLock = text("Cargo.lock").match(/\[\[package\]\]\nname = "open-model-gateway"\nversion = "([^"]+)"/)[1];
  assert.equal(cargoLock, target);
  const npm = json("package-lock.json");
  assert.equal(npm.version, target);
  assert.equal(npm.packages[""].version, target);
  assert.equal(npm.packages["apps/web"].version, target);
});

test("chart and default image identify the same release", () => {
  const chart = text("deploy/helm/open-model-gateway/Chart.yaml");
  assert.equal(chart.match(/^version: (\S+)$/m)[1], target);
  assert.equal(chart.match(/^appVersion: "([^"]+)"$/m)[1], target);
  // Existing release tags were not copied during the repository transfer.
  const version = target.split("-")[0].split(".").map(Number);
  const historical = version[0] === 0 && (version[1] < 18 || (version[1] === 18 && version[2] === 0));
  const owner = historical ? "ncecere" : "bitop-dev";
  assert.equal(text("deploy/helm/open-model-gateway/values.yaml").match(/^  repository: (\S+)$/m)[1], `ghcr.io/${owner}/open-model-gateway`);
  assert.equal(text("deploy/helm/open-model-gateway/values.yaml").match(/^  tag: (\S+)$/m)[1], `v${target}`);
});

test("tagged notes exist and unreleased notes point to that baseline", () => {
  assert.ok(text(`docs/releases/v${target}.md`).startsWith(`# Open Model Gateway v${target}`));
  assert.ok(text("docs/releases/unreleased.md").includes(`[v${target}](v${target}.md)`));
});

test("github-release.sh tag validation matches publication-tags.py including hyphenated prereleases", () => {
  const dir = mkdtempSync(join(tmpdir(), "github-release-test-"));
  const bin = join(dir, "bin");
  mkdirSync(bin);
  const dockerLog = join(dir, "docker.calls");
  writeFileSync(join(bin, "docker"), `#!/usr/bin/env bash
printf '%s\\n' "$*" >> "${dockerLog}"
printf '{"linux/amd64":{"SPDX":{"spdxVersion":"SPDX-2.3"}}}\\n'
`, { mode: 0o755 });
  chmodSync(join(bin, "docker"), 0o755);
  const digest = "sha256:" + "a".repeat(64);
  const baseVersion = target.split("-")[0];
  try {
    for (const tag of [`v${baseVersion}`, `v${baseVersion}-rc.1`, `v${baseVersion}-rc-1`, `v${baseVersion}-beta-2.0`]) {
      const out = join(dir, `out-${tag}`);
      const res = runBash([join(root, "scripts/github-release.sh")], {
        cwd: root,
        env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, TAG: tag, DIGEST: digest, RELEASE_DRY_RUN: "1", RELEASE_OUT: out },
        encoding: "utf8",
      });
      assert.equal(res.status, 0, `${tag}: ${res.stderr}`);
      const notes = readFileSync(join(out, "notes.md"), "utf8");
      if (tag.includes("-")) assert.match(notes, /Release candidate/);
      else assert.doesNotMatch(notes, /Release candidate/);
    }
    rmSync(dockerLog, { force: true });
    for (const bad of ["v1.0", "v1.0.0-", "v1.0.0-.rc", "v1.0.0-rc..1", "v1.0.0-rc.", "v1.0.0-01", "v1.0.0-rc.01", "v1.0.0+build", "v1.0.0-rc/1"]) {
      const res = runBash([join(root, "scripts/github-release.sh")], {
        cwd: root,
        env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, TAG: bad, DIGEST: digest, RELEASE_DRY_RUN: "1" },
        encoding: "utf8",
      });
      assert.notEqual(res.status, 0, `expected failure for invalid tag ${bad}`);
      assert.equal(existsSync(dockerLog), false, `invalid tag ${bad} must fail before invoking docker`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
