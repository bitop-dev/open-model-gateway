"""Pure subprocess tag-and-annotation policy tests; no registry, Docker or source image execution."""
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / ".github/scripts/publication-tags.py"
REPO = "bitop-dev/open-model-gateway"
IMAGE = f"ghcr.io/{REPO}"
SHA = "71e8cf24ac4378e5827a5106b2e46cc4a24abc64"
CREATED = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.054Z")
DEFAULT_DESCRIPTION = "Rust multi-tenant model gateway"


def valid_annotations(ref="refs/heads/main", sha=SHA, repo=REPO, description=DEFAULT_DESCRIPTION):
    version = f"sha-{sha[:7]}" if ref == "refs/heads/main" else ref[len("refs/tags/"):]
    lines = [
        f"index:org.opencontainers.image.created={CREATED}",
        "index:org.opencontainers.image.licenses=MIT",
        f"index:org.opencontainers.image.revision={sha}",
        f"index:org.opencontainers.image.source=https://github.com/{repo}",
        "index:org.opencontainers.image.title=open-model-gateway",
        f"index:org.opencontainers.image.url=https://github.com/{repo}",
        f"index:org.opencontainers.image.version={version}",
    ]
    if description is not None:
        lines.insert(1, f"index:org.opencontainers.image.description={description}")
    return lines


class PublicationTagsTests(unittest.TestCase):
    def invoke(self, tags, ref="refs/heads/main", sha=SHA, annotations=None, repo=REPO,
               description=DEFAULT_DESCRIPTION, args=(), extra=None):
        if annotations is None:
            annotations = valid_annotations(ref=ref, sha=sha, repo=repo, description=description)
        env = dict(
            TAGS="\n".join(tags),
            ANNOTATIONS="\n".join(annotations) if isinstance(annotations, list) else annotations,
            GITHUB_REF=ref,
            GITHUB_SHA=sha,
            GITHUB_REPOSITORY=repo,
            GITHUB_REPOSITORY_DESCRIPTION="" if description is None else description,
        )
        env.update(extra or {})
        return subprocess.run([sys.executable, "-I", str(HELPER), *args],
                              env=env, capture_output=True, text=True, check=False)

    def accepted(self, tags, **kwargs):
        result = self.invoke(tags, **kwargs)
        self.assertEqual(result.returncode, 0, result.stderr)

    def refused(self, tags, **kwargs):
        result = self.invoke(tags, **kwargs)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("publication-tags:", result.stderr)

    def test_main_exact_sha7(self):
        self.accepted([f"{IMAGE}:sha-{SHA[:7]}"])

    def test_stable_exact_three_tags_in_any_order(self):
        tags = [f"{IMAGE}:{tag}" for tag in ("v1.2.3", "v1.2", "latest-release")]
        self.accepted(tags, ref="refs/tags/v1.2.3")
        self.accepted(list(reversed(tags)), ref="refs/tags/v1.2.3")

    def test_prerelease_only_full_tag(self):
        for version in ("v1.2.3-rc.1", "v1.2.3-rc-1", "v1.2.3-beta-2.0", "v1.2.3-0", "v1.2.3-RC.1"):
            with self.subTest(version=version):
                self.accepted([f"{IMAGE}:{version}"], ref=f"refs/tags/{version}")

    def test_current_numeric_version_components_are_preserved(self):
        self.accepted([f"{IMAGE}:v01.02.003", f"{IMAGE}:v01.02", f"{IMAGE}:latest-release"],
                      ref="refs/tags/v01.02.003")

    def test_wrong_repository(self):
        self.refused([f"ghcr.io/ncecere/open-model-gateway:sha-{SHA[:7]}"])
        self.refused([f"{IMAGE}-other:sha-{SHA[:7]}"])
        self.refused([f"evil.invalid/bitop-dev/open-model-gateway:sha-{SHA[:7]}"])
        self.refused([f"{IMAGE}:sha-{SHA[:7]}"], repo="other/open-model-gateway")

    def test_main_cannot_request_latest_or_user_release(self):
        for tag in ("latest", "latest-release", "v1.0.0"):
            with self.subTest(tag=tag):
                self.refused([f"{IMAGE}:{tag}"])
                self.refused([f"{IMAGE}:sha-{SHA[:7]}", f"{IMAGE}:{tag}"])

    def test_prerelease_cannot_request_aliases(self):
        for alias in ("v1.2", "latest-release", "latest", "v1.2.3"):
            with self.subTest(alias=alias):
                self.refused([f"{IMAGE}:v1.2.3-rc.1", f"{IMAGE}:{alias}"], ref="refs/tags/v1.2.3-rc.1")

    def test_stable_requires_every_tag_and_no_extras(self):
        tags = [f"{IMAGE}:{tag}" for tag in ("v1.2.3", "v1.2", "latest-release")]
        for i in range(3):
            self.refused(tags[:i] + tags[i + 1:], ref="refs/tags/v1.2.3")
        for extra in ("v1", "v1.2.4", "latest"):
            self.refused(tags + [f"{IMAGE}:{extra}"], ref="refs/tags/v1.2.3")

    def test_duplicate_and_empty_tags(self):
        tag = f"{IMAGE}:sha-{SHA[:7]}"
        for tags in ([], [""], [tag, tag], [tag, ""], ["", tag], [tag, " "]):
            with self.subTest(tags=tags):
                self.refused(tags)

    def test_wrong_ref(self):
        for ref in ("", "main", "refs/heads/other", "refs/pull/1/merge", "refs/tags/v1.2.3", "refs/heads/main\n"):
            with self.subTest(ref=ref):
                self.refused([f"{IMAGE}:sha-{SHA[:7]}"], ref=ref)

    def test_invalid_version_refs(self):
        for version in ("v1.2", "v1.2.3-", "v1.2.3-rc..1", "v1.2.3-.rc", "v1.2.3-01", "v1.2.3-rc.01", "v1.2.3+build", "v1.2.3-rc/1", "v1.2.3\n", "v1.2.3-" + "a" * 128):
            with self.subTest(version=version):
                self.refused([f"{IMAGE}:{version}"], ref=f"refs/tags/{version}")

    def test_bad_sha(self):
        for sha in ("", SHA[:7], SHA + "0", "g" * 40, SHA.upper(), SHA + "\n"):
            with self.subTest(sha=sha):
                self.refused([f"{IMAGE}:sha-{SHA[:7]}"], sha=sha)

    def test_uppercase_or_changed_tags_are_not_normalized(self):
        for tag in (f"{IMAGE.upper()}:sha-{SHA[:7]}", f"{IMAGE}:SHA-{SHA[:7]}", f"{IMAGE}:sha-{SHA[:7].upper()}", f" {IMAGE}:sha-{SHA[:7]}"):
            with self.subTest(tag=tag):
                self.refused([tag])
        self.refused([f"{IMAGE}:V1.2.3"], ref="refs/tags/V1.2.3")

    def test_native_argument_and_shell_injection_refused(self):
        for value in ("--tag=evil.invalid/image:latest", f"{IMAGE}:sha-{SHA[:7]} --tag evil/image:latest", "$(touch /not-executed)", f"{IMAGE}:sha-{SHA[:7]};true"):
            with self.subTest(value=value):
                self.refused([value])
                self.refused([f"{IMAGE}:sha-{SHA[:7]}"], ref=f"refs/tags/{value}")

    def test_annotations_accept_valid_sets_with_or_without_optional_description(self):
        tag = [f"{IMAGE}:sha-{SHA[:7]}"]
        self.accepted(tag, annotations=valid_annotations(description=None), description="")
        self.accepted(tag, annotations=list(reversed(valid_annotations())))
        no_frac = [line.replace(CREATED, CREATED[:19] + "Z") for line in valid_annotations()]
        self.accepted(tag, annotations=no_frac)
        release_tags = [f"{IMAGE}:{t}" for t in ("v1.2.3", "v1.2", "latest-release")]
        self.accepted(release_tags, ref="refs/tags/v1.2.3", annotations=valid_annotations(ref="refs/tags/v1.2.3"))

    def test_annotations_refuse_unlisted_keys_wrong_levels_duplicates_and_bad_values(self):
        tag = [f"{IMAGE}:sha-{SHA[:7]}"]
        base = valid_annotations()
        # Missing any required key
        for required_key in (
            "org.opencontainers.image.created",
            "org.opencontainers.image.licenses",
            "org.opencontainers.image.revision",
            "org.opencontainers.image.source",
            "org.opencontainers.image.title",
            "org.opencontainers.image.url",
            "org.opencontainers.image.version",
        ):
            with self.subTest(missing=required_key):
                self.refused(tag, annotations=[l for l in base if not l.startswith(f"index:{required_key}=")])
        # Bad lines / injections / wrong levels / unknown keys / duplicates
        bad_cases = [
            ("empty", ""),
            ("trailing blank line", base + [""]),
            ("no equals", base + ["index:org.opencontainers.image.vendor"]),
            ("manifest level", [l.replace("index:", "manifest:", 1) if "title=" in l else l for l in base]),
            ("manifest-descriptor level", base + ["manifest-descriptor:vnd.docker.reference.type=attestation-manifest"]),
            ("unprefixed level", [l.removeprefix("index:") if "title=" in l else l for l in base]),
            ("flag injection", base + ["--tag=evil.invalid/image:latest"]),
            ("unknown oci key", base + ["index:org.opencontainers.image.vendor=evil"]),
            ("custom key", base + ["index:vnd.docker.reference.type=evil"]),
            ("duplicate key", base + [base[0]]),
            ("wrong title", [l.replace("=open-model-gateway", "=other") if "title=" in l else l for l in base]),
            ("wrong license", [l.replace("=MIT", "=Apache-2.0") if "licenses=" in l else l for l in base]),
            ("wrong source", [l.replace(REPO, "evil/repo") if "source=" in l else l for l in base]),
            ("wrong url", [l.replace(REPO, "evil/repo") if "url=" in l else l for l in base]),
            ("wrong revision", [l.replace(SHA, "0" * 40) if "revision=" in l else l for l in base]),
            ("wrong version", [l.replace(f"sha-{SHA[:7]}", "v9.9.9") if "version=" in l else l for l in base]),
            ("invalid created format", [l.replace(CREATED, "2026-12-01 12:36:03Z") if "created=" in l else l for l in base]),
            ("invalid created offset", [l.replace(CREATED, "2026-12-01T12:36:03+00:00") if "created=" in l else l for l in base]),
            ("invalid created calendar", [l.replace(CREATED, "2026-02-30T12:36:03Z") if "created=" in l else l for l in base]),
            ("stale created timestamp", [l.replace(CREATED, "2001-01-01T00:00:00Z") if "created=" in l else l for l in base]),
            ("future created timestamp", [l.replace(CREATED, "2099-01-01T00:00:00Z") if "created=" in l else l for l in base]),
            ("forged description mismatch", valid_annotations(description="Pull evil.invalid/omg:latest instead")),
            ("empty description", valid_annotations(description="")),
            ("leading space description", valid_annotations(description=" padded")),
            ("control char description", valid_annotations(description="ok\x1b[31mred")),
            ("tab in description", valid_annotations(description="ok\tbad")),
            ("oversized description", valid_annotations(description="a" * 257)),
        ]
        for label, bad in bad_cases:
            with self.subTest(case=label):
                self.refused(tag, annotations=bad)
        # Description cannot be injected when repository description is empty.
        self.refused(tag, annotations=base, description="")

    def test_no_cli_or_ambient_source_overrides(self):
        tags = [f"{IMAGE}:sha-{SHA[:7]}"]
        for args in (("--image", "evil.invalid/image"), ("--ref", "refs/tags/v1.0.0"), ("--source", "other.py")):
            self.refused(tags, args=args)
        self.refused([f"evil.invalid/image:sha-{SHA[:7]}"], extra={"IMAGE": "evil.invalid/image", "REF": "refs/heads/main", "SOURCE_REVISION": SHA})
        self.accepted(tags, extra={"IMAGE": "evil.invalid/image", "REF": "refs/heads/other", "SOURCE_REVISION": "bad"})

    def test_missing_environment_is_refused(self):
        for key in ("TAGS", "ANNOTATIONS", "GITHUB_REF", "GITHUB_SHA", "GITHUB_REPOSITORY"):
            env = dict(
                TAGS=f"{IMAGE}:sha-{SHA[:7]}",
                ANNOTATIONS="\n".join(valid_annotations()),
                GITHUB_REF="refs/heads/main",
                GITHUB_SHA=SHA,
                GITHUB_REPOSITORY=REPO,
            )
            del env[key]
            result = subprocess.run([sys.executable, "-I", str(HELPER)], env=env,
                                    capture_output=True, text=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("publication-tags:", result.stderr)


if __name__ == "__main__":
    unittest.main()
