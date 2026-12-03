#!/usr/bin/env python3
"""Refuse native publication outside the trusted ref's exact tag and annotation sets."""
from datetime import datetime, timedelta, timezone
import os
import re
import sys

REPO = "bitop-dev/open-model-gateway"
IMAGE = f"ghcr.io/{REPO}"
VERSION = re.compile(r"refs/tags/(v([0-9]+)\.([0-9]+)\.[0-9]+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?")
CREATED = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z")
CREATED_WINDOW = timedelta(hours=24)
MAX_DESCRIPTION_LEN = 256
OPTIONAL_ANNOTATIONS = frozenset({"org.opencontainers.image.description"})


def _parse_ref(ref, sha):
    if type(sha) is not str or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("invalid source SHA")
    if type(ref) is not str:
        raise ValueError("unsupported publication ref")
    if ref == "refs/heads/main":
        version = f"sha-{sha[:7]}"
        return version, {f"{IMAGE}:{version}"}
    match = VERSION.fullmatch(ref)
    if match is None:
        raise ValueError("unsupported publication ref")
    _, major, minor, prerelease = match.groups()
    tag = ref[len("refs/tags/"):]
    if len(tag) > 128:
        raise ValueError("version tag too long")
    if prerelease:
        for part in prerelease.split("."):
            if part.isdigit() and len(part) > 1 and part.startswith("0"):
                raise ValueError("invalid numeric prerelease identifier")
    expected = {f"{IMAGE}:{tag}"}
    if prerelease is None:
        expected.update({f"{IMAGE}:v{major}.{minor}", f"{IMAGE}:latest-release"})
    return tag, expected


def validate(tags, ref, sha):
    _, expected = _parse_ref(ref, sha)
    actual = tags.split("\n")
    if len(actual) != len(set(actual)) or set(actual) != expected:
        raise ValueError("tags do not exactly match the trusted publication ref")


def validate_annotations(annotations, ref, sha, repository=REPO, description=None, now=None):
    if repository != REPO:
        raise ValueError("unsupported publication repository")
    version, _ = _parse_ref(ref, sha)
    if type(annotations) is not str or not annotations:
        raise ValueError("annotations must not be empty")
    if description is not None and type(description) is not str:
        raise ValueError("invalid expected description")
    current = datetime.now(timezone.utc) if now is None else now
    expected_fixed = {
        "org.opencontainers.image.title": "open-model-gateway",
        "org.opencontainers.image.licenses": "MIT",
        "org.opencontainers.image.source": f"https://github.com/{REPO}",
        "org.opencontainers.image.url": f"https://github.com/{REPO}",
        "org.opencontainers.image.revision": sha,
        "org.opencontainers.image.version": version,
    }
    required_keys = frozenset(expected_fixed) | {"org.opencontainers.image.created"}
    allowed_keys = required_keys | OPTIONAL_ANNOTATIONS
    parsed = {}
    for line in annotations.split("\n"):
        if not line or "=" not in line:
            raise ValueError("malformed annotation line")
        raw_key, value = line.split("=", 1)
        if not raw_key.startswith("index:"):
            raise ValueError("annotations must target the index level only")
        key = raw_key[len("index:"):]
        if key not in allowed_keys:
            raise ValueError(f"unsupported index annotation key: {key}")
        if key in parsed:
            raise ValueError(f"duplicate index annotation key: {key}")
        if key in expected_fixed:
            if value != expected_fixed[key]:
                raise ValueError(f"index annotation value mismatch for {key}")
        elif key == "org.opencontainers.image.created":
            if not CREATED.fullmatch(value):
                raise ValueError("invalid org.opencontainers.image.created timestamp")
            try:
                created_at = datetime.strptime(value[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
            except ValueError:
                raise ValueError("invalid org.opencontainers.image.created calendar date") from None
            if abs(current - created_at) > CREATED_WINDOW:
                raise ValueError("org.opencontainers.image.created outside allowed window")
        elif key == "org.opencontainers.image.description":
            if (not value or len(value) > MAX_DESCRIPTION_LEN or value != value.strip()
                    or not all(ch == " " or (ch.isprintable() and not ch.isspace()) for ch in value)):
                raise ValueError("invalid org.opencontainers.image.description value")
            if not description or value != description:
                raise ValueError("index annotation value mismatch for org.opencontainers.image.description")
        parsed[key] = value
    missing = required_keys - parsed.keys()
    if missing:
        raise ValueError("missing required index annotations")
    return parsed


def main():
    try:
        if len(sys.argv) != 1:
            raise ValueError("arguments are not supported")
        ref = os.environ["GITHUB_REF"]
        sha = os.environ["GITHUB_SHA"]
        validate(os.environ["TAGS"], ref, sha)
        validate_annotations(
            os.environ["ANNOTATIONS"],
            ref,
            sha,
            os.environ["GITHUB_REPOSITORY"],
            description=os.environ.get("GITHUB_REPOSITORY_DESCRIPTION", ""),
        )
    except (KeyError, ValueError) as error:
        print(f"publication-tags: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
