#!/usr/bin/env python3
"""Run `gitleaks dir` on copies it reads whole, so no secret sits across a read boundary (#944).

Usage: secret-scan-dir.py SCANNER [gitleaks dir options] TARGET

The pinned gitleaks reads a file 100,000 bytes at a time and then up to 25,000 bytes
further, looking for a blank line; without one it cuts mid-line, and a secret across the
cut is in neither part, so it is never reported (gitleaks #1651; the upstream fix is
#2324). A file of at most 100,000 bytes is read in one part. So this script copies every
file under TARGET in pieces of at most PIECE bytes and has gitleaks scan the pieces:

- a piece ends at a line end when one falls in its second half, else after PIECE bytes
  (a long line, such as minified JSON or base64, is cut mid-line);
- each piece starts at most OVERLAP bytes before the end of the one before it (at a line
  start when one is near, else mid-line), so every run of up to OVERLAP bytes, a secret
  on one line or a key spread over several, lies whole in at least one piece;
- piece k of every file is scanned in pass k under the file's own relative path, so the
  config's and the scanner's path allowlists still apply;
- archives (zip and jar, tar, gzip, bzip2 and xz, also compressed tar) are opened here, to
  the depth --max-archive-depth gives, and their members cut the same way, named
  `archive!member` as gitleaks names them. An archive this script cannot open, or one
  nested deeper, fails the scan rather than leave its content unread.

The pinned gitleaks also takes a file whose name contains an archive extension (`.gz`,
`.zip`, `.tar` and the others in HIDING) for an archive, and reads nothing of a plain file
named so (`notes.gz.txt`). So no copy is named like that: archive members are copied under
generated names, and a file whose own name looks like an archive under that name with its
dots replaced (path allowlists then no longer apply to it, which only adds findings).

Like the scanner, it skips empty files, symbolic links and `.git` directories.

Findings are printed with the --report-template given (only rule, file, line and commit
are allowed in it), with the file's path and line in the original, once each. The
scanner's JSON report, with the secret redacted, stays in a temporary directory that is
removed. Exit status: 0 nothing found, 1 a finding, 2 a usage or scanner error, 3 an
input that cannot be scanned safely.
"""

import bz2
import concurrent.futures
import gzip
import io
import json
import lzma
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

PIECE = 64 * 1024
OVERLAP = 12 * 1024
MAX_MEMBER = 64 * 1024 * 1024
MAX_TOTAL = 1024 * 1024 * 1024
FIELDS = ("RuleID", "File", "StartLine", "Commit")
# Formats gitleaks can open that this script cannot; such a file fails the scan.
# Name parts that make the pinned gitleaks read a file as an archive (measured on 8.30.1).
HIDING = (".7z", ".br", ".bz2", ".gz", ".lz4", ".rar", ".sz", ".tar", ".xz", ".zip", ".zst", ".zz")
UNOPENABLE = ((b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar"), (b"\x28\xb5\x2f\xfd", "zstd"), (b"\x04\x22\x4d\x18", "lz4"))


class Unsafe(Exception):
    pass


def fail(code, message):
    sys.stderr.write(f"secret-scan-dir: {message}\n")
    sys.exit(code)


def pieces(data):
    """(start, end) of each piece of `data`. Every run of at most OVERLAP bytes lies whole
    in some piece: each piece starts at or before the end of the one before minus OVERLAP."""
    out, start = [], 0
    while len(data) - start > PIECE:
        cut = data.rfind(b"\n", start + PIECE // 2, start + PIECE)
        end = cut + 1 if cut != -1 else start + PIECE
        out.append((start, end))
        back = end - OVERLAP
        line = data.rfind(b"\n", back - OVERLAP, back)
        start = line + 1 if line != -1 else back
    out.append((start, len(data)))
    return out


def archive_kind(name, data):
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06") or name.lower().endswith((".zip", ".jar")):
        return "zip"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if re.match(rb"BZh[1-9]1AY&SY", data[:10]):
        return "bzip2"
    if data[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if data[257:262] == b"ustar" or name.lower().endswith(".tar"):
        return "tar"
    for magic, kind in UNOPENABLE:
        if data.startswith(magic):
            raise Unsafe(f"{kind} archive")
    return None


def bounded(read, what):
    data = read(MAX_MEMBER + 1)
    if len(data) > MAX_MEMBER:
        raise Unsafe(f"{what} expands past {MAX_MEMBER} bytes")
    return data


def members(kind, name, data):
    """(member name, bytes) of an archive; a compressed tar is one archive level."""
    if kind == "zip":
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                if info.file_size > MAX_MEMBER:
                    raise Unsafe("a zip member is too large")
                with archive.open(info) as member:
                    yield info.filename, bounded(member.read, "a zip member")
        return
    if kind in ("gzip", "bzip2", "xz"):
        opener = {"gzip": gzip.GzipFile, "bzip2": bz2.BZ2File, "xz": lzma.LZMAFile}[kind]
        with opener(fileobj=io.BytesIO(data)) as stream:
            data = bounded(stream.read, f"a {kind} stream")
        if data[257:262] != b"ustar":
            yield re.sub(r"\.(gz|tgz|bz2|xz)$", "", name.rsplit("/", 1)[-1]) or "content", data
            return
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for info in archive:
            if info.isfile():
                if info.size > MAX_MEMBER:
                    raise Unsafe("a tar member is too large")
                yield info.name, archive.extractfile(info).read()


class Copies:
    def __init__(self, work, name, depth):
        self.work, self.name, self.depth = work, name, depth
        self.passes = []  # per pass: {path in the copy: (path in the original, first line)}
        self.total = 0
        self.files = 0
        self.generated = 0

    def add(self, copy_path, shown, data, level=0):
        if not data:
            return
        kind = archive_kind(shown, data) if self.depth > 0 else None
        if kind:
            if level >= self.depth:
                raise Unsafe(f"an archive nested deeper than --max-archive-depth {self.depth}")
            try:
                for member, content in members(kind, shown, data):
                    self.generated += 1
                    self.add(f".secret-scan-members/{self.generated}", f"{shown}!{member}", content, level + 1)
            except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, lzma.LZMAError, ValueError, NotImplementedError, RuntimeError) as error:
                raise Unsafe(f"an archive that cannot be opened ({type(error).__name__})") from None
            return
        folder, name = os.path.split(copy_path)
        if any(part in name.lower() for part in HIDING):
            copy_path = os.path.join(folder, name.replace(".", "_") + f"_{self.files}")
        self.files += 1
        self.total += len(data)
        if self.total > MAX_TOTAL:
            raise Unsafe(f"the copies pass {MAX_TOTAL} bytes")
        line, at = 1, 0
        for k, (start, end) in enumerate(pieces(data)):
            line += data.count(b"\n", at, start)
            at = start
            if k == len(self.passes):
                self.passes.append({})
            self.passes[k][copy_path] = (shown, line)
            path = os.path.join(self.root(k), copy_path)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(data[start:end])

    def root(self, k):
        return os.path.join(self.work, f"{k:04d}", self.name)


def report_template(options):
    """Take out the report options; return the template's per-finding text and its tail."""
    rest, given = [], {}
    i = 0
    while i < len(options):
        if options[i] in ("--report-format", "--report-template", "--report-path"):
            if i + 1 >= len(options) or options[i] in given:
                fail(2, f"{options[i]} needs one value")
            given[options[i]] = options[i + 1]
            i += 2
            continue
        if options[i].startswith(("--report", "-f=", "-r=")) or options[i] in ("-f", "-r"):
            fail(2, f"unsupported report option {options[i]}")
        rest.append(options[i])
        i += 1
    if given.get("--report-format") != "template" or given.get("--report-path") != "-" or "--report-template" not in given:
        fail(2, "give --report-format template, --report-template FILE and --report-path -")
    with open(given["--report-template"], encoding="utf-8") as f:
        text = f.read()
    match = re.fullmatch(r"\{\{ range \. \}\}(.*)\{\{ end \}\}(\s*)", text, re.S)
    if not match or re.search(r"\{\{(?! \.(?:%s) \}\})" % "|".join(FIELDS), match.group(1)):
        fail(2, "the report template may print only " + ", ".join(FIELDS))
    return rest, match.group(1), match.group(2)


def option(options, name):
    return options[options.index(name) + 1] if name in options and options.index(name) + 1 < len(options) else None


def main(argv):
    if len(argv) < 3:
        fail(2, "usage: secret-scan-dir.py SCANNER [gitleaks dir options] TARGET")
    scanner, target, options = argv[1], argv[-1], argv[2:-1]
    options, body, tail = report_template(options)
    depth = option(options, "--max-archive-depth")
    depth = int(depth) if depth and depth.isdigit() else 0
    # The scanner runs elsewhere; a relative config is the caller's.
    options = [os.path.abspath(o) if i > 0 and options[i - 1] == "--config" else o for i, o in enumerate(options)]
    if not os.path.isdir(target):
        fail(2, f"{target} is not a directory")
    work = tempfile.mkdtemp(prefix="secret-scan-dir-")
    try:
        name = "tree" if os.path.normpath(target) == "." else os.path.basename(os.path.normpath(target)) or "target"
        copies = Copies(work, name, depth)
        try:
            for folder, dirs, files in os.walk(target):
                dirs[:] = sorted(d for d in dirs if d != ".git" and not os.path.islink(os.path.join(folder, d)))
                for file in sorted(files):
                    path = os.path.join(folder, file)
                    if os.path.islink(path) or not os.path.isfile(path):
                        continue
                    rel = os.path.relpath(path, target)
                    with open(path, "rb") as f:
                        copies.add(rel, rel, f.read())
        except Unsafe as error:
            fail(3, f"{error}: refusing to scan less than the input")
        tree = name == "tree"

        def scan(k):
            root = copies.root(k)
            os.makedirs(root, exist_ok=True)
            report = os.path.join(work, f"report-{k:04d}.json")
            command = [scanner, "dir", *options, "--report-format", "json", "--report-path", report, "." if tree else root]
            status = subprocess.run(command, cwd=root if tree else None, check=False).returncode
            try:
                with open(report, encoding="utf-8") as f:
                    return root, status, json.load(f)
            except (OSError, ValueError):
                return root, status, None

        # Passes are independent; a few run at once (each start of the scanner costs about
        # half a second, and a large file needs a pass per piece).
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(scan, range(max(1, len(copies.passes)))))
        found, errors = [], []
        for k, (root, status, results) in enumerate(outcomes):
            if status not in (0, 1) or results is None or (status == 1 and not results):
                errors.append(status)
                continue
            for item in results:
                rel = item.get("File", "")
                rel = rel if tree else os.path.relpath(rel, root)
                shown, first = copies.passes[k].get(rel, (rel, 1)) if k < len(copies.passes) else (rel, 1)
                found.append({
                    "RuleID": item.get("RuleID", ""),
                    "File": shown if tree else os.path.join(target, shown),
                    "StartLine": first + int(item.get("StartLine", 1)) - 1,
                    "Commit": item.get("Commit", ""),
                })
        unique = list({tuple(f[x] for x in FIELDS): f for f in found}.values())
        sys.stdout.write("".join(re.sub(r"\{\{ \.(\w+) \}\}", lambda m, f=f: str(f[m.group(1)]), body) for f in unique) + tail)
        sys.stdout.flush()
        sys.stderr.write(f"secret-scan-dir: {copies.files} files in {max(1, len(copies.passes))} passes of pieces of at most {PIECE} bytes\n")
        if errors:
            fail(2, f"the scanner failed (exit status {errors[0]})")
        return 1 if unique else 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
