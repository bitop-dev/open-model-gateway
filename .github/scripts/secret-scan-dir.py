#!/usr/bin/env python3
"""Run `gitleaks dir` on copies it reads whole and as text (#944).

Usage: secret-scan-dir.py SCANNER [gitleaks dir options] TARGET

The pinned gitleaks 8.30.1 misses a secret in a directory scan in three ways (measured):

- it reads a file 100,000 bytes at a time, then up to 25,000 bytes further looking for a
  blank line, and without one cuts mid-line: a secret across the cut is in neither part
  (gitleaks #1651; the upstream fix is #2324);
- it reads nothing of a file whose first bytes look like an application type (a PDF, zip,
  wasm, RTF or SQLite signature), even when the rest is text;
- it takes a file whose name contains an archive extension (HIDING) for an archive and
  reads nothing of it unless it is one it can open (`notes.gz.txt`).

So this script copies every file under TARGET and has gitleaks scan the copies:

- each file is cut into pieces of at most PIECE bytes: a piece ends at a line end when one
  falls in its second half, else after PIECE bytes (a long line, such as minified JSON or
  base64, is cut mid-line); each starts OVERLAP bytes before the end of the one before,
  so every run of up to OVERLAP bytes (a key on one line, a PEM block over several) lies
  whole in at least one piece;
- each piece starts with the line `GIF89a`, an image signature: gitleaks then reads the
  piece whatever follows (it skips application types only, and recognises an archive by
  its first bytes only). Line numbers are counted without it;
- piece k of every file is scanned in pass k under the file's own relative path, so the
  config's and the scanner's path allowlists still apply;
- archives (zip and jar, tar, gzip, bzip2, xz and zlib, also compressed tar) are opened
  here, to the depth --max-archive-depth gives, and their members cut the same way and
  shown as `archive!member`, as gitleaks names them; UTF-16 text (a byte order mark, or a
  NUL in most odd or even bytes) is read as UTF-8, as the extras step does for blobs;
- an archive this script cannot open, a format it does not read (7z, rar, zstd, lz4,
  lzip, snappy and s2, or brotli, which has no signature: a non-text file named like one
  of these), or nesting deeper than the depth fails the scan rather than leave its
  content unread; so does an input file or directory it cannot read;
- archive members, files named like archives and names that are not UTF-8 are copied
  under generated names in a directory no input path uses (path allowlists then no
  longer apply to them, which only adds findings); no copy overwrites another.

Like the scanner, it skips empty files, symbolic links and `.git` directories.

A pass fails the scan when the scanner exits other than 0 or 1, logs an error (ERR or
FTL: a file it could not read), or writes no valid report for what it found.

Findings are printed with the --report-template given (only rule, file, line and commit
are allowed in it), with the file's path and line in the original, each once; control
characters and bytes that are not UTF-8 in a path are printed escaped. The scanner's JSON
report, with the secret redacted, stays in a temporary directory that is removed. Exit
status: 0 nothing found, 1 a finding, 2 a usage or scanner error, 3 an input that cannot
be scanned safely.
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
import uuid
import zipfile
import zlib

PIECE = 96 * 1024
OVERLAP = 32 * 1024
PREFIX = b"GIF89a\n"
MAX_MEMBER = 64 * 1024 * 1024
MAX_TOTAL = 1024 * 1024 * 1024
UTF16_SNIFF = 512
FIELDS = ("RuleID", "File", "StartLine", "Commit")
# Name parts that make the pinned gitleaks read a file as an archive (measured on 8.30.1).
HIDING = (".7z", ".br", ".bz2", ".gz", ".lz4", ".rar", ".s2", ".sz", ".tar", ".xz", ".zip", ".zst", ".zz")
# Signatures of formats gitleaks may open and this script does not; such a file fails the scan.
UNOPENABLE = ((b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar"), (b"\x28\xb5\x2f\xfd", "zstd"),
              (b"\x04\x22\x4d\x18", "lz4"), (b"LZIP", "lzip"), (b"\xff\x06\x00\x00sNaPpY", "snappy"))


class Unsafe(Exception):
    pass


def fail(code, message):
    sys.stderr.write(f"secret-scan-dir: {message}\n")
    sys.exit(code)


def pieces(data):
    """(start, end) of each piece of `data`. Each piece starts OVERLAP bytes before the end
    of the one before, so every run of at most OVERLAP bytes lies whole in some piece."""
    out, start = [], 0
    while len(data) - start > PIECE:
        cut = data.rfind(b"\n", start + PIECE // 2, start + PIECE)
        end = cut + 1 if cut != -1 else start + PIECE
        out.append((start, end))
        start = end - OVERLAP
    out.append((start, len(data)))
    return out


def shown_text(path):
    """A path as it may be printed: bytes that are not UTF-8 and control characters escaped,
    so a name cannot print a line of its own."""
    text = path.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")
    return re.sub(r"[\x00-\x1f\x7f]", lambda m: f"\\x{ord(m.group()):02x}", text)


def is_text(data):
    head = data[:8192]
    if b"\0" in head:
        return False
    try:
        head.decode("utf-8")
    except UnicodeDecodeError as error:
        return error.start >= len(head) - 3  # a character cut at the end of the sample
    return True


def utf16(data):
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return True
    sample = data[:UTF16_SNIFF]
    if len(sample) < 8:
        return False
    def text(nuls, chars):
        return nuls.count(0) >= 0.9 * len(nuls) and chars.count(0) <= 0.05 * len(chars)
    return text(sample[1::2], sample[0::2]) or text(sample[0::2], sample[1::2])


def decode16(data):
    if data[:2] == b"\xfe\xff":
        return data[2:].decode("utf-16-be", "replace").encode()
    if data[:2] == b"\xff\xfe":
        return data[2:].decode("utf-16-le", "replace").encode()
    sample = data[:UTF16_SNIFF]
    big = sample[0::2].count(0) > sample[1::2].count(0)
    return data.decode("utf-16-be" if big else "utf-16-le", "replace").encode()


def zlib_header(data):
    return len(data) > 2 and data[0] == 0x78 and data[1] in (0x01, 0x5E, 0x9C, 0xDA) and (data[0] * 256 + data[1]) % 31 == 0


def archive_kind(name, data):
    lower = name.lower()
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06") or lower.endswith((".zip", ".jar")):
        return "zip"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if re.match(rb"BZh[1-9]1AY&SY", data[:10]):
        return "bzip2"
    if data[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if data[257:262] == b"ustar" or lower.endswith(".tar"):
        return "tar"
    if lower.endswith(".zz") or zlib_header(data):
        return "zlib"
    for magic, kind in UNOPENABLE:
        if data.startswith(magic):
            raise Unsafe(f"a {kind} archive")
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
    if kind in ("gzip", "bzip2", "xz", "zlib"):
        if kind == "zlib":
            inflate = zlib.decompressobj()
            data = inflate.decompress(data, MAX_MEMBER + 1)
            if len(data) > MAX_MEMBER or not inflate.eof:
                raise Unsafe("a zlib stream is too large or truncated")
        else:
            opener = {"gzip": gzip.GzipFile, "bzip2": bz2.BZ2File, "xz": lzma.LZMAFile}[kind]
            with opener(fileobj=io.BytesIO(data)) as stream:
                data = bounded(stream.read, f"a {kind} stream")
        if data[257:262] != b"ustar":
            yield re.sub(r"\.(gz|tgz|bz2|xz|zz)$", "", name.rsplit("/", 1)[-1].rsplit("!", 1)[-1]) or "content", data
            return
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for info in archive:
            if info.isfile():
                if info.size > MAX_MEMBER:
                    raise Unsafe("a tar member is too large")
                yield info.name, archive.extractfile(info).read()


class Copies:
    def __init__(self, work, name, depth, inventory):
        self.work, self.name, self.depth = work, name, depth
        # Generated copies go in a directory no input path is in or under.
        self.generated_dir = f".secret-scan-copies-{uuid.uuid4().hex}"
        if any(p == self.generated_dir or p.startswith(self.generated_dir + "/") for p in inventory):
            raise Unsafe("an input path collides with the generated directory")
        self.passes = []  # per pass: {copy path: (shown path, first line, first column offset)}
        self.total = self.files = self.generated = 0

    def generated_path(self):
        self.generated += 1
        return f"{self.generated_dir}/{self.generated}"

    def add(self, copy_path, shown, data, level=0, generated=False):
        try:
            self.copy(copy_path, shown, data, level, generated)
        except Unsafe as error:
            if level == 0 and not str(error).startswith(f"{shown_text(shown)}: "):
                raise Unsafe(f"{shown_text(shown)}: {error}") from None
            raise

    def copy(self, copy_path, shown, data, level, generated):
        if not data:
            return
        kind = archive_kind(shown, data) if self.depth > 0 else None
        if kind:
            if kind == "zlib" and not shown.lower().endswith(".zz"):
                # A zlib header in a file not named so is taken for one only if it inflates.
                try:
                    zlib.decompressobj().decompress(data[:4096])
                except zlib.error:
                    kind = None
        if kind:
            if level >= self.depth:
                raise Unsafe(f"an archive nested deeper than --max-archive-depth {self.depth}")
            try:
                for member, content in members(kind, shown, data):
                    self.add(self.generated_path(), f"{shown}!{member}", content, level + 1, True)
            except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, lzma.LZMAError, zlib.error, ValueError, NotImplementedError, RuntimeError) as error:
                raise Unsafe(f"an archive that cannot be opened ({type(error).__name__})") from None
            return
        if utf16(data):
            data = decode16(data)
        name = os.path.basename(shown).lower()
        if any(part in name for part in HIDING) and not is_text(data):
            raise Unsafe("a file named like an archive that this script cannot open")
        if not generated and (any(part in os.path.basename(copy_path).lower() for part in HIDING) or shown_text(copy_path) != copy_path):
            copy_path = self.generated_path()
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
            if copy_path in self.passes[k]:
                raise Unsafe("two inputs would share one copy")
            # The column of the piece's first byte in its line (a piece may start mid-line).
            self.passes[k][copy_path] = (shown, line, start - (data.rfind(b"\n", 0, start) + 1))
            path = os.path.join(self.root(k), copy_path)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            try:
                with open(path, "xb") as f:
                    f.write(PREFIX + data[start:end])
            except FileExistsError:
                raise Unsafe("two inputs would share one copy") from None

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


def valid(results):
    """A report the scanner wrote: a list of findings with the fields this script reads."""
    return isinstance(results, list) and all(
        isinstance(item, dict) and isinstance(item.get("RuleID"), str) and item["RuleID"] and isinstance(item.get("File"), str)
        and isinstance(item.get("StartLine"), int) and item["StartLine"] >= 1 and isinstance(item.get("StartColumn", 1), int)
        and isinstance(item.get("Commit", ""), str) for item in results)


def main(argv):
    if len(argv) < 3:
        fail(2, "usage: secret-scan-dir.py SCANNER [gitleaks dir options] TARGET")
    scanner, target, options = argv[1], argv[-1], argv[2:-1]
    options, body, tail = report_template(options)
    for o in options:
        if o.startswith(("--max-archive-depth=", "--config=", "-c=")) or o == "-c":
            fail(2, f"give {o.split('=')[0]} and its value as two arguments")
    depth = option(options, "--max-archive-depth")
    depth = int(depth) if depth and depth.isdigit() else 0
    # The scanner runs elsewhere; a relative config is the caller's.
    options = [os.path.abspath(o) if i > 0 and options[i - 1] == "--config" else o for i, o in enumerate(options)]
    if not os.path.isdir(target):
        fail(2, f"{target} is not a directory")
    # The current directory is scanned as relative paths (as `gitleaks dir .` names them);
    # any other target is shown with its own prefix.
    tree = os.path.normpath(target) == "."
    work = tempfile.mkdtemp(prefix="secret-scan-dir-")
    try:
        # The pass directory's name ends like the target's (a directory name, never "." or "..").
        base = os.path.basename(os.path.abspath(target))
        name = "tree" if tree else (re.sub(r"[^A-Za-z0-9._-]", "_", base).strip(".") or "target")
        inputs = []

        def unreadable(error):
            raise Unsafe(f"{shown_text(os.path.relpath(error.filename or target, target))}: cannot be read")

        try:
            for folder, dirs, files in os.walk(target, onerror=unreadable):
                dirs[:] = sorted(d for d in dirs if d != ".git" and not os.path.islink(os.path.join(folder, d)))
                for file in sorted(files):
                    path = os.path.join(folder, file)
                    if not os.path.islink(path) and os.path.isfile(path):
                        inputs.append((os.path.relpath(path, target), path))
            copies = Copies(work, name, depth, {rel for rel, _ in inputs})
            for rel, path in inputs:
                if os.path.getsize(path) > MAX_MEMBER:
                    raise Unsafe(f"{shown_text(rel)}: larger than {MAX_MEMBER} bytes")
                try:
                    with open(path, "rb") as f:
                        data = f.read()
                except OSError:
                    raise Unsafe(f"{shown_text(rel)}: cannot be read") from None
                copies.add(rel, rel, data)
        except Unsafe as error:
            fail(3, f"{error}: refusing to scan less than the input")

        def scan(k):
            root = copies.root(k)
            os.makedirs(root, exist_ok=True)
            report = os.path.join(work, f"report-{k:04d}.json")
            command = [scanner, "dir", *options, "--report-format", "json", "--report-path", report, "." if tree else root]
            try:
                done = subprocess.run(command, cwd=root if tree else None, check=False, stderr=subprocess.PIPE)
            except OSError:
                return root, -1, None, b""
            try:
                with open(report, encoding="utf-8") as f:
                    return root, done.returncode, json.load(f), done.stderr
            except (OSError, ValueError):
                return root, done.returncode, None, done.stderr

        # Passes are independent; a few run at once (each start of the scanner costs about
        # half a second, and a large file needs a pass per piece).
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(scan, range(max(1, len(copies.passes)))))
        found, errors = {}, []
        for k, (root, status, results, log) in enumerate(outcomes):
            # The scanner's log, in pass order; an error in it is a file it did not read.
            sys.stderr.buffer.write(log)
            if re.search(rb"(^|\s)(ERR|FTL)\b", re.sub(rb"\x1b\[[0-9;]*m", b"", log)):
                errors.append(f"pass {k} logged an error")
            if status not in (0, 1) or not valid(results) or (status == 1) != bool(results):
                errors.append(f"pass {k} exited {status} with {'no valid report' if not valid(results) else f'{len(results)} findings'}")
                continue
            for item in results:
                rel = item["File"] if tree else os.path.relpath(item["File"], root)
                origin = copies.passes[k].get(rel) if k < len(copies.passes) else None
                if origin is None:
                    errors.append(f"pass {k} reported a file this script did not write")
                    continue
                shown, first, offset = origin
                # Line 1 of a copy is the GIF line; line 2 starts the piece.
                line = first + max(item["StartLine"], 2) - 2
                column = item.get("StartColumn", 1) + (offset if item["StartLine"] <= 2 else 0)
                finding = {"RuleID": item["RuleID"], "File": shown_text(shown if tree else os.path.join(target, shown)),
                           "StartLine": line, "Commit": item.get("Commit", "")}
                # One finding per input, rule, line and column: overlapping pieces report a
                # secret twice, two secrets on one line are two findings.
                found.setdefault((rel, item["RuleID"], line, column, finding["Commit"]), finding)
        sys.stdout.write("".join(re.sub(r"\{\{ \.(\w+) \}\}", lambda m, f=f: str(f[m.group(1)]), body) for f in found.values()) + tail)
        sys.stdout.flush()
        sys.stderr.write(f"secret-scan-dir: {copies.files} files in {max(1, len(copies.passes))} passes of pieces of at most {PIECE} bytes\n")
        if errors:
            fail(2, f"the scan is not complete: {errors[0]}")
        return 1 if found else 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
