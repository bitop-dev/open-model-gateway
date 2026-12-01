#!/usr/bin/env python3
"""Run `gitleaks dir` on copies it reads whole and as text (#944).

Usage: secret-scan-dir.py SCANNER [gitleaks dir options] TARGET

The pinned gitleaks 8.30.1 misses a secret in a directory scan in three ways (measured):

- it reads a file 100,000 bytes at a time, then up to 25,000 bytes further looking for a
  blank line, and without one cuts mid-line: a secret across the cut is in neither part
  (gitleaks #1651; the upstream fix is #2324);
- it reads nothing of a file whose first bytes look like an application type (a PDF, zip,
  wasm, RTF or SQLite signature), even when the rest is text;
- it takes a file whose name contains an archive extension (HIDING), or ends in `.lz` or
  `.mz`, for an archive, and reads nothing of it unless it is one it can open
  (`notes.gz.txt`).

So this script copies every file under TARGET and has gitleaks scan the copies:

- a file of at most WHOLE bytes is one piece, read whole as the scanner would read it;
  a larger one is cut into pieces of at most PIECE bytes: a piece ends at a line end when
  one falls in its second half, else after PIECE bytes (a long line, such as minified
  JSON or base64, is cut mid-line); each starts at least OVERLAP bytes before the end of
  the one before, so every run of up to OVERLAP bytes (a key on one line, a PEM block
  over several) lies whole in at least one piece; a cut inside a base64 run falls a
  multiple of 4 bytes from the run's start, so the scanner can still decode it on both
  sides, and where that splits a hex run at an odd byte a second piece is cut one byte
  off for it;
- each piece starts with the line `GIF89a`, an image signature: gitleaks then reads the
  piece whatever follows (its type check skips application types only). Line numbers are
  counted without it; a rule on the path alone reports line 0;
- piece k of every file is scanned in pass k under the file's own relative path, so the
  config's and the scanner's path allowlists still apply;
- archives (zip and jar, also behind other bytes, tar, gzip, bzip2, xz and zlib, also
  compressed tar) are opened here, to the depth --max-archive-depth gives, every member
  with data (of any tar type) cut the same way and shown as `archive!member`, as
  gitleaks names them; each file is also read as its own bytes, and each decompressed
  stream too (data a reader does not consume: text before or after a zip, after a bzip2
  or xz stream, a second tar in one gzip);
- zlib is read in a file named `.zz` only, as gitleaks reads it; another sign without the
  name (a zip directory at the end, `ustar` in text) counts only if the archive opens;
- UTF-16 text (a byte order mark, or a NUL in most odd or even bytes), also an archive's
  own bytes, is read as UTF-8 as well as raw, as the extras step does for blobs, and
  anything with NULs is also read without them (ASCII in UTF-16 or UTF-32 of any shape);
- a file named with an UNREAD part or ending in UNREAD_FINAL (brotli, zstd, lz4, 7z, rar
  and others gitleaks may decode and this script does not) fails the scan whatever its
  content; so do an archive named or signed so that does not open (also gzip data with
  bytes after its end, a zlib stream that breaks or does not end), a member of an opened archive that cannot be read, a tar header
  whose size Go's reader and Python's read differently, a tar whose headers stop before
  its data does, a 7z, rar, zstd, lz4, lzip, snappy or s2 signature, nesting deeper than
  the depth, a file needing more than MAX_PIECES pieces, input needing more than
  MAX_COPIES copies, and an input it cannot read, rather than leave content unread;
- archive members, decoded or NUL-stripped copies, files named like archives, names that
  are not ASCII and `.gitleaksignore` (which the scanner would obey) are copied in a
  directory no input path uses, under the input's own name and folders with archive
  extensions neutralised (`notes.gz.txt` as `notes_gz.txt`), so rules on a file's name
  still apply, and again under a bare number, so no path allowlist excuses them (an
  archive member named `package-lock.json` is read); no copy overwrites another.

Like the scanner, it skips empty files, symbolic links and `.git` directories.

A pass fails the scan when the scanner exits other than 0 or 1, logs an error (ERR or
FTL: a file it could not read), or writes no valid report for what it found.

Findings are printed with the --report-template given (only rule, file, line and commit
are allowed in it), with the file's path and line in the original, each once (two
secrets on one line are two findings; another copy of the same input adds nothing on a
line already reported); control characters and bytes that are not UTF-8 in a path are
printed escaped. The scanner's JSON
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
import stat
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
# gitleaks reads its first 100,000 bytes in one fragment: a file that fits there with the
# GIF line is one piece, so a run of any length in it is read whole, as the scanner would.
WHOLE = 100_000 - len(PREFIX)
MAX_MEMBER = 64 * 1024 * 1024
MAX_TOTAL = 1024 * 1024 * 1024
UTF16_SNIFF = 512
FIELDS = ("RuleID", "File", "StartLine", "Commit")
# Name parts that make the pinned gitleaks read a file as an archive (measured on 8.30.1).
HIDING = (".7z", ".br", ".bz2", ".gz", ".lz4", ".rar", ".s2", ".sz", ".tar", ".xz", ".zip", ".zst", ".zz")
# Final extensions that hide a plain file too (read as lzip or minlz).
FINAL = (".lz", ".mz")
# Name parts (anywhere in the name, as gitleaks matches them) and final extensions of
# compressed formats gitleaks may decode and this script does not: a file named so fails
# the scan whatever its content. Its content cannot tell: brotli has no signature, a valid
# stream can look like text, and zstd or lz4 data can start with a skippable frame.
UNREAD = (".br", ".s2", ".sz", ".lz4", ".zst", ".7z", ".rar", ".lzma")
UNREAD_FINAL = (".lz", ".mz")
# A file needing more pieces, or input needing more copies, fails the scan, naming it,
# well inside the job's time limit.
MAX_PIECES = 400
MAX_COPIES = 50_000
# Signatures of formats gitleaks may open and this script does not; such a file fails the scan.
UNOPENABLE = ((b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar"), (b"\x28\xb5\x2f\xfd", "zstd"),
              (b"\x04\x22\x4d\x18", "lz4"), (b"LZIP", "lzip"), (b"\xff\x06\x00\x00sNaPpY", "snappy"),
              (b"\xff\x06\x00\x00S2sTwO", "s2"))


class Unsafe(Exception):
    pass


def fail(code, message):
    sys.stderr.write(f"secret-scan-dir: {message}\n")
    sys.exit(code)


# Bytes that can be part of a base64 (standard or URL-safe) run, and of a hex run: 1 in these tables.
RUN = bytes(1 if chr(c).isascii() and (chr(c).isalnum() or chr(c) in "+/_-") else 0 for c in range(256))
HEX = bytes(1 if chr(c) in "0123456789abcdefABCDEF" else 0 for c in range(256))


def pieces(data):
    """(start, end) of each piece of `data`. Each piece starts at least OVERLAP bytes before
    the end of the one before, so every run of at most OVERLAP bytes lies whole in some
    piece. A cut inside a base64 run (a start, or an end mid-line) falls a multiple of 4
    bytes from the run's start, so the scanner can still decode the run on both sides; where
    a hex run around the cut would then be split at an odd byte, a second piece is cut one
    byte off for it."""
    runs, hexes = data.translate(RUN), data.translate(HEX)  # looked up in C, one forward pass per cursor

    def run_start(marks, cursor, at):
        found = marks.rfind(b"\0", cursor[1], at)
        if found != -1:
            cursor[0] = found + 1
        cursor[1] = at
        return cursor[0]

    if len(data) <= WHOLE:
        return [(0, len(data))]
    out, extra, start = [], [], 0
    cursors = {name: [0, 0] for name in ("end", "end hex", "start", "start hex")}
    while len(data) - start > PIECE:
        cut = data.rfind(b"\n", start + PIECE // 2, start + PIECE)
        if cut != -1:
            end = cut + 1
        else:
            end = start + PIECE
            end -= (end - run_start(runs, cursors["end"], end)) % 4
            if (end - run_start(hexes, cursors["end hex"], end)) % 2:
                extra.append((start, end - 1))
        out.append((start, end))
        at = end - OVERLAP
        start = at - (at - run_start(runs, cursors["start"], at)) % 4
        if (start - run_start(hexes, cursors["start hex"], start)) % 2:
            # A piece for the hex run, from one byte earlier; its end falls an even number of
            # bytes from that run's start (no separator in it: the piece's own start).
            hex_end = min(len(data), start - 1 + PIECE)
            if hex_end != len(data):
                separator = hexes.rfind(b"\0", start - 1, hex_end)
                hex_end -= (hex_end - (separator + 1 if separator != -1 else start - 1)) % 2
            extra.append((start - 1, hex_end))
    out.append((start, len(data)))
    return sorted(out + extra)  # in order of their start, as the line count goes


def shown_text(path):
    """A path as it may be printed: bytes that are not UTF-8 and control characters escaped,
    so a name cannot print a line of its own."""
    text = path.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")
    return re.sub(r"[\x00-\x1f\x7f]", lambda m: f"\\x{ord(m.group()):02x}", text)


def hidden_by_name(name):
    """Whether gitleaks would read nothing of a plain file with this base name: one that
    contains an archive extension or ends in FINAL. A name that is not ASCII counts too
    (Go lower-cases `İ` to `i`, so `.zİp` hides a file)."""
    lower = name.lower()
    return not name.isascii() or any(part in lower for part in HIDING) or lower.endswith(FINAL)


def neutral(name):
    """A file or folder name gitleaks reads as a plain file: archive extensions become `_gz`
    and the like, non-ASCII and control characters `_`, and `.gitleaksignore` is renamed so
    the scanner does not take a copy of it as its ignore file."""
    name = re.sub(r"[^\x20-\x7e]", "_", name)
    for part in HIDING + FINAL:
        name = re.sub(re.escape(part), "_" + part[1:], name, flags=re.I)
    if len(name) > 100:
        name = name[:20] + "~" + name[-79:]  # a long name is shortened, keeping its extension
    return "_gitleaksignore" if name.lower() == ".gitleaksignore" else name or "_"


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


def archive_kind(name, data):
    """(kind, sure). Sure when the name or the format's own signature says it is an archive:
    one that does not open then fails the scan. A file taken for one only by a weaker sign
    (`ustar` in text, a zip directory at its end) is read as the file it is if it does not
    open."""
    lower = os.path.basename(name.rsplit("!", 1)[-1]).lower()
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06") or lower.endswith((".zip", ".jar")):
        return "zip", True
    if data[:2] == b"\x1f\x8b" or lower.endswith((".gz", ".tgz")):
        return "gzip", True
    if re.match(rb"BZh[1-9]1AY&SY", data[:10]) or lower.endswith(".bz2"):
        return "bzip2", True
    if data[:6] == b"\xfd7zXZ\x00" or lower.endswith(".xz"):
        return "xz", True
    if lower.endswith(".tar"):
        return "tar", True
    if lower.endswith(".zz"):
        return "zlib", True
    for magic, kind in UNOPENABLE:
        if data.startswith(magic):
            raise Unsafe(f"a {kind} archive")
    if data[257:262] == b"ustar":
        return "tar", False
    if b"PK\x05\x06" in data[-65_557:] and zipfile.is_zipfile(io.BytesIO(data)):
        return "zip", False  # a zip behind other bytes, such as a shebang (.pyz)
    return None, False


# What reading an archive can raise: before it opens, a weak sign is read as a plain file;
# after it opens, a member that cannot be read fails the scan.
MEMBER_ERRORS = (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, lzma.LZMAError, zlib.error, ValueError,
                 NotImplementedError, RuntimeError)


def bounded(read, what):
    data = read(MAX_MEMBER + 1)
    if len(data) > MAX_MEMBER:
        raise Unsafe(f"{what} expands past {MAX_MEMBER} bytes")
    return data


def members(kind, name, data):
    """(member name, bytes, read as bytes only) of an archive. A compressed tar is one
    archive level; its whole decompressed stream is also given, to be read as bytes (a
    second tar, a member type the reader skips)."""
    if kind == "zip":
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                if info.is_dir() and info.file_size == 0:
                    continue
                if info.file_size > MAX_MEMBER:
                    raise Unsafe("a zip member is too large")
                try:
                    with archive.open(info) as member:
                        content = bounded(member.read, "a zip member")
                except MEMBER_ERRORS as error:
                    # The archive opened, so a member it cannot read is content left unread.
                    raise Unsafe(f"a zip member that cannot be read ({type(error).__name__})") from None
                yield info.filename, content, False
        return
    if kind in ("gzip", "bzip2", "xz", "zlib"):
        if kind == "zlib":
            inflate = zlib.decompressobj()
            data = inflate.decompress(data, MAX_MEMBER + 1)
            if len(data) > MAX_MEMBER:
                raise Unsafe(f"a zlib stream expands past {MAX_MEMBER} bytes")
            if not inflate.eof:
                # A stream is read whole or not at all: where one breaks, Go's reader may
                # pass on output that Python's discards.
                raise Unsafe("a zlib stream that does not end")
        else:
            opener = {"gzip": lambda f: gzip.GzipFile(fileobj=f), "bzip2": bz2.BZ2File, "xz": lzma.LZMAFile}[kind]
            with opener(io.BytesIO(data)) as stream:
                data = bounded(stream.read, f"a {kind} stream")
        stripped = re.sub(r"\.(gz|tgz|bz2|xz|zz)$", "", name.rsplit("/", 1)[-1].rsplit("!", 1)[-1], flags=re.I) or "content"
        if data[257:262] != b"ustar":
            yield stripped, data, False
            return
        yield stripped, data, True
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:  # never decompressed here
        try:
            for info in archive:
                # Every member with data, whatever its type: Go's reader gives a member of a
                # type Python does not know (`D`, `Z`) as a file.
                header = data[info.offset_data - 512:info.offset_data]
                if not info.issparse() and len(header) == 512 and go_number(header[124:136]) not in (None, tarfile.nti(header[124:136])):
                    raise Unsafe("a tar header whose size Go and Python read differently")
                # Types Go reads as a header alone, with no data after it.
                if info.size <= 0 or info.isdir() or info.issym() or info.islnk() or info.isfifo() \
                        or info.ischr() or info.isblk():
                    continue
                if info.size > MAX_MEMBER:
                    raise Unsafe("a tar member is too large")
                if info.isreg():
                    content = archive.extractfile(info).read()
                else:
                    content = data[info.offset_data:info.offset_data + info.size]
                yield info.name, content, False
        except MEMBER_ERRORS as error:
            raise Unsafe(f"a tar member that cannot be read ({type(error).__name__})") from None
        # Python stops quietly at a header it cannot parse after the first, where Go fails
        # or reads on; both stop at a zero block (Go at a second one, or fails).
        if data[archive.offset:archive.offset + 512].strip(b"\0"):
            raise Unsafe("a tar whose headers end before its data does")


def go_number(field):
    """An octal tar field as Go's reader reads it (NULs and spaces around it trimmed, cut at
    a NUL), or None where Go reads base-256 as Python does, or fails."""
    if field[:1] and field[0] & 0x80:
        return None
    digits = field.strip(b" \0").split(b"\0", 1)[0]
    if not digits:
        return 0
    return int(digits, 8) if re.fullmatch(rb"[0-7]+", digits) else None


class Copies:
    def __init__(self, work, name, depth, inventory):
        self.work, self.name, self.depth = work, name, depth
        # Generated copies go in a directory no input path is in or under.
        self.generated_dir = f".secret-scan-copies-{uuid.uuid4().hex}"
        if any(p == self.generated_dir or p.startswith(self.generated_dir + "/") for p in inventory):
            raise Unsafe("an input path collides with the generated directory")
        self.passes = []  # per pass: {copy path: (shown path, first line, first column offset)}
        self.total = self.files = self.generated = 0

    def generated_path(self, shown):
        """A path in the generated directory that keeps the input's own name and folders
        (member paths inside an archive too), so rules on a path still apply, with every
        part gitleaks would take for an archive, every non-ASCII or control character and
        every `..` made harmless."""
        self.generated += 1
        parts = [neutral(p) for p in re.split(r"[/!]", shown) if p not in ("", ".", "..")]
        return "/".join([self.generated_dir, str(self.generated), *parts[-4:]] if parts else [self.generated_dir, str(self.generated), "content"])

    def add(self, copy_path, shown, data, level=0, generated=False):
        try:
            self.copy(copy_path, shown, data, level, generated)
        except Unsafe as error:
            if level == 0 and not str(error).startswith(f"{shown_text(shown)}: "):
                raise Unsafe(f"{shown_text(shown)}: {error}") from None
            raise
        except Exception as error:  # noqa: BLE001 - any other failure on an input is a scan that is not complete
            detail = f": {error.strerror}" if isinstance(error, OSError) and error.strerror else ""
            raise Unsafe(f"{shown_text(shown)}: could not be prepared ({type(error).__name__}{detail})") from None

    def copy(self, copy_path, shown, data, level, generated):
        if not data:
            return
        name = os.path.basename(shown.rsplit("!", 1)[-1]).lower()
        if any(part in name for part in UNREAD) or name.endswith(UNREAD_FINAL):
            raise Unsafe("a file named like a compressed format this script cannot open")
        kind, sure = archive_kind(shown, data) if self.depth > 0 else (None, False)
        if kind:
            if level >= self.depth:
                raise Unsafe(f"an archive nested deeper than --max-archive-depth {self.depth}")
            try:
                content, size = [], 0
                for member, member_data, as_bytes in members(kind, shown, data):
                    size += len(member_data)
                    if self.total + size > MAX_TOTAL:
                        raise Unsafe(f"the copies pass {MAX_TOTAL} bytes")
                    content.append((member, member_data, as_bytes))
            except MEMBER_ERRORS as error:
                if sure:
                    raise Unsafe(f"an archive that cannot be opened ({type(error).__name__})") from None
                content = None  # only a weak sign (`ustar` in text): read it as the file it is
            if content is not None:
                for member, member_data, as_bytes in content:
                    inner = f"{shown}!{member}"
                    if as_bytes:
                        self.as_bytes(self.generated_path(inner), inner, member_data)
                    else:
                        self.add(self.generated_path(inner), inner, member_data, level + 1, True)
        # The file's own bytes too, as a plain file (an archive's: data its reader does not
        # consume, such as text after a zip or UTF-16 before one).
        if not generated and (hidden_by_name(os.path.basename(copy_path)) or shown_text(copy_path) != copy_path
                              or os.path.basename(copy_path).lower() == ".gitleaksignore"):
            copy_path = self.generated_path(shown)
        self.as_bytes(copy_path, shown, data)

    def as_bytes(self, copy_path, shown, data):
        """Read `data` as it is and, when it may hold text the scanner would not see, also
        decoded from UTF-16 (a file may start in UTF-16 and go on in ASCII) and without its
        NULs (ASCII in UTF-16 or UTF-32 of any shape), at the same lines."""
        if utf16(data):
            self.leaf(self.generated_path(shown), shown, decode16(data))
        if b"\0" in data:
            self.leaf(self.generated_path(shown), shown, data.replace(b"\0", b""))
        self.leaf(copy_path, shown, data)

    def leaf(self, copy_path, shown, data):
        """Write the pieces of one input, each starting with the GIF line. A generated copy
        is written twice: under the input's name (rules on a path apply) and under a bare
        number (no path allowlist excuses it, as none excused the original in an archive)."""
        targets = [copy_path]
        if copy_path.startswith(self.generated_dir + "/"):
            targets.append(f"{self.generated_dir}/{copy_path.split('/')[1]}-bare")
        for target in targets:
            self.write(target, shown, data)

    def write(self, copy_path, shown, data):
        parts = pieces(data)
        if len(parts) > MAX_PIECES:
            raise Unsafe(f"needs more than {MAX_PIECES} pieces")
        self.files += 1
        if self.files > MAX_COPIES:
            raise Unsafe(f"the input needs more than {MAX_COPIES} copies")
        self.total += len(data)
        if self.total > MAX_TOTAL:
            raise Unsafe(f"the copies pass {MAX_TOTAL} bytes")
        line, at = 1, 0
        for k, (start, end) in enumerate(parts):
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
        and isinstance(item.get("StartLine"), int) and item["StartLine"] >= 0 and isinstance(item.get("StartColumn", 1), int)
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
                    try:
                        mode = os.lstat(path).st_mode
                    except OSError:
                        raise Unsafe(f"{shown_text(os.path.relpath(path, target))}: cannot be read") from None
                    if stat.S_ISREG(mode):
                        inputs.append((os.path.relpath(path, target), path))
            copies = Copies(work, name, depth, {rel for rel, _ in inputs})
            for rel, path in inputs:
                try:
                    if os.path.getsize(path) > MAX_MEMBER:
                        raise Unsafe(f"{shown_text(rel)}: larger than {MAX_MEMBER} bytes")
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
        found, errors, reported_by = {}, [], {}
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
                # Line 1 of a copy is the GIF line; line 2 starts the piece. A rule on the path
                # alone reports line 0.
                line = 0 if item["StartLine"] == 0 else first + max(item["StartLine"], 2) - 2
                column = item.get("StartColumn", 1) + (offset if item["StartLine"] <= 2 else 0)
                finding = {"RuleID": item["RuleID"], "File": shown_text(shown if tree else os.path.join(target, shown)),
                           "StartLine": line, "Commit": item.get("Commit", "")}
                # One finding per input, rule, line and column within one copy: overlapping pieces
                # report a secret twice, two secrets on one line are two findings. Another copy
                # of the same input (raw, decoded, bare) adds nothing on a line already reported.
                key = (shown, item["RuleID"], line, finding["Commit"])
                if reported_by.setdefault(key, rel) == rel:
                    found.setdefault((rel, item["RuleID"], line, column, finding["Commit"]), finding)
        sys.stdout.write("".join(re.sub(r"\{\{ \.(\w+) \}\}", lambda m, f=f: str(f[m.group(1)]), body) for f in found.values()) + tail)
        sys.stdout.flush()
        sys.stderr.write(f"secret-scan-dir: {copies.files} files in {max(1, len(copies.passes))} passes (a file of up to {WHOLE} bytes whole, a larger one in pieces of at most {PIECE})\n")
        if errors:
            fail(2, f"the scan is not complete: {errors[0]}")
        return 1 if found else 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
