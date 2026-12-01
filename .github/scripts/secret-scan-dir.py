#!/usr/bin/env python3
"""Run `gitleaks dir` so that a secret in a long text file is found across read cuts (#944).

Usage: secret-scan-dir.py SCANNER [gitleaks dir options] TARGET

gitleaks 8.30.1 reads a file in a directory scan 100,000 bytes at a time, then up to 25,000
bytes further looking for a blank line, and without one cuts mid-line: a secret across the
cut is in neither part and is not reported (gitleaks #1651; the upstream fix, #2324, is not
released). This script runs the scanner on TARGET as it is, then once per piece index on
copies of the text files the scanner would cut: each file larger than WHOLE bytes with no
NUL byte is cut into pieces of at most PIECE bytes, each starting at least OVERLAP bytes
before the end of the one before, so every run of up to OVERLAP bytes (a key on one line,
a PEM block over several) lies whole in one piece. A piece ends at a line end when one
falls in its second half and starts at a line start when one is near; a line longer than
that is cut mid-line with the same overlap. A copy keeps the file's path relative to
TARGET, and the scanner reads the copies from their own directory (`.`), so a path
allowlist sees the same relative path as in a scan of `.` (with another TARGET the scanner
matches the whole file by the path it was given).

Smaller files and files with NUL bytes (archives, UTF-16, binaries) are read by the scanner
as before; a text member of an archive is still cut by the scanner. A file that is cut is
reported from its pieces only: they cover all of it, and the scanner's own read reports a
column relative to its cut.

Each run writes a JSON report (the secret redacted with --redact) to a temporary directory
that is removed. Findings are printed once each, at their file and line in the original,
with the --report-template given (it may print rule, file, line and commit only, so no
secret reaches a log). Exit status: 0 nothing found, 1 a finding, 2 a usage or scanner error.
"""

import concurrent.futures
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile

WHOLE = 100_000  # the scanner reads a file of this size in one part
PIECE = 96 * 1024
OVERLAP = 32 * 1024
FIELDS = ("RuleID", "File", "StartLine", "Commit")


def fail(message):
    sys.stderr.write(f"secret-scan-dir: {message}\n")
    sys.exit(2)


def pieces(data):
    """(start, end) of each piece of `data`, in order."""
    out, start = [], 0
    while len(data) - start > PIECE:
        cut = data.rfind(b"\n", start + PIECE // 2, start + PIECE)
        end = cut + 1 if cut != -1 else start + PIECE
        out.append((start, end))
        line = data.rfind(b"\n", start, end - OVERLAP) + 1  # the start of the line the overlap begins in
        start = line if end - OVERLAP - line <= PIECE // 8 else end - OVERLAP
    out.append((start, len(data)))
    return out


def options_and_template(options):
    """The scanner options without the report options, and the report template as the parts
    before, inside and after its `{{ range . }}...{{ end }}` loop."""
    rest, report, i = [], {}, 0
    while i < len(options):
        if options[i] in ("--report-format", "--report-template", "--report-path", "-f", "-r"):
            if i + 1 == len(options):
                fail(f"{options[i]} needs a value")
            report[options[i]], i = options[i + 1], i + 2
        elif options[i] in ("--config", "-c"):
            if i + 1 == len(options):
                fail(f"{options[i]} needs a value")
            # The extra passes run in another directory: the config is named absolutely.
            rest += [options[i], os.path.abspath(options[i + 1])]
            i += 2
        elif options[i].startswith(("--report-", "-f=", "-r=", "--config=", "-c=")):
            fail("give the report and config options as separate words")
        else:
            rest.append(options[i])
            i += 1
    if set(report) != {"--report-format", "--report-template", "--report-path"} \
            or report["--report-format"] != "template" or report["--report-path"] != "-":
        fail("give --report-format template, --report-template FILE and --report-path -")
    with open(report["--report-template"], encoding="utf-8") as f:
        loop = re.fullmatch(r"(.*)\{\{ range \. \}\}(.*)\{\{ end \}\}(.*)", f.read(), re.S)
    if not loop or set(re.findall(r"\{\{(.*?)\}\}", "".join(loop.groups()))) - {f" .{name} " for name in FIELDS}:
        fail(f"the report template may only loop over the findings and print {', '.join(FIELDS)}")
    return rest, loop.groups()


def main(argv):
    if len(argv) < 3:
        fail("usage: secret-scan-dir.py SCANNER [gitleaks dir options] TARGET")
    scanner, target = argv[1], argv[-1]
    options, (head, body, tail) = options_and_template(argv[2:-1])
    if not os.path.isdir(target):
        fail(f"{target} is not a directory")
    work = tempfile.mkdtemp(prefix="secret-scan-dir-")
    try:
        # passes[k] maps a relative path to (first line, first column offset) of its piece k.
        passes, cut = [], set()

        def unreadable(error):
            fail(f"cannot read {error.filename}: {error.strerror}")

        for parent, dirs, files in os.walk(target, onerror=unreadable):
            dirs[:] = sorted(d for d in dirs if d != ".git" and not os.path.islink(os.path.join(parent, d)))
            for name in sorted(files):
                path = os.path.join(parent, name)
                if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) <= WHOLE:
                    continue
                with open(path, "rb") as f:
                    data = f.read()
                if b"\0" in data:
                    continue
                rel = os.path.relpath(path, target)
                cut.add(os.path.normpath(os.path.join(target, rel)))
                line, counted = 1, 0
                for k, (start, end) in enumerate(pieces(data)):
                    if k == len(passes):
                        passes.append({})
                    line, counted = line + data.count(b"\n", counted, start), start
                    passes[k][rel] = (line, start - (data.rfind(b"\n", 0, start) + 1))
                    copy = os.path.join(work, str(k), rel)
                    os.makedirs(os.path.dirname(copy), exist_ok=True)
                    with open(copy, "wb") as f:
                        f.write(data[start:end])

        def scan(k):
            cwd = None if k is None else os.path.join(work, str(k))
            report = os.path.join(work, f"report-{k}.json")
            # The extra passes' own log is shown only when one fails.
            run = subprocess.run([scanner, "dir", *options, "--report-format", "json", "--report-path", report,
                                  target if k is None else "."], cwd=cwd, stdout=subprocess.DEVNULL,
                                 stderr=None if k is None else subprocess.PIPE, check=False)
            status = run.returncode
            try:
                with open(report, encoding="utf-8") as f:
                    found = json.load(f) if status == 1 else []
            except (OSError, ValueError):
                found = None
            if status not in (0, 1) or not isinstance(found, list):
                sys.stderr.buffer.write(run.stderr or b"")
                fail(f"the scanner failed on {'the target' if k is None else f'pass {k}'} (exit {status})")
            return k, found

        findings = {}
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            for k, found in pool.map(scan, [None, *range(len(passes))]):
                for item in found:
                    line, column = item["StartLine"], item.get("StartColumn", 0)
                    if k is None and os.path.normpath(item["File"]) in cut:
                        continue
                    if k is not None:
                        rel = os.path.normpath(item["File"])
                        if rel not in passes[k]:
                            fail(f"pass {k} reported a file it was not given")
                        first, offset = passes[k][rel]
                        # gitleaks counts a column from 1 on a read's first line and from 2 on
                        # the others: the column from 0 in the original line, for de-duplication.
                        column = column - 1 + offset if line == 1 else column - 2
                        line = first + line - 1 if line else 0
                        item = {**item, "File": os.path.normpath(os.path.join(target, rel)), "StartLine": line}
                    # Overlapping pieces report a secret twice: one finding per file, rule, line
                    # and column.
                    findings.setdefault((item["File"], item["RuleID"], line, column, item.get("Commit", "")), item)
        out = [re.sub(r"\{\{ \.(\w+) \}\}", lambda m, f=f: str(f.get(m.group(1), "")), body) for f in findings.values()]
        sys.stdout.write(head + "".join(out) + tail)
        sys.stderr.write(f"secret-scan-dir: {len(passes)} extra passes over the text files longer than {WHOLE} bytes\n")
        return 1 if findings else 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(2))  # so the temporary directory is removed
    try:
        sys.exit(main(sys.argv))
    except Exception as error:  # noqa: BLE001 - never a status that reads as a finding
        fail(f"{type(error).__name__}: {error}")
