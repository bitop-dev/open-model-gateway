#!/usr/bin/env python3
"""Measure two commands in counterbalanced pairs. Verdicts describe B relative to A."""

import argparse
import json
import math
import os
from pathlib import Path
import re
import secrets
import shlex
import stat
import statistics
import subprocess
import time


def command(value):
    try:
        argv = shlex.split(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from error
    if not argv or not argv[0]:
        raise argparse.ArgumentTypeError("expected a command")
    return argv


def work_pattern(value):
    try:
        pattern = re.compile(value)
    except re.error as error:
        raise argparse.ArgumentTypeError(str(error)) from error
    if pattern.groups > 1 or pattern.search("") is not None:
        raise argparse.ArgumentTypeError("expected a nonempty match with at most one count group")
    return pattern


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for arm in ("a", "b"):
        parser.add_argument(
            f"--cmd-{arm}", type=command, required=True, help="quoted argument vector, no shell"
        )
    parser.add_argument("--runs", type=int, default=7, help="measured runs per command (default 7)")
    parser.add_argument("--warmup", type=int, default=1, help="warmups per command (default 1)")
    parser.add_argument("--ballpark", action="store_true", help="allow fewer than five measured runs")
    parser.add_argument(
        "--work-regex", type=work_pattern,
        help="count matches in combined output, or sum one captured decimal count per match",
    )
    parser.add_argument("--timeout", type=float, default=300, help="seconds per trial (default 300)")
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--label")
    args = parser.parse_args(argv)
    if args.runs < (1 if args.ballpark else 5):
        parser.error("--runs must be at least 5 (or at least 1 with --ballpark)")
    if args.warmup < 0:
        parser.error("--warmup cannot be negative")
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be finite and positive")
    return args


def work_count(pattern, output):
    count = 0
    for match in pattern.finditer(output):
        if not match.group():
            raise ValueError("work regex matched an empty string")
        if pattern.groups:
            value = match.group(1)
            if value is None or not value.isdecimal():
                raise ValueError("work regex must capture a nonnegative integer")
            count += int(value)
        else:
            count += 1
    return count


def measure(argv, pattern, timeout):
    started = time.perf_counter_ns()
    try:
        process = subprocess.run(
            argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace", check=False, timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"error": str(error), "returncode": None, "work_count": None, "seconds": None}
    seconds = (time.perf_counter_ns() - started) / 1_000_000_000
    errors = []
    if process.returncode:
        errors.append(f"exit status {process.returncode}")
    count = None
    if pattern is not None:
        try:
            count = work_count(pattern, process.stdout)
            if count == 0:
                errors.append("work regex found zero work")
        except ValueError as error:
            errors.append(str(error))
    return {
        "seconds": seconds, "returncode": process.returncode, "work_count": count,
        "error": "; ".join(errors) if errors else None,
    }


def distribution(samples):
    if not samples:
        return None
    low, high = min(samples), max(samples)
    q1, _, q3 = statistics.quantiles(samples, n=4, method="inclusive") if low != high else [low] * 3
    return {
        "median": statistics.median(samples), "min": low, "max": high,
        "iqr": q3 - q1, "range": high - low,
    }


def compare(a, b, error_count):
    if error_count or a is None or b is None:
        return None, "inconclusive"
    if any(not math.isfinite(median) or median <= 0 for median in (a["median"], b["median"])):
        return None, "inconclusive"
    delta = (b["median"] / a["median"] - 1) * 100
    if not math.isfinite(delta):
        return None, "inconclusive"
    if b["max"] < a["min"]:
        return delta, "faster"
    if b["min"] > a["max"]:
        return delta, "slower"
    return delta, "no measurable difference"


def benchmark(args, run=measure):
    commands = {"a": args.cmd_a, "b": args.cmd_b}
    trials = [
        {"arm": arm, "warmup": index < args.warmup,
         **run(commands[arm], args.work_regex, args.timeout)}
        for index in range(args.warmup + args.runs)
        for arm in ("ab" if index % 2 == 0 else "ba")
    ]
    stats = {
        arm: distribution([
            trial["seconds"] for trial in trials
            if trial["arm"] == arm and not trial["warmup"] and trial["error"] is None
        ])
        for arm in commands
    }
    error_count = sum(trial["error"] is not None for trial in trials)
    delta, verdict = compare(stats["a"], stats["b"], error_count)
    return {
        "label": args.label, "commands": commands, "runs": args.runs, "warmup": args.warmup,
        "ballpark": args.ballpark, "timeout": args.timeout,
        "work_regex": args.work_regex.pattern if args.work_regex is not None else None,
        "trials": trials, "stats_seconds": stats, "error_count": error_count,
        "relative_delta_percent": delta, "verdict": verdict,
    }


def validate_destination(directory, name):
    try:
        mode = os.stat(name, dir_fd=directory, follow_symlinks=False).st_mode
    except FileNotFoundError:
        return
    if stat.S_ISLNK(mode):
        raise OSError("destination is a symlink")
    if not stat.S_ISREG(mode):
        raise OSError("destination is not a regular file")


def render_report(args):
    report = benchmark(args)
    return json.dumps(report, indent=2, allow_nan=False), report["verdict"]


def write_report(args):
    path = args.json_out
    if path.is_symlink():
        raise OSError("destination is a symlink")
    parent = path.parent.resolve(strict=True)
    directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        validate_destination(directory, path.name)
        temporary = f".bench-ab-{secrets.token_hex(16)}.tmp"
        fd = os.open(
            temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600, dir_fd=directory,
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as output:
                rendered, verdict = render_report(args)
                output.write(rendered + "\n")
            validate_destination(directory, path.name)
            os.replace(temporary, path.name, src_dir_fd=directory, dst_dir_fd=directory)
        except BaseException:
            os.unlink(temporary, dir_fd=directory)
            raise
    finally:
        os.close(directory)
    return rendered, verdict


def main(argv=None):
    args = arguments(argv)
    try:
        rendered, verdict = render_report(args) if args.json_out is None else write_report(args)
    except OSError as error:
        raise SystemExit(f"cannot write --json-out: {error}") from error
    print(rendered)
    return int(verdict == "inconclusive")

if __name__ == "__main__":
    raise SystemExit(main())
