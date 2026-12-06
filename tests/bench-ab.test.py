#!/usr/bin/env python3
"""Tests for the counterbalanced benchmark command and its verdicts."""

import contextlib
import io
import json
from pathlib import Path
import runpy
import shlex
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "bench-ab.py"
BENCH = runpy.run_path(SCRIPT)
ARGS = ["--cmd-a", "A", "--cmd-b", "B"]


class BenchmarkTest(unittest.TestCase):
    def timed_report(self, times, *, warmup=0, failed_at=None):
        args = BENCH["arguments"]([
            *ARGS, "--runs", str(len(times) // 2 - warmup), "--warmup", str(warmup),
            "--ballpark", "--label", "fixture",
        ])
        order = []

        def measured(argv, _pattern, timeout):
            self.assertEqual(timeout, 300)
            index = len(order)
            order.append(argv[0])
            failed = index == failed_at
            return {
                "seconds": times[index], "error": "exit status 1" if failed else None,
                "returncode": int(failed), "work_count": None,
            }

        return BENCH["benchmark"](args, measured), order

    def test_counterbalanced_pairs_warmups_and_distributions(self):
        report, order = self.timed_report([900, 800, 4, 8, 10, 5, 6, 12, 14, 7, 8, 16], warmup=1)
        self.assertEqual(order, ["A", "B", "B", "A"] * 3)
        self.assertEqual([run["warmup"] for run in report["trials"]], [True] * 2 + [False] * 10)
        self.assertEqual(report["stats_seconds"]["a"], {
            "min": 8, "max": 16, "median": 12, "iqr": 4, "range": 8,
        })
        self.assertEqual(report["stats_seconds"]["b"], {
            "min": 4, "max": 8, "median": 6, "iqr": 2, "range": 4,
        })
        self.assertEqual(report["relative_delta_percent"], -50)
        self.assertEqual(report["label"], "fixture")
        self.assertEqual(report["verdict"], "no measurable difference")

    def test_overlap_including_touching_ranges(self):
        report, _ = self.timed_report([10, 8, 10, 11])
        self.assertEqual(report["verdict"], "no measurable difference")
        report, _ = self.timed_report([10, 5, 12, 11])
        self.assertEqual(report["verdict"], "no measurable difference")

    def test_clear_speedup_and_slowdown(self):
        report, _ = self.timed_report([10, 5, 6, 12])
        self.assertEqual(report["verdict"], "faster")
        self.assertEqual(report["relative_delta_percent"], -50)
        report, _ = self.timed_report([5, 10])
        self.assertEqual(report["verdict"], "slower")
        self.assertEqual(report["relative_delta_percent"], 100)

    def test_errors_in_warmups_or_measurements_make_verdict_inconclusive(self):
        for failed_at in range(4):
            with self.subTest(failed_at=failed_at):
                report, order = self.timed_report([50, 40, 10, 5], warmup=1, failed_at=failed_at)
                self.assertEqual(order, ["A", "B", "B", "A"])
                self.assertEqual(report["error_count"], 1)
                self.assertEqual(report["verdict"], "inconclusive")
                self.assertIsNone(report["relative_delta_percent"])

    def cli(self, a, b, *rest):
        return subprocess.run([
            sys.executable, "-I", str(SCRIPT),
            "--cmd-a", shlex.join([sys.executable, "-c", a]),
            "--cmd-b", shlex.join([sys.executable, "-c", b]),
            "--runs", "1", "--ballpark", "--warmup", "0", *rest,
        ], capture_output=True, text=True, check=False)

    def test_process_boundary_checks_output_and_writes_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"
            result = self.cli(
                "print('work=2')", "import sys; print('work=3', file=sys.stderr)",
                "--work-regex", r"work=(\d+)", "--json-out", str(path),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report, json.loads(path.read_text(encoding="utf-8")))
            self.assertEqual([trial["work_count"] for trial in report["trials"]], [2, 3])
            self.assertEqual(report["error_count"], 0)

    def test_refuses_symlink_before_starting_trials(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            target = parent / "original.json"
            target.write_text("original")
            link = parent / "result.json"
            marker = parent / "trial-started"
            trial = f"from pathlib import Path; Path({str(marker)!r}).touch()"
            for destination in (target, parent / "missing.json"):
                with self.subTest(destination=destination):
                    link.symlink_to(destination)
                    result = self.cli(trial, trial, "--json-out", str(link))
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn("symlink", result.stderr)
                    self.assertFalse(marker.exists())
                    self.assertTrue(link.is_symlink())
                    link.unlink()
            self.assertEqual(target.read_text(), "original")

    def test_refuses_destination_replaced_by_a_symlink_during_trials(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            target = parent / "original.json"
            target.write_text("original")
            path = parent / "result.json"
            trial = f"from pathlib import Path; Path({str(path)!r}).symlink_to({str(target)!r})"
            result = self.cli(trial, "pass", "--json-out", str(path))
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("symlink", result.stderr)
            self.assertTrue(path.is_symlink())
            self.assertEqual(target.read_text(), "original")
            self.assertEqual(list(parent.glob(".bench-ab-*.tmp")), [])

    def test_missing_parent_fails_before_starting_trials(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            marker = parent / "trial-started"
            trial = f"from pathlib import Path; Path({str(marker)!r}).touch()"
            destination = parent / "missing" / "result.json"
            result = self.cli(trial, trial, "--json-out", str(destination))
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("--json-out", result.stderr)
            self.assertFalse(marker.exists())
            self.assertFalse(destination.parent.exists())

    def test_nonpositive_and_nonfinite_medians_are_inconclusive(self):
        valid = BENCH["distribution"]([1])
        for median in (-1, 0, float("nan"), float("inf")):
            bad = {**valid, "median": median}
            for a, b in ((bad, valid), (valid, bad)):
                with self.subTest(median=median, a=a, b=b):
                    self.assertEqual(BENCH["compare"](a, b, 0), (None, "inconclusive"))

    def test_timeout_applies_to_each_trial(self):
        result = self.cli("import time; time.sleep(10)", "print('done')", "--timeout", "0.5")
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["timeout"], 0.5)
        self.assertEqual(report["verdict"], "inconclusive")
        self.assertIn("timed out", report["trials"][0]["error"])
        self.assertIsNone(report["trials"][0]["returncode"])
        self.assertIsNone(report["trials"][1]["error"])

    def test_missing_zero_invalid_work_and_nonzero_exit(self):
        cases = [
            ("print('nothing')", "zero work"),
            ("print('work=0')", "zero work"),
            ("print('work=bad')", "capture a nonnegative integer"),
            ("print('work=2'); raise SystemExit(7)", "exit status 7"),
        ]
        for code, message in cases:
            with self.subTest(code=code):
                result = self.cli("print('work=1')", code, "--work-regex", r"work=(\w+)")
                self.assertEqual(result.returncode, 1, result.stderr)
                report = json.loads(result.stdout)
                self.assertEqual(report["verdict"], "inconclusive")
                self.assertEqual(report["error_count"], 1)
                self.assertIn(message, report["trials"][1]["error"])

    def test_work_regex_without_capture_counts_matches(self):
        result = self.cli("print('done done')", "print('done')", "--work-regex", "done")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([trial["work_count"] for trial in json.loads(result.stdout)["trials"]], [2, 1])

    def test_argument_refusals_and_defaults(self):
        defaults = BENCH["arguments"](ARGS)
        self.assertEqual((defaults.runs, defaults.warmup, defaults.timeout), (7, 1, 300))
        bad = [
            [], ARGS[:2], [*ARGS, "--runs", "4"], [*ARGS, "--runs", "0", "--ballpark"],
            [*ARGS, "--warmup", "-1"], [*ARGS, "--work-regex", "("],
            [*ARGS, "--work-regex", ""], [*ARGS, "--work-regex", "(a)(b)"],
            [*ARGS, "--cmd-a", "'"], [*ARGS, "--cmd-a", " "],
            [*ARGS, "--timeout", "0"], [*ARGS, "--timeout", "-1"],
            [*ARGS, "--timeout", "nan"], [*ARGS, "--timeout", "inf"],
        ]
        for argv in bad:
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    BENCH["arguments"](argv)
                self.assertEqual(caught.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
