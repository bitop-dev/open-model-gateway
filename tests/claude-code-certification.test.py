import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("certification", ROOT / "scripts/claude-code-certification.py")
cert = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cert)

WS = "0190f0a0-0000-7000-8000-000000000001"
KEY_ID = "0190f0a0-0000-7000-8000-0000000000aa"
KEY = f"omg_{KEY_ID.replace('-', '')}.{'f' * 64}"
ADMIN = "omg_admin_00000000000000000000000000000000.fixture-admin-token-not-real"
SECRET_TEXT = "private fixture response text"
TRUE_SHA = cert.sha256("/bin/true")


def private_file(folder, name, text, mode=0o600):
    path = Path(folder) / name
    path.write_text(text)
    path.chmod(mode)
    return path


def argv(folder, *extra, allow=True):
    key = private_file(folder, "key", KEY + "\n")
    admin = private_file(folder, "admin", ADMIN + "\n")
    base = ["certification", "--origin", "https://gateway.invalid", "--model", "company/fast", "--denied-model", "company/other",
            "--workspace-id", WS, "--key-file", str(key), "--admin-token-file", str(admin), "--claude", "/bin/true",
            "--summary", str(Path(folder) / "summary.json"), "--route", "native"]
    return base + list(extra) + (["--allow-paid-request"] if allow else [])


def seen(**kw):
    base = {"text_deltas": 1, "thinking_deltas": 0, "blocks": {"text"}, "tools": [], "compacted": False, "cancelled": False, "timed_out": False, "exit_code": 0,
            "result": {"subtype": "success", "is_error": False, "num_turns": 1, "usage_present": True, "input_tokens": 10, "output_tokens": 2,
                       "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0, "api_error_status": None}}
    base.update(kw)
    return base


class Gateway:
    """Management API fixture: a $10 lifetime budget, and the run's requests per session."""

    def __init__(self, budget="10000000", cancel_state=("cancelled", "unknown", "250000", None), period="lifetime", probe_cost="1200"):
        self.budget, self.used, self.rows, self.cancel_state, self.period, self.probe_cost = budget, 0, {}, cancel_state, period, probe_cost
        self.workspace, self.key_id, self.model, self.policy_reads, self.drop_windows_after = WS, KEY_ID, "company/fast", 0, False

    deadline = None

    def remaining(self):
        return cert.Management.remaining(self)

    def get(self, path, query=None):
        if path.endswith("/policy"):
            self.policy_reads += 1
            windows = [{"layer": "platform", "period": self.period, "window_start": "2026-11-30T00:00:00Z", "amount_microusd": self.budget,
                        "used_microusd": str(self.used), "usage_visible": True, "unresolved_usage": False}] if self.budget else []
            return {"budgets": [] if self.drop_windows_after and self.policy_reads > 1 else windows}
        if path == "/api/v1/platform/logs/requests":
            assert "workspace_id" not in query, "rows of every workspace are read"
            return {"data": self.rows.get(query["session_id"], []), "next_cursor": None}
        root = path.rsplit("/", 1)[1]
        for rows in self.rows.values():
            for row in rows:
                if row["root_request_id"] == root:
                    return {"attempts": row["_attempts"]}
        raise AssertionError(path)

    def record(self, session, cancel=False):
        if session.endswith("-refusal"):
            return
        state, accounting, held, cost = self.cancel_state if cancel else ("succeeded", "settled", "0", self.probe_cost if session.endswith("-probe") else "1200")
        root = f"0190f0a0-0000-7000-8000-{sum(len(r) for r in self.rows.values()):012d}"
        attempt = {"state": state, "accounting_state": accounting, "held_microusd": held, "cost_microusd": cost, "error_message": SECRET_TEXT, "streamed": True,
                   "input_tokens": None if cancel else "10", "output_tokens": None if cancel else "2"}
        self.rows.setdefault(session, []).append({"root_request_id": root, "status": state, "cost_microusd": cost, "held_microusd": held, "model": self.model,
                                                  "streamed": True, "upstream_model": SECRET_TEXT, "app": SECRET_TEXT,
                                                  "workspace": {"id": self.workspace, "kind": "team"}, "key": {"id": self.key_id}, "_attempts": [attempt]})
        self.used += int(cost or 0) + (int(held) if accounting in ("pending", "unknown") else 0)


def fake_run(gateway, outcomes=None, budgets=None):
    outcomes = outcomes or {}

    def run(self, session, prompt, turns, tools="", resume=None, conversation=None, model=None, thinking=False, cancel=False, budget_usd=None):
        name = next(n for n in cert.SCENARIOS if session.endswith(n))
        if budgets is not None:
            budgets.append(budget_usd)
        gateway.record(session, cancel=cancel)
        if name in outcomes:
            if isinstance(outcomes[name], BaseException):
                raise outcomes[name]
            return outcomes[name]
        if name == "refusal":
            return seen(text_deltas=0, blocks=set(), result={"subtype": "success", "is_error": True, "num_turns": 1, "usage_present": False,
                                                              "input_tokens": None, "output_tokens": None, "cache_read_input_tokens": None,
                                                              "cache_creation_input_tokens": None, "api_error_status": 403})
        if name == "tool_use":
            (self.cwd / cert.NOTE).write_text("beta\n")
            return seen(tools=["Read", "Edit"], blocks={"text", "tool_use"})
        if name == "thinking":
            return seen(blocks={"thinking", "text"}, thinking_deltas=3)
        if name in ("cache_write", "cache_read"):
            s = seen()
            s["result"]["cache_creation_input_tokens" if name == "cache_write" else "cache_read_input_tokens"] = 5
            return s
        if name == "compaction":
            return seen(compacted=True)
        if name == "cancel":
            return seen(cancelled=True, result=None, exit_code=130)
        return seen()

    return run


class CertificationTests(unittest.TestCase):
    def setUp(self):
        # No machine-managed settings on the machine running the tests.
        # The fixture CLI is /bin/true, pinned here in place of the release's binaries.
        for patcher in (patch.object(cert, "MANAGED_SETTINGS", (Path("/nonexistent/omg-cc-cert/managed"),)), patch.object(cert, "platform_checkable", lambda: True),
                        patch.object(cert, "PINNED_SHA256", {"fixture": TRUE_SHA})):
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_main(self, args, gateway=None, outcomes=None, version="2.1.326", budgets=None):
        gateway = gateway or Gateway()
        out, err = io.StringIO(), io.StringIO()

        def send_probe(origin, key, context, model, session):
            gateway.record(session)
            return 200
        with patch("sys.argv", args), patch.object(cert.Client, "version", lambda self: version), \
             patch.object(cert.Client, "run", fake_run(gateway, outcomes, budgets)), patch.object(cert.Management, "get", lambda self, p, q=None: gateway.get(p, q)), \
             patch.object(cert, "discovery", lambda *a: {"result": "pass", "reason": None, "http_status": 200}), patch.object(cert, "send_probe", send_probe), \
             patch.object(cert, "ACCOUNTING_WAIT", 0), patch.object(cert, "PROBE_WAIT", 0), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cert.main()
        return code, out.getvalue() + err.getvalue()

    def test_no_opt_in_means_no_file_read_client_or_network(self):
        args = ["certification", "--origin", "https://gateway.invalid", "--model", "m", "--denied-model", "d", "--workspace-id", WS,
                "--key-file", "/does-not-exist", "--admin-token-file", "/does-not-exist", "--summary", "/tmp/never.json",
                "--claude", "/bin/true", "--route", "native"]
        err = io.StringIO()
        with patch("sys.argv", args), patch.object(cert.subprocess, "Popen") as popen, patch.object(cert.subprocess, "run") as run, \
             patch.object(cert.urllib.request, "build_opener") as network, contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit):
                cert.main()
        self.assertIn("--allow-paid-request is required", err.getvalue())
        popen.assert_not_called()
        run.assert_not_called()
        network.assert_not_called()

    def test_preconditions_refuse_before_any_client_or_network(self):
        cases = [
            ("--origin", "http://gateway.invalid"), ("--origin", "https://user:pass@gateway.invalid"), ("--origin", "https://gateway.invalid/v1"),
            ("--origin", "https://gateway.invalid?x=1"), ("--max-usd", "10.01"), ("--max-usd", "0"), ("--max-usd", "nan"), ("--model", "has space"),
            ("--workspace-id", "not-a-uuid"), ("--claude", "claude"), ("--claude", "/nonexistent/claude"),             ("--summary", "/nonexistent/omg-cc-cert/summary.json"),
        ]
        for flag, value in cases:
            with tempfile.TemporaryDirectory() as folder, self.subTest(flag=flag, value=value):
                args = argv(folder)
                if flag in args:
                    args[args.index(flag) + 1] = value
                else:
                    args[1:1] = [flag, value]
                with patch("sys.argv", args), patch.object(cert.subprocess, "Popen") as popen, patch.object(cert.subprocess, "run") as run, \
                     patch.object(cert.urllib.request, "build_opener") as network, contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(cert.main(), 2)
                popen.assert_not_called()
                run.assert_not_called()
                network.assert_not_called()

    def test_credential_files_must_be_private_distinct_and_of_their_kind(self):
        for mode in (0o644, 0o640, 0o604, 0o700, 0o200):
            with tempfile.TemporaryDirectory() as folder, self.subTest(mode=oct(mode)):
                args = argv(folder)
                Path(args[args.index("--key-file") + 1]).chmod(mode)
                self.assertEqual(self.run_main(args)[0], 2)
        with tempfile.TemporaryDirectory() as folder:
            args = argv(folder)
            Path(args[args.index("--key-file") + 1]).chmod(0o400)
            self.assertEqual(self.run_main(args)[0], 0, "read-only for the owner is private too")
        with tempfile.TemporaryDirectory() as folder:
            # A symbolic link to a private file is refused, not followed.
            args = argv(folder)
            key = Path(args[args.index("--key-file") + 1])
            link = Path(folder) / "key-link"
            link.symlink_to(key)
            args[args.index("--key-file") + 1] = str(link)
            code, output = self.run_main(args)
            self.assertEqual(code, 2)
            self.assertIn("symbolic link", output)
        with tempfile.TemporaryDirectory() as folder, patch.object(cert.os, "getuid", lambda uid=os.getuid(): uid + 1):
            self.assertEqual(self.run_main(argv(folder))[0], 2, "a file another user owns")
        with tempfile.TemporaryDirectory() as folder:
            args = argv(folder)
            private_file(folder, "admin", "not-an-admin-token\n")
            self.assertEqual(self.run_main(args)[0], 2)
        with tempfile.TemporaryDirectory() as folder:
            args = argv(folder)
            private_file(folder, "key", ADMIN + "\n")
            self.assertEqual(self.run_main(args)[0], 2)

    def test_another_claude_code_version_is_refused_before_any_request(self):
        with tempfile.TemporaryDirectory() as folder:
            gateway = Gateway()
            code, output = self.run_main(argv(folder), gateway, version="2.1.999")
            self.assertEqual(code, 2)
            self.assertIn("does not report version 2.1.326", output)
            self.assertEqual(gateway.rows, {})
            self.assertFalse((Path(folder) / "summary.json").exists())

    def test_no_lifetime_budget_or_a_larger_one_is_refused_before_any_request(self):
        for budget, period in ((None, "lifetime"), ("10000001", "lifetime"), ("5000000", "month"), ("5000000", "day")):
            with tempfile.TemporaryDirectory() as folder, self.subTest(budget=budget, period=period):
                gateway = Gateway(budget=budget, period=period)
                code, output = self.run_main(argv(folder), gateway)
                self.assertEqual(code, 2)
                self.assertIn("set one before the run", output)
                self.assertEqual(gateway.rows, {})
        # A lower --max-usd needs a budget no larger than it.
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(self.run_main(argv(folder, "--max-usd", "5"))[0], 2)

    def test_a_clean_run_passes_and_its_summary_holds_no_secret_or_text(self):
        with tempfile.TemporaryDirectory() as folder:
            code, output = self.run_main(argv(folder))
            self.assertEqual(code, 0, output)
            summary = json.loads((Path(folder) / "summary.json").read_text())
            self.assertTrue(summary["all_checks_passed"])
            self.assertEqual([s["result"] for s in summary["scenarios"]], ["pass"] * len(cert.SCENARIOS))
            self.assertEqual(summary["claude_code_version"], "2.1.326")
            self.assertEqual(summary["accounting"]["result"], "pass")
            cancel = summary["accounting"]["requests"]["cancel"][0]
            self.assertEqual(cancel["cost_states"], ["unknown"])
            self.assertEqual(summary["accounting"]["requests"]["refusal"], [])
            self.assertEqual((summary["probe"]["result"], summary["probe"]["key_id"]), ("pass", KEY_ID))
            self.assertEqual(len(summary["accounting"]["requests"]["probe"]), 1)
            self.assertEqual((summary["claude_code_sha256"], summary["claude_code_platform"]), (TRUE_SHA, "fixture"))
            self.assertIsNone(summary["stop_reason"])
            self.assertEqual([p.name for p in Path(folder).iterdir() if p.name.endswith(".tmp")], [], "the staged file is published, not left")
            self.assertFalse(summary["aborted"])
            text = json.dumps(summary) + output
            for secret in (KEY, ADMIN, SECRET_TEXT, "Reply with", "Count from"):
                self.assertNotIn(secret, text)

    def test_the_first_unexpected_result_stops_the_run(self):
        with tempfile.TemporaryDirectory() as folder:
            gateway = Gateway()
            code, output = self.run_main(argv(folder), gateway, outcomes={"tool_use": seen(tools=["Read"])})
            self.assertEqual(code, 1)
            summary = json.loads((Path(folder) / "summary.json").read_text())
            results = {s["name"]: s["result"] for s in summary["scenarios"]}
            self.assertEqual(results["tool_use"], "fail")
            self.assertEqual([results[n] for n in ("thinking", "cache_write", "cache_read", "compaction", "cancel")], ["not_run"] * 5)
            self.assertEqual(summary["stop_reason"], "unexpected_result")
            self.assertFalse(summary["all_checks_passed"])
            self.assertFalse(any(s.endswith("-thinking") for s in gateway.rows))

    def test_the_probe_stops_a_key_outside_the_budgeted_workspace_before_claude_code_runs(self):
        cases = {"no_request_in_a_visible_workspace": lambda g: setattr(g, "record", lambda session, cancel=False: None),
                 "request_outside_workspace": lambda g: setattr(g, "workspace", "0190f0a0-0000-7000-8000-0000000000ff"),
                 "another_model_recorded": lambda g: setattr(g, "model", "company/other"),
                 "key_not_identified": lambda g: setattr(g, "key_id", None)}
        for reason, change in cases.items():
            with tempfile.TemporaryDirectory() as folder, self.subTest(reason=reason):
                gateway = Gateway()
                change(gateway)
                code, output = self.run_main(argv(folder), gateway)
                self.assertEqual(code, 1)
                self.assertIn(f"FAIL probe: {reason}", output)
                summary = json.loads((Path(folder) / "summary.json").read_text())
                self.assertEqual(summary["probe"]["reason"], reason)
                self.assertEqual({s["result"] for s in summary["scenarios"]}, {"not_run"})
                self.assertEqual(set(gateway.rows) - {f"omg-cc-cert-{summary['run_id']}-probe"}, set(), "Claude Code never ran")
                self.assertFalse(summary["all_checks_passed"])

    def test_the_probe_sends_one_bounded_request_with_its_session_label(self):
        sent = []

        class Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n):
                return b"{}"

        class Opener:
            def open(self, request, timeout):
                sent.append(request)
                return Response()
        with patch.object(cert, "opener", lambda context: Opener()):
            self.assertEqual(cert.send_probe("https://g.invalid", KEY, None, "company/fast", "omg-cc-cert-x-probe"), 200)
        self.assertEqual(len(sent), 1)
        body = json.loads(sent[0].data)
        self.assertEqual((body["model"], body["max_tokens"], "stream" in body), ("company/fast", 1, False))
        self.assertEqual(sent[0].full_url, "https://g.invalid/v1/messages")
        self.assertEqual(sent[0].get_header("X-session-id"), "omg-cc-cert-x-probe")

    def test_claude_codes_budget_is_what_is_left_rounded_down_and_the_cap_stops_the_run(self):
        budgets = []
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(self.run_main(argv(folder), budgets=budgets)[0], 0)
        self.assertEqual(budgets[0], 9.99, "$10 less the probe's 1,200 micro-USD, rounded down to a cent")
        self.assertTrue(all(b <= 10 for b in budgets))
        with tempfile.TemporaryDirectory() as folder:
            gateway = Gateway(probe_cost="9995000")
            code, output = self.run_main(argv(folder), gateway)
            self.assertEqual(code, 1)
            summary = json.loads((Path(folder) / "summary.json").read_text())
            self.assertTrue(summary["stopped_at_cap"])
            self.assertEqual({s["result"] for s in summary["scenarios"]}, {"not_run"})

    def test_a_run_over_the_cap_or_a_lost_budget_window_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            code, output = self.run_main(argv(folder), Gateway(budget="10000000", cancel_state=("cancelled", "unknown", "9995000", None)))
            self.assertEqual(code, 1)
            self.assertIn("run_exceeded_max_usd", output)
        with tempfile.TemporaryDirectory() as folder:
            gateway = Gateway()
            gateway.drop_windows_after = True
            code, output = self.run_main(argv(folder), gateway)
            self.assertEqual(code, 1)
            self.assertIn("budget_platform_lifetime:missing_after", output)

    def test_a_scenario_that_raises_fails_and_the_summary_is_still_written(self):
        with tempfile.TemporaryDirectory() as folder:
            gateway = Gateway()
            code, output = self.run_main(argv(folder), gateway, outcomes={"tool_use": cert.ClientFailed("output_exceeded_bound")})
            self.assertEqual(code, 1)
            summary = json.loads((Path(folder) / "summary.json").read_text())
            results = {s["name"]: (s["result"], s.get("reason")) for s in summary["scenarios"]}
            self.assertEqual(results["tool_use"], ("fail", "error_output_exceeded_bound"))
            self.assertEqual(results["thinking"], ("not_run", None))
            self.assertIsNotNone(summary["accounting"])
            self.assertEqual(len(summary["accounting"]["requests"]["tool_use"]), 1, "its request is still accounted for")

    def test_each_scenario_needs_its_own_evidence(self):
        cases = {
            "refusal": seen(text_deltas=0, result=dict(seen()["result"], is_error=True, api_error_status=400)),
            "cache_write": seen(),
            "compaction": seen(compacted=True, result=dict(seen()["result"], subtype="error_during_execution", is_error=True)),
            "stream_text": seen(exit_code=1),
        }
        for name, outcome in cases.items():
            with tempfile.TemporaryDirectory() as folder, self.subTest(name=name):
                code, output = self.run_main(argv(folder), outcomes={name: outcome})
                self.assertEqual(code, 1)
                self.assertIn(f"FAIL {name}", output)

    def test_a_cancelled_turn_settled_as_zero_without_usage_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            gateway = Gateway(cancel_state=("cancelled", "settled", "0", "0"))
            code, output = self.run_main(argv(folder), gateway)
            self.assertEqual(code, 1)
            self.assertIn("cancel:settled_as_zero_without_usage", output)

    def test_accounting_findings(self):
        def request(**kw):
            r = {"request_id": "r", "status": "succeeded", "attempts": 1, "attempt_states": ["succeeded"], "cost_states": ["settled"], "usage_present": [True], "attempt_streamed": [True],
                 "attempt_known_cost_microusd": ["10"], "known_cost_microusd": 10, "held_microusd": 0, "unknown_without_hold": False, "cost_unknown": False}
            r.update(kw)
            return r
        self.assertEqual(cert.accounting_findings({"stream_text": [request()]}, False, {"stream_text": "pass"}), [])
        self.assertIn("not_terminal_or_still_held", cert.accounting_findings({}, True, {}))
        self.assertIn("refusal_was_dispatched", cert.accounting_findings({"refusal": [request()]}, False, {}))
        self.assertIn("stream_text:no_requests_recorded", cert.accounting_findings({"stream_text": []}, False, {"stream_text": "pass"}))
        self.assertIn("stream_text:request_outside_workspace", cert.accounting_findings({"stream_text": [request(in_workspace=False)]}, False, {}))
        self.assertIn("stream_text:another_model_recorded", cert.accounting_findings({"stream_text": [request(model_matches=False)]}, False, {}))
        self.assertIn("stream_text:another_key_recorded", cert.accounting_findings({"stream_text": [request(key_id="other")]}, False, {}, key_id=KEY_ID))
        self.assertIn("stream_text:not_succeeded", cert.accounting_findings({"stream_text": [request(status="failed")]}, False, {}))
        self.assertIn("stream_text:no_attempt_recorded", cert.accounting_findings({"stream_text": [request(attempts=0)]}, False, {}))
        self.assertIn("accounting_incomplete", cert.accounting_findings({}, True, {}, complete=False))
        failed = request(status="failed", attempt_states=["failed"], cost_states=["unknown"], held_microusd=5)
        self.assertIn("cancel:not_recorded_as_cancelled", cert.accounting_findings({"cancel": [failed]}, False, {}))
        self.assertIn("stream_text:attempt_without_reservation", cert.accounting_findings({"stream_text": [request(cost_states=["missing"], attempt_known_cost_microusd=[None])]}, False, {}))
        cut = request(status="cancelled", attempt_states=["cancelled"], cost_states=["unknown"], held_microusd=5, usage_present=[False], attempt_known_cost_microusd=[None])
        self.assertEqual(cert.accounting_findings({"cancel": [cut, request()]}, False, {}), ["cancel:more_requests_than_turns"],
                         "another request of the session is judged on its own; only the turn bound flags it")
        self.assertIn("cancel:not_recorded_as_cancelled", cert.accounting_findings({"cancel": [dict(cut, attempt_streamed=[False])]}, False, {}))
        self.assertIn("cancel:not_recorded_as_cancelled", cert.accounting_findings({"cancel": [cut, dict(cut)]}, False, {}), "two cancelled attempts")
        self.assertIn("tool_use:more_requests_than_turns", cert.accounting_findings({"tool_use": [request()] * 5}, False, {}))
        self.assertIn("probe:more_requests_than_turns", cert.accounting_findings({"probe": [request(), request()]}, False, {}))
        self.assertIn("cancel:not_succeeded", cert.accounting_findings({"cancel": [cut, request(status="failed")]}, False, {}))
        self.assertIn("thinking:unknown_usage", cert.accounting_findings({"thinking": [request(cost_states=["unknown"], held_microusd=5)]}, False, {}))
        self.assertIn("cancel:unknown_cost_without_hold", cert.accounting_findings({"cancel": [request(status="cancelled", attempt_states=["cancelled"], cost_states=["unknown"], unknown_without_hold=True)]}, False, {}))
        self.assertIn("cancel:not_recorded_as_cancelled", cert.accounting_findings({"cancel": [request()]}, False, {}))

    def test_zero_reported_tokens_are_not_usage(self):
        gateway = Gateway(cancel_state=("cancelled", "settled", "0", "0"))
        gateway.record("omg-cc-cert-x-cancel", cancel=True)
        gateway.rows["omg-cc-cert-x-cancel"][0]["_attempts"][0].update(input_tokens="0", output_tokens="0")
        report, _, _ = cert.account(gateway, {"cancel": "omg-cc-cert-x-cancel"}, cert.datetime.date(2026, 11, 30), WS, "company/fast")
        self.assertEqual(report["cancel"][0]["usage_present"], [False])
        self.assertIn("cancel:settled_as_zero_without_usage", cert.accounting_findings(report, False, {}))

    def test_the_accounting_poll_waits_for_pending_attempts(self):
        gateway = Gateway(cancel_state=("started", "pending", "500", None))
        gateway.record("omg-cc-cert-x-cancel", cancel=True)
        attempt = gateway.rows["omg-cc-cert-x-cancel"][0]["_attempts"][0]
        settle = lambda seconds: attempt.update(state="cancelled", accounting_state="unknown")
        with patch.object(cert.time, "sleep", settle):
            report, pending, complete = cert.account(gateway, {"cancel": "omg-cc-cert-x-cancel"}, cert.datetime.date(2026, 11, 30), WS, "company/fast")
        self.assertEqual((pending, complete, report["cancel"][0]["attempt_states"]), (False, True, ["cancelled"]))

    def test_a_run_stopped_after_a_request_still_writes_its_summary(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(KeyboardInterrupt):
                self.run_main(argv(folder), outcomes={"thinking": KeyboardInterrupt()})
            summary = json.loads((Path(folder) / "summary.json").read_text())
            self.assertTrue(summary["aborted"])
            self.assertFalse(summary["all_checks_passed"])
            self.assertEqual(summary["probe"]["result"], "pass")
        with tempfile.TemporaryDirectory() as folder, patch.object(cert, "accounting", lambda *a: (_ for _ in ()).throw(cert.Refused("x"))):
            code, output = self.run_main(argv(folder))
            self.assertEqual(code, 1, "a refusal after requests were sent is a failed run, not a precondition")
            self.assertTrue(json.loads((Path(folder) / "summary.json").read_text())["aborted"])

    def test_a_budget_that_moved_by_other_than_the_run_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            gateway = Gateway()
            original = gateway.record

            def leaky(session, cancel=False):
                original(session, cancel)
                gateway.used += 7
            gateway.record = leaky
            code, output = self.run_main(argv(folder), gateway)
            self.assertEqual(code, 1)
            self.assertIn("budget_platform_lifetime:added_", output)

    def test_the_client_environment_is_built_from_nothing(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {"ANTHROPIC_API_KEY": "operator-key", "AWS_PROFILE": "prod", "CLAUDE_CONFIG_DIR": "/home/op/.claude"}):
            guard = cert.EgressGuard()
            client = cert.Client("/opt/claude/bin/claude", "https://gateway.invalid", "gateway.invalid", KEY, "company/fast", Path(folder), guard, None)
            env = client.env("omg-cc-cert-x-stream_text")
            guard.close()
        self.assertNotIn("ANTHROPIC_API_KEY", env)
        self.assertNotIn("AWS_PROFILE", env)
        self.assertTrue(env["HOME"].startswith(folder))
        self.assertTrue(env["CLAUDE_CONFIG_DIR"].startswith(folder))
        self.assertEqual(env["ANTHROPIC_BASE_URL"], "https://gateway.invalid")
        self.assertEqual(env["ANTHROPIC_AUTH_TOKEN"], KEY)
        self.assertEqual({env[k] for k in ("ANTHROPIC_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_SMALL_FAST_MODEL")}, {"company/fast"})
        self.assertEqual(env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"], "1")
        self.assertEqual(env["NO_PROXY"], "gateway.invalid")
        self.assertNotIn("NO_PROXY", client.base_env(), "only the inference runs are told the gateway host")
        self.assertTrue(env["HTTPS_PROXY"].startswith("http://127.0.0.1:"))
        self.assertIn("X-Session-Id: omg-cc-cert-x-stream_text", env["ANTHROPIC_CUSTOM_HEADERS"])
        self.assertEqual(env["CLAUDE_CODE_MAX_OUTPUT_TOKENS"], str(cert.MAX_OUTPUT_TOKENS))
        self.assertEqual(env["CLAUDE_CODE_MAX_RETRIES"], "0")
        self.assertEqual(env["MAX_THINKING_TOKENS"], str(cert.THINKING_TOKENS))
        self.assertLess(cert.THINKING_TOKENS, cert.MAX_OUTPUT_TOKENS, "Claude Code's thinking budget must stay below max_tokens")

    def test_the_version_check_runs_without_the_gateway_or_the_key_and_is_sanitized(self):
        calls = []

        def fake(argv, env, **kw):
            calls.append(env)
            return cert.subprocess.CompletedProcess(argv, 0, stdout=outputs.pop(0))
        outputs = [b"2.1.326 (Claude Code)\n", b"2.1.326<b>\x1b[31m (Claude Code)\n", SECRET_TEXT.encode()]
        with tempfile.TemporaryDirectory() as folder, patch.object(cert.subprocess, "run", fake):
            guard = cert.EgressGuard()
            client = cert.Client("/c", "https://g.invalid", "g.invalid", KEY, "m", Path(folder), guard, None)
            versions = [client.version() for _ in range(3)]
            guard.close()
        self.assertEqual(versions, ["2.1.326", None, None], "anything but a plain version is not repeated")
        self.assertFalse(any(KEY in value or "g.invalid" in value or name.startswith("ANTHROPIC") for name, value in calls[0].items()))

    def test_machine_managed_claude_code_settings_refuse_the_run(self):
        with tempfile.TemporaryDirectory() as folder:
            managed = Path(folder) / "etc-claude-code"
            managed.mkdir()
            with patch.object(cert, "MANAGED_SETTINGS", (managed,)):
                self.assertEqual(self.run_main(argv(folder))[0], 0, "an empty directory sets nothing")
                (managed / "managed-settings.json").write_text("{}")
                gateway = Gateway()
                code, output = self.run_main(argv(folder), gateway)
            self.assertEqual(code, 2)
            self.assertIn("Machine-managed Claude Code settings", output)
            self.assertEqual(gateway.rows, {})

    def test_the_client_bounds_lines_and_skips_events_that_are_not_objects(self):
        with tempfile.TemporaryDirectory() as folder:
            fake = Path(folder) / "fake-claude"
            guard = cert.EgressGuard()
            fake.write_text('#!/bin/sh\nprintf \'[1,2]\\n"text"\\n{"type":"stream_event","event":[]}\\n{"type":"assistant","message":{"content":[{"type":"tool_use","name":"Bash"}]}}\\n{"type":"result","subtype":"success","is_error":false}\\n\'\n')
            fake.chmod(0o700)
            client = cert.Client(str(fake), "https://g.invalid", "g.invalid", KEY, "m", Path(folder) / "w", guard, None)
            observed = client.run("s", "p", 1)
            self.assertTrue(cert.succeeded(observed))
            self.assertEqual(observed["tools"], ["other"], "an unknown tool name is never repeated")
            fake.write_text("#!/bin/sh\nhead -c 1100000 /dev/zero\nsleep 30\n")
            with patch.object(cert, "SCENARIO_TIMEOUT", 20), self.assertRaises(cert.ClientFailed):
                client.run("s", "p", 1)
            guard.close()

    def test_logs_are_read_across_every_page_within_a_bound(self):
        class Pages:
            def __init__(self, pages):
                self.pages, self.queries = pages, []

            def get(self, path, query=None):
                self.queries.append(dict(query))
                return self.pages[len(self.queries) - 1]
        row = lambda n: {"root_request_id": f"0190f0a0-0000-7000-8000-{n:012d}"}
        two = Pages([{"data": [row(1)], "next_cursor": "c1"}, {"data": [row(2)], "next_cursor": None}])
        self.assertEqual(len(cert.session_requests(two, "s", cert.datetime.date(2026, 11, 30))), 2)
        self.assertEqual(two.queries[1]["cursor"], "c1")
        for page in ({"data": None, "next_cursor": None}, {"data": [row(1), {"root_request_id": "not-a-uuid"}], "next_cursor": None}, {"next_cursor": None}):
            with self.subTest(page=page), self.assertRaises(cert.Refused):
                cert.session_requests(Pages([page]), "s", cert.datetime.date(2026, 11, 30))
        endless = Pages([{"data": [row(n)], "next_cursor": f"c{n}"} for n in range(cert.LOG_PAGES + 1)])
        with self.assertRaises(cert.Refused):
            cert.session_requests(endless, "s", cert.datetime.date(2026, 11, 30))

    def test_the_accounting_wait_is_bounded_inside_a_pass(self):
        gateway = Gateway()
        gateway.record("omg-cc-cert-x-stream_text")
        with patch.object(cert, "ACCOUNTING_WAIT", 0), patch.object(cert, "ACCOUNTING_GRACE", -1):
            report, pending, complete = cert.account(gateway, {"stream_text": "omg-cc-cert-x-stream_text"}, cert.datetime.date(2026, 11, 30), WS, "company/fast")
        self.assertEqual((pending, complete), (True, False))

    def test_stream_events_keep_counts_and_types_never_text(self):
        state = seen(text_deltas=0, blocks=set(), result=None)
        for event in [
            {"type": "stream_event", "event": {"type": "content_block_delta", "delta": {"type": "text_delta", "text": SECRET_TEXT}}},
            {"type": "stream_event", "event": {"type": "content_block_delta", "delta": {"type": "thinking_delta", "thinking": SECRET_TEXT}}},
            {"type": "assistant", "message": {"content": [{"type": "text", "text": SECRET_TEXT}, {"type": "tool_use", "name": "Edit", "input": {"new_string": SECRET_TEXT}},
                                                          {"type": "tool_use", "name": SECRET_TEXT}]}},
            {"type": "system", "subtype": "compact_boundary"},
            {"type": "result", "subtype": "success", "is_error": True, "result": f"API Error: 403 {SECRET_TEXT}", "api_error": "syntheticsecret",
             "usage": {"input_tokens": 3, "cache_read_input_tokens": True}},
        ]:
            cert.observe(event, state)
        self.assertNotIn(SECRET_TEXT, json.dumps(state, default=sorted))
        self.assertEqual((state["text_deltas"], state["thinking_deltas"], state["tools"], state["compacted"]), (1, 1, ["Edit", "other"], True))
        self.assertIsNone(state["result"]["api_error_status"], "a status is read from the structured field only, never from text")
        self.assertIsNone(state["result"]["cache_read_input_tokens"], "a boolean is not a token count")
        self.assertEqual(state["result"]["api_error"], "other")
        cert.observe({"type": "result", "subtype": SECRET_TEXT, "is_error": True, "api_error_status": 404}, state)
        self.assertEqual((state["result"]["api_error_status"], state["result"]["subtype"]), (404, "other"))
        cert.observe({"type": "assistant", "message": {"content": [{"type": "syntheticsecret"}]}}, state)
        self.assertIn("other", state["blocks"])
        self.assertNotIn("syntheticsecret", state["blocks"])

    def test_the_egress_guard_refuses_and_records_only_the_host(self):
        guard = cert.EgressGuard()
        guard.start()
        with socket.create_connection(("127.0.0.1", guard.port)) as conn:
            conn.sendall(b"CONNECT statsig.anthropic.com:443 HTTP/1.1\r\nProxy-Authorization: secret\r\n\r\n")
            reply = conn.recv(100)
        guard.close()
        self.assertTrue(reply.startswith(b"HTTP/1.1 403"))
        self.assertEqual(guard.blocked, {"statsig.anthropic.com"})

    def test_a_translated_route_only_records_thinking_and_cache(self):
        missing = {"thinking": seen(blocks={"text"}), "cache_write": seen(), "cache_read": seen()}
        with tempfile.TemporaryDirectory() as folder:
            args = argv(folder)
            args[args.index("--route") + 1] = "translated"
            code, output = self.run_main(args, outcomes=missing)
            self.assertEqual(code, 0, output)
            summary = json.loads((Path(folder) / "summary.json").read_text())
            results = {s["name"]: s["result"] for s in summary["scenarios"]}
            self.assertEqual((results["thinking"], results["cache_write"], results["cache_read"]), ("not_observed",) * 3)
            self.assertEqual(results["compaction"], "pass", "the run went on")
            self.assertTrue(summary["all_checks_passed"])
            self.assertFalse(summary["experimental_betas_disabled"], "the default request shape")
        # On a native route the same results fail and stop the run.
        with tempfile.TemporaryDirectory() as folder:
            code, output = self.run_main(argv(folder), outcomes=missing)
            self.assertEqual(code, 1)
            self.assertIn("FAIL thinking: no_thinking", output)

    def test_the_experimental_betas_opt_out_is_an_explicit_flag(self):
        with tempfile.TemporaryDirectory() as folder:
            guard = cert.EgressGuard()
            on = cert.Client("/c", "https://g.invalid", "g.invalid", KEY, "m", Path(folder), guard, None, True).env("s")
            off = cert.Client("/c", "https://g.invalid", "g.invalid", KEY, "m", Path(folder), guard, None).env("s")
            guard.close()
        self.assertEqual(on["CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS"], "1")
        self.assertNotIn("CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS", off)
        with tempfile.TemporaryDirectory() as folder:
            code, _ = self.run_main(argv(folder, "--disable-experimental-betas"))
            self.assertEqual(code, 0)
            self.assertTrue(json.loads((Path(folder) / "summary.json").read_text())["experimental_betas_disabled"])

    def test_plain_http_only_for_the_literal_loopback_and_only_with_the_flag(self):
        for origin in ("http://127.0.0.1:3000", "http://[::1]:3000", "http://127.0.0.1", "http://[::1]"):
            self.assertEqual(cert.canonical_origin(origin, loopback_http=True)[0], origin)
            with self.assertRaises(cert.Refused):
                cert.canonical_origin(origin)
        for origin in ("http://localhost:3000", "http://127.0.0.2:3000", "http://127.1:3000", "http://10.0.0.5:3000",
                       "http://gateway.invalid", "http://[::ffff:127.0.0.1]:3000", "http://user:pw@127.0.0.1:3000", "http://127.0.0.1:3000/v1"):
            with self.assertRaises(cert.Refused, msg=origin):
                cert.canonical_origin(origin, loopback_http=True)
        self.assertEqual(cert.canonical_origin("https://gateway.invalid", loopback_http=True)[0], "https://gateway.invalid")
        with self.assertRaises(cert.Refused):
            cert.canonical_origin("ftp://127.0.0.1", loopback_http=True)
        # End to end: refused before any credential is read or client run.
        with tempfile.TemporaryDirectory() as folder:
            args = argv(folder)
            args[args.index("--origin") + 1] = "http://127.0.0.1:3000"
            with patch("sys.argv", args), patch.object(cert.subprocess, "run") as run, contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cert.main(), 2)
            run.assert_not_called()

    def test_management_calls_never_use_an_ambient_proxy(self):
        with patch.dict(os.environ, {"HTTPS_PROXY": "http://proxy.invalid:3128", "HTTP_PROXY": "http://proxy.invalid:3128"}):
            management = cert.Management("https://gateway.invalid", ADMIN, cert.ssl.create_default_context())
        # An empty ProxyHandler stops build_opener adding the environment's.
        self.assertFalse(any(isinstance(h, cert.urllib.request.ProxyHandler) and h.proxies for h in management.opener.handlers))
        with patch.dict(os.environ, {"HTTPS_PROXY": "http://proxy.invalid:3128"}):
            ambient = cert.urllib.request.build_opener()
        self.assertTrue(any(isinstance(h, cert.urllib.request.ProxyHandler) and h.proxies for h in ambient.handlers), "the control: a default opener would")

    def test_the_summary_is_staged_privately_and_never_replaces_a_file(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "summary.json"
            staged = cert.SummaryFile(target)
            self.assertEqual(cert.stat.S_IMODE(staged.tmp.stat().st_mode), 0o600)
            victim = Path(folder) / "victim"
            victim.write_text("keep")
            target.symlink_to(victim)
            with self.assertRaises(cert.Refused):
                staged.write({"a": 1})
            self.assertEqual(victim.read_text(), "keep", "a link at the destination is neither followed nor replaced")
            self.assertTrue(staged.tmp.exists(), "the summary is kept where it was staged")
        with tempfile.TemporaryDirectory() as folder:
            staged = cert.SummaryFile(Path(folder) / "s.json")
            staged.discard()
            self.assertEqual(list(Path(folder).iterdir()), [], "a refused run leaves nothing behind")

    def test_the_binary_must_be_a_pinned_build_and_the_platform_checkable(self):
        with tempfile.TemporaryDirectory() as folder:
            gateway = Gateway()
            with patch.object(cert, "PINNED_SHA256", {"linux-x64": "0" * 64}):
                code, output = self.run_main(argv(folder), gateway)
            self.assertEqual(code, 2)
            self.assertIn("its SHA-256 is not pinned", output)
            self.assertEqual((gateway.rows, gateway.policy_reads), ({}, 0), "nothing was sent")
            self.assertEqual(list(Path(folder).glob(".summary.json.*")), [])
        with tempfile.TemporaryDirectory() as folder, patch.object(cert, "platform_checkable", lambda: False):
            code, output = self.run_main(argv(folder))
            self.assertEqual(code, 2)
            self.assertIn("Run on Linux", output)

    def test_the_probe_matches_the_key_id_the_key_names(self):
        for key_hex, result in ((KEY_ID.replace("-", ""), "pass"), ("1" * 32, "another_key_recorded")):
            with tempfile.TemporaryDirectory() as folder, self.subTest(result=result):
                args = argv(folder)
                private_file(folder, "key", f"omg_{key_hex}.{'a' * 64}\n")
                code, output = self.run_main(args)
                summary = json.loads((Path(folder) / "summary.json").read_text())
                self.assertEqual(summary["probe"]["result"] if result == "pass" else summary["probe"]["reason"], result)
                self.assertEqual(code, 0 if result == "pass" else 1)
                if result != "pass":
                    self.assertEqual(summary["stop_reason"], "probe_failed")

    def test_malformed_accounting_or_a_changed_budget_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            gateway = Gateway()
            original = gateway.record

            def malformed(session, cancel=False):
                original(session, cancel)
                if session.endswith("-thinking"):
                    gateway.rows[session][0]["_attempts"][0]["accounting_state"] = None
            gateway.record = malformed
            code, output = self.run_main(argv(folder), gateway)
            self.assertEqual(code, 1)
            self.assertIn("accounting_incomplete", output)
        with tempfile.TemporaryDirectory() as folder:
            gateway = Gateway()
            original_get = gateway.get

            def raised(path, query=None):
                if path.endswith("/policy") and gateway.policy_reads >= 1:
                    gateway.budget = "11000000"
                return original_get(path, query)
            gateway.get = raised
            code, output = self.run_main(argv(folder), gateway)
            self.assertEqual(code, 1)
            self.assertIn("budget_platform_lifetime:amount_changed", output)

    def test_sigterm_ends_the_run_through_the_summary_path(self):
        observed = []
        with tempfile.TemporaryDirectory() as folder:
            def term(session):
                observed.append(cert.signal.getsignal(cert.signal.SIGTERM))
                cert.terminate(cert.signal.SIGTERM, None)
            with self.assertRaises(SystemExit) as stopped, patch.object(cert, "scenarios", lambda client, denied, budget: [("stream_text", term)]):
                self.run_main(argv(folder))
            self.assertEqual(stopped.exception.code, 143)
            self.assertIs(observed[0], cert.terminate)
            self.assertIsNot(cert.signal.getsignal(cert.signal.SIGTERM), cert.terminate, "the handler is restored")
            self.assertTrue(json.loads((Path(folder) / "summary.json").read_text())["aborted"])

    def test_a_named_pipe_as_a_key_file_is_refused_without_waiting(self):
        with tempfile.TemporaryDirectory() as folder:
            args = argv(folder)
            key = Path(args[args.index("--key-file") + 1])
            key.unlink()
            os.mkfifo(key, 0o600)
            self.assertEqual(self.run_main(args)[0], 2)

    def test_compaction_may_ask_twice_and_no_scenario_more(self):
        request = {"request_id": "r", "status": "succeeded", "attempts": 1, "attempt_states": ["succeeded"], "cost_states": ["settled"], "usage_present": [True],
                   "attempt_streamed": [True], "attempt_known_cost_microusd": ["10"], "known_cost_microusd": 10, "held_microusd": 0, "unknown_without_hold": False}
        self.assertEqual(cert.accounting_findings({"compaction": [request] * 2}, False, {}), [], "a second summary request is not a resend")
        self.assertIn("compaction:more_requests_than_turns", cert.accounting_findings({"compaction": [request] * 3}, False, {}))
        self.assertIn("stream_text:more_requests_than_turns", cert.accounting_findings({"stream_text": [request] * 2}, False, {}))

    def test_the_management_deadline_bounds_each_read(self):
        management = cert.Management("https://g.invalid", ADMIN, cert.ssl.create_default_context())
        self.assertEqual(management.remaining(), 30)
        management.deadline = cert.time.monotonic() + 5
        self.assertLessEqual(management.remaining(), 5)
        management.deadline = cert.time.monotonic() - 1
        with self.assertRaises(cert.Late):
            management.remaining()

        class Slow:
            """A response that sends a little at a time."""
            def __init__(self):
                self.chunks = [b'{"a":', b'1}']

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read1(self, n):
                if self.chunks:
                    management.deadline = cert.time.monotonic() - 1 if len(self.chunks) == 1 else management.deadline
                    return self.chunks.pop(0)
                return b""

        class TimesOut:
            def open(self, request, timeout):
                raise TimeoutError()
        management.deadline = cert.time.monotonic() + 30
        management.opener = type("O", (), {"open": lambda self, r, timeout: Slow()})()
        with self.assertRaises(cert.Late, msg="the deadline passes between chunks"):
            management.get("/x")
        management.deadline, management.opener = cert.time.monotonic() - 1, TimesOut()
        with self.assertRaises(cert.Late, msg="a read cut at the deadline is the deadline"):
            management.get("/x")
        management.deadline = None
        with self.assertRaises(TimeoutError, msg="without a deadline a timeout stays a network error"):
            management.get("/x")

    def test_an_accounting_failure_keeps_the_request_ids_read(self):
        with tempfile.TemporaryDirectory() as folder:
            gateway = Gateway()
            original = gateway.record

            def malformed(session, cancel=False):
                original(session, cancel)
                if session.endswith("-cancel"):
                    gateway.rows[session][0]["_attempts"][0]["accounting_state"] = None
            gateway.record = malformed
            code, output = self.run_main(argv(folder), gateway)
            self.assertEqual(code, 1)
            summary = json.loads((Path(folder) / "summary.json").read_text())
            self.assertIn("accounting_incomplete", summary["accounting"]["findings"])
            self.assertEqual(len(summary["accounting"]["requests"]["stream_text"]), 1, "requests read before the failure stay recorded")

    def test_stop_signals_delivered_mid_run_keep_the_summary(self):
        for sig in (cert.signal.SIGTERM, cert.signal.SIGHUP):
            with tempfile.TemporaryDirectory() as folder, self.subTest(sig=sig):
                def stopped(session):
                    os.kill(os.getpid(), sig)
                    cert.time.sleep(5)
                    self.fail("the signal did not stop the run")
                with self.assertRaises(SystemExit) as raised, patch.object(cert, "scenarios", lambda client, denied, budget: [("stream_text", stopped)]):
                    self.run_main(argv(folder))
                self.assertEqual(raised.exception.code, 128 + sig)
                self.assertTrue(json.loads((Path(folder) / "summary.json").read_text())["aborted"])
                self.assertEqual([p.name for p in Path(folder).iterdir() if p.name.endswith(".tmp")], [])

    def test_a_summary_that_cannot_be_written_names_the_staged_file(self):
        with tempfile.TemporaryDirectory() as folder:
            staged = cert.SummaryFile(Path(folder) / "s.json")
            with patch.object(cert.os, "fsync", lambda fd: (_ for _ in ()).throw(OSError(28, "No space left"))), self.assertRaises(cert.Refused) as refused:
                staged.write({"a": 1})
            self.assertIn(str(staged.tmp), str(refused.exception))
        with tempfile.TemporaryDirectory() as folder:
            args = argv(folder)
            (Path(folder) / "summary.json").symlink_to(Path(folder) / "nowhere")
            self.assertEqual(self.run_main(args)[0], 2, "a dangling link at --summary is refused before anything is sent")

    def test_redirects_never_forward_credentials(self):
        self.assertIsNone(cert.NoRedirect().redirect_request(None, None, 302, "redirect", {}, "https://elsewhere.invalid"))
        for built in (cert.Management("https://g.invalid", ADMIN, cert.ssl.create_default_context()).opener, cert.opener(cert.ssl.create_default_context())):
            redirects = [h for h in built.handlers if isinstance(h, cert.urllib.request.HTTPRedirectHandler)]
            self.assertEqual([type(h) for h in redirects], [cert.NoRedirect], "every opener replaces the default redirect handler")

    def test_management_errors_never_repeat_the_body_and_responses_are_bounded(self):
        class Opener:
            def __init__(self, outcome):
                self.outcome = outcome

            def open(self, request, timeout):
                if isinstance(self.outcome, Exception):
                    raise self.outcome
                return contextlib.nullcontext(io.BytesIO(self.outcome))
        management = cert.Management("https://g.invalid", ADMIN, cert.ssl.create_default_context())
        error = cert.urllib.error.HTTPError("https://g.invalid/x", 500, "boom", {}, io.BytesIO(SECRET_TEXT.encode()))
        self.addCleanup(error.close)
        for outcome, message in ((error, "HTTP 500"), (b"x" * (cert.MANAGEMENT_LIMIT + 1), "exceeded its bound"), (b"[1]", "not an object")):
            management.opener = Opener(outcome)
            with self.assertRaises(cert.Refused) as refused:
                management.get("/api/v1/platform/logs/requests", {"session_id": "s"})
            self.assertIn(message, str(refused.exception))
            self.assertNotIn(SECRET_TEXT, str(refused.exception))

    def test_discovery_needs_the_alias_listed(self):
        class Response(io.BytesIO):
            status = 200
        for body, result in ((b'{"data":[{"id":"company/fast"}]}', "pass"), (b'{"data":[{"id":"company/other"}]}', "fail"), (b'{"data":"company/fast"}', "fail")):
            with patch.object(cert, "opener", lambda context, body=body: type("O", (), {"open": lambda self, r, timeout: Response(body)})()):
                self.assertEqual(cert.discovery("https://g.invalid", KEY, None, "company/fast")["result"], result, body)

    def test_token_files_are_bounded_ascii(self):
        with tempfile.TemporaryDirectory() as folder:
            for text in ("", "\n", "a" * 4097, "tök", "two words"):
                with self.subTest(text=text[:10]), self.assertRaises(cert.Refused):
                    cert.read_token(private_file(folder, "t", text), "key")
            self.assertEqual(cert.read_token(private_file(folder, "t", "abc\n"), "key"), "abc")

    def test_the_client_runs_headless_with_bounds_and_cancels_after_the_first_delta(self):
        with tempfile.TemporaryDirectory() as folder:
            guard = cert.EgressGuard()
            record = Path(folder) / "argv"
            fake = Path(folder) / "fake-claude"
            fake.write_text(f"""#!/bin/sh
printf '%s\\n' "$@" > {record}
trap 'kill $!; exit 130' INT
printf '{{"type":"stream_event","event":{{"delta":{{"type":"text_delta","text":"1"}}}}}}\\n'
sleep 20 >/dev/null & wait
printf '{{"type":"result","subtype":"success","is_error":false}}\\n'
""")
            fake.chmod(0o700)
            client = cert.Client(str(fake), "https://g.invalid", "g.invalid", KEY, "company/fast", Path(folder) / "w", guard, None)
            observed = client.run("omg-cc-cert-x-cancel", "PROMPT", 1, cancel=True, budget_usd=9.99)
            self.assertTrue(observed["cancelled"])
            self.assertIsNone(observed["result"], "nothing after the cancel is taken as a result")
            argv = record.read_text().splitlines()
            for flag, value in (("--max-turns", "1"), ("--max-budget-usd", "9.99"), ("--model", "company/fast"), ("--permission-prompts", "none"), ("--tools", "")):
                self.assertEqual(argv[argv.index(flag) + 1], value, flag)
            self.assertIn("--strict-mcp-config", argv)
            self.assertEqual(argv[-1], "PROMPT")
            self.assertNotIn(KEY, " ".join(argv), "the key is in the environment only")
            fake.write_text("#!/bin/sh\nsleep 20\n")
            with patch.object(cert, "SCENARIO_TIMEOUT", 1):
                self.assertTrue(client.run("s", "p", 1)["timed_out"])
            guard.close()


if __name__ == "__main__":
    unittest.main()
