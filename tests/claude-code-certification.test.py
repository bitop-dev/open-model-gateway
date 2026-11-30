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
KEY = "fixture-inference-key-not-real"
ADMIN = "omg_admin_00000000000000000000000000000000.fixture-admin-token-not-real"
SECRET_TEXT = "private fixture response text"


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

    def __init__(self, budget="10000000", cancel_state=("cancelled", "unknown", "250000", None)):
        self.budget, self.used, self.rows, self.cancel_state = budget, 0, {}, cancel_state

    def get(self, path, query=None):
        if path.endswith("/policy"):
            windows = [{"layer": "platform", "period": "lifetime", "window_start": "2026-11-30T00:00:00Z", "amount_microusd": self.budget,
                        "used_microusd": str(self.used), "usage_visible": True, "unresolved_usage": False}] if self.budget else []
            return {"budgets": windows}
        if path == "/api/v1/platform/logs/requests":
            session = query["session_id"]
            return {"data": self.rows.get(session, [])}
        root = path.rsplit("/", 1)[1]
        for rows in self.rows.values():
            for row in rows:
                if row["root_request_id"] == root:
                    return {"attempts": row["_attempts"]}
        raise AssertionError(path)

    def record(self, session, cancel=False):
        if session.endswith("-refusal"):
            return
        state, accounting, held, cost = self.cancel_state if cancel else ("succeeded", "settled", "0", "1200")
        root = f"0190f0a0-0000-7000-8000-{len(self.rows):012d}"
        attempt = {"state": state, "accounting_state": accounting, "held_microusd": held, "cost_microusd": cost,
                   "input_tokens": None if cancel else 10, "output_tokens": None if cancel else 2}
        self.rows.setdefault(session, []).append({"root_request_id": root, "status": state, "cost_microusd": cost, "held_microusd": held, "_attempts": [attempt]})
        self.used += int(cost or 0) + (int(held) if accounting in ("pending", "unknown") else 0)


def fake_run(gateway, outcomes=None):
    outcomes = outcomes or {}

    def run(self, session, prompt, turns, tools="", resume=None, conversation=None, model=None, thinking=False, cancel=False, budget_usd=None):
        name = next(n for n in cert.SCENARIOS if session.endswith(n))
        gateway.record(session, cancel=cancel)
        if name in outcomes:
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
        if name == "cache_read":
            s = seen()
            s["result"]["cache_read_input_tokens"] = 5
            return s
        if name == "compaction":
            return seen(compacted=True)
        if name == "cancel":
            return seen(cancelled=True, result=None, exit_code=130)
        return seen()

    return run


class CertificationTests(unittest.TestCase):
    def run_main(self, args, gateway=None, outcomes=None, version="2.1.326"):
        gateway = gateway or Gateway()
        out, err = io.StringIO(), io.StringIO()
        with patch("sys.argv", args), patch.object(cert.Client, "version", lambda self: version), \
             patch.object(cert.Client, "run", fake_run(gateway, outcomes)), patch.object(cert.Management, "get", lambda self, p, q=None: gateway.get(p, q)), \
             patch.object(cert, "discovery", lambda *a: {"result": "pass", "reason": None, "http_status": 200}), \
             patch.object(cert, "ACCOUNTING_WAIT", 0), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cert.main()
        return code, out.getvalue() + err.getvalue()

    def test_no_opt_in_means_no_file_read_client_or_network(self):
        args = ["certification", "--origin", "https://gateway.invalid", "--model", "m", "--denied-model", "d", "--workspace-id", WS,
                "--key-file", "/does-not-exist", "--admin-token-file", "/does-not-exist", "--summary", "/tmp/never.json"]
        with patch("sys.argv", args), patch.object(cert.subprocess, "Popen") as popen, patch.object(cert.subprocess, "run") as run, \
             patch.object(cert.urllib.request, "build_opener") as network, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                cert.main()
        popen.assert_not_called()
        run.assert_not_called()
        network.assert_not_called()

    def test_preconditions_refuse_before_any_client_or_network(self):
        cases = [
            ("--origin", "http://gateway.invalid"), ("--origin", "https://user:pass@gateway.invalid"), ("--origin", "https://gateway.invalid/v1"),
            ("--origin", "https://gateway.invalid?x=1"), ("--max-usd", "10.01"), ("--max-usd", "0"), ("--model", "has space"), ("--workspace-id", "not-a-uuid"),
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
        with tempfile.TemporaryDirectory() as folder:
            args = argv(folder)
            Path(args[args.index("--key-file") + 1]).chmod(0o644)
            self.assertEqual(self.run_main(args)[0], 2)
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
            self.assertIn("not the pinned 2.1.326", output)
            self.assertEqual(gateway.rows, {})
            self.assertFalse((Path(folder) / "summary.json").exists())

    def test_no_budget_or_a_larger_one_is_refused_before_any_request(self):
        for budget in (None, "10000001"):
            with tempfile.TemporaryDirectory() as folder, self.subTest(budget=budget):
                gateway = Gateway(budget=budget)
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
            self.assertFalse(summary["all_checks_passed"])
            self.assertFalse(any(s.endswith("-thinking") for s in gateway.rows))

    def test_a_key_outside_the_budgeted_workspace_stops_after_the_first_request(self):
        with tempfile.TemporaryDirectory() as folder:
            gateway = Gateway()
            gateway.record = lambda session, cancel=False: None
            code, output = self.run_main(argv(folder), gateway)
            self.assertEqual(code, 1)
            summary = json.loads((Path(folder) / "summary.json").read_text())
            self.assertEqual(summary["scenarios"][0]["reason"], "requests_not_in_workspace")
            self.assertEqual(summary["scenarios"][1]["result"], "not_run")

    def test_a_cancelled_turn_settled_as_zero_without_usage_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            gateway = Gateway(cancel_state=("cancelled", "settled", "0", "0"))
            code, output = self.run_main(argv(folder), gateway)
            self.assertEqual(code, 1)
            self.assertIn("cancel:settled_as_zero_without_usage", output)

    def test_accounting_findings(self):
        def request(**kw):
            r = {"request_id": "r", "status": "succeeded", "attempts": 1, "attempt_states": ["succeeded"], "cost_states": ["settled"], "usage_present": [True],
                 "attempt_known_cost_microusd": ["10"], "known_cost_microusd": 10, "held_microusd": 0, "unknown_without_hold": False, "cost_unknown": False}
            r.update(kw)
            return r
        self.assertEqual(cert.accounting_findings({"stream_text": [request()]}, False, {"stream_text": "pass"}), [])
        self.assertIn("not_terminal_or_still_held", cert.accounting_findings({}, True, {}))
        self.assertIn("refusal_was_dispatched", cert.accounting_findings({"refusal": [request()]}, False, {}))
        self.assertIn("stream_text:no_requests_in_workspace", cert.accounting_findings({"stream_text": []}, False, {"stream_text": "pass"}))
        self.assertIn("thinking:unknown_usage", cert.accounting_findings({"thinking": [request(cost_states=["unknown"], held_microusd=5)]}, False, {}))
        self.assertIn("cancel:unknown_cost_without_hold", cert.accounting_findings({"cancel": [request(status="cancelled", attempt_states=["cancelled"], cost_states=["unknown"], unknown_without_hold=True)]}, False, {}))
        self.assertIn("cancel:not_recorded_as_cancelled", cert.accounting_findings({"cancel": [request()]}, False, {}))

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
        self.assertTrue(env["HTTPS_PROXY"].startswith("http://127.0.0.1:"))
        self.assertIn("X-Session-Id: omg-cc-cert-x-stream_text", env["ANTHROPIC_CUSTOM_HEADERS"])
        self.assertEqual(env["CLAUDE_CODE_MAX_OUTPUT_TOKENS"], str(cert.MAX_OUTPUT_TOKENS))
        self.assertNotIn("MAX_THINKING_TOKENS", env)

    def test_stream_events_keep_counts_and_types_never_text(self):
        state = seen(text_deltas=0, blocks=set(), result=None)
        for event in [
            {"type": "stream_event", "event": {"type": "content_block_delta", "delta": {"type": "text_delta", "text": SECRET_TEXT}}},
            {"type": "stream_event", "event": {"type": "content_block_delta", "delta": {"type": "thinking_delta", "thinking": SECRET_TEXT}}},
            {"type": "assistant", "message": {"content": [{"type": "text", "text": SECRET_TEXT}, {"type": "tool_use", "name": "Edit", "input": {"new_string": SECRET_TEXT}}]}},
            {"type": "system", "subtype": "compact_boundary"},
            {"type": "result", "subtype": "success", "is_error": True, "result": f"API Error: 403 {SECRET_TEXT}", "usage": {"input_tokens": 3}},
        ]:
            cert.observe(event, state)
        self.assertNotIn(SECRET_TEXT, json.dumps(state, default=sorted))
        self.assertEqual((state["text_deltas"], state["thinking_deltas"], state["tools"], state["compacted"]), (1, 1, ["Edit"], True))
        self.assertEqual(state["result"]["api_error_status"], 403)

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
        missing = {"thinking": seen(blocks={"text"}), "cache_read": seen()}
        with tempfile.TemporaryDirectory() as folder:
            args = argv(folder)
            args[args.index("--route") + 1] = "translated"
            code, output = self.run_main(args, outcomes=missing)
            self.assertEqual(code, 0, output)
            summary = json.loads((Path(folder) / "summary.json").read_text())
            results = {s["name"]: s["result"] for s in summary["scenarios"]}
            self.assertEqual((results["thinking"], results["cache_read"]), ("not_observed", "not_observed"))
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

    def test_redirects_never_forward_credentials(self):
        self.assertIsNone(cert.NoRedirect().redirect_request(None, None, 302, "redirect", {}, "https://elsewhere.invalid"))


if __name__ == "__main__":
    unittest.main()
