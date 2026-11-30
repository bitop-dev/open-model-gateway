#!/usr/bin/env python3
"""One explicitly authorized, bounded Claude Code certification run (#73).

Drives the real Claude Code CLI, headless, against the gateway with a
short-lived workspace inference key, one scenario at a time, and checks the
gateway's accounting for every request it made with a separate read-only
admin API token (`platform:read`). The spend guard is the dedicated
workspace's budget on the gateway (checked before the run); the script also
bounds turns and output tokens and stops at the first unexpected result.

Never prints or records a key, token, prompt, response text or upstream error
body. The summary holds versions, scenario results, request ids, usage-present
flags and cost states only. See docs/live-acceptance.md, "Claude Code
certification".
"""
import argparse
import datetime
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

# The Claude Code release this script was rehearsed with. Any other version is
# refused: its requests, events and flags may differ.
PINNED_CLAUDE_CODE = "2.1.326"
SCHEMA = "omg.claude-code-certification.v1"
MAX_USD = 10
MAX_OUTPUT_TOKENS = 1024
THINKING_TOKENS = 512
SCENARIO_TIMEOUT = 300
ACCOUNTING_WAIT = 180
STREAM_LINE_LIMIT = 1024 * 1024
STREAM_TOTAL_LIMIT = 32 * 1024 * 1024
MANAGEMENT_LIMIT = 2 * 1024 * 1024
ALIAS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$")
WORKSPACE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
API_ERROR = re.compile(r"API Error: (\d{3})\b")
# Each scenario: turns allowed per invocation. The run's turns are bounded by
# their sum; output tokens per turn by MAX_OUTPUT_TOKENS.
SCENARIOS = {
    "stream_text": 1,
    "refusal": 1,
    "tool_use": 4,
    "thinking": 1,
    "cache_write": 1,
    "cache_read": 1,
    "compaction": 1,
    "cancel": 1,
}
NOTE = "notes.txt"
# On a translated route (OpenAI, OpenRouter, local) the provider decides
# whether thinking text comes back and whether a prompt cache is read: these
# two are recorded as observed or not, never as a failure. Everything else is
# required on every route.
OBSERVED_ONLY = {"thinking": "no_thinking", "cache_read": "no_cache_read"}


class Refused(Exception):
    """A precondition failed: nothing (more) is sent. The message is safe to print."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


LOOPBACK = ("127.0.0.1", "[::1]")


def canonical_origin(value, loopback_http=False):
    """An HTTPS origin, or plain HTTP only with `loopback_http` and only for the
    literal loopback address (`kubectl port-forward` reaches a dev environment
    that way): no name, no other address."""
    origin = urllib.parse.urlsplit(value)
    if not origin.hostname or origin.username or origin.password or origin.query or origin.fragment or origin.path not in ("", "/"):
        raise Refused("Use a canonical gateway origin without credentials, query, fragment or path")
    try:
        origin.port
    except ValueError:
        raise Refused("The origin's port is not a number") from None
    literal = origin.netloc.rsplit(":", 1)[0] if origin.port is not None else origin.netloc
    if origin.scheme == "http" and not (loopback_http and literal in LOOPBACK):
        raise Refused("Plain HTTP is accepted only for 127.0.0.1 or [::1] with --loopback-http; use an HTTPS origin")
    if origin.scheme not in ("https", "http"):
        raise Refused("Use an HTTPS gateway origin")
    return origin.geturl().rstrip("/"), origin.hostname


def read_token(path, what, prefix=None):
    mode = path.stat().st_mode
    if not stat.S_ISREG(mode) or stat.S_IMODE(mode) & 0o077:
        raise Refused(f"The {what} file must be a private regular file (chmod 600)")
    with path.open("rb") as source:
        raw = source.read(4097)
    token = raw.removesuffix(b"\n")
    if not token or len(raw) > 4096 or any(byte < 33 or byte > 126 for byte in token):
        raise Refused(f"The {what} file must contain one bounded nonempty ASCII token")
    text = token.decode("ascii")
    if prefix is not None and not text.startswith(prefix):
        raise Refused(f"The {what} file does not hold an admin API token")
    return text


class Management:
    """Read-only management API calls with the admin token (HTTPS, no redirects)."""

    def __init__(self, origin, token, context):
        self.origin, self.token = origin, token
        # No ambient proxy: the token goes to the gateway origin only.
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=context))

    def get(self, path, query=None):
        url = self.origin + path + ("?" + urllib.parse.urlencode(query) if query else "")
        request = urllib.request.Request(url, headers={"Authorization": "Bearer " + self.token, "Accept": "application/json"}, method="GET")
        try:
            with self.opener.open(request, timeout=30) as response:
                payload = response.read(MANAGEMENT_LIMIT + 1)
        except urllib.error.HTTPError as error:
            raise Refused(f"The management API answered HTTP {error.code} for {path.split('?')[0]}; response body withheld") from None
        if len(payload) > MANAGEMENT_LIMIT:
            raise Refused("A management response exceeded its bound")
        data = json.loads(payload)
        if not isinstance(data, dict):
            raise Refused("A management response was not an object")
        return data


def micro(value):
    """An integer micro-USD decimal string, or None."""
    if isinstance(value, str) and re.fullmatch(r"-?\d{1,20}", value):
        return int(value)
    return None


def budget_windows(policy):
    """(layer, period, window_start) -> (amount, used, unresolved) of each visible workspace budget."""
    windows = {}
    for window in policy.get("budgets") or []:
        if not isinstance(window, dict) or window.get("layer") == "key" or not window.get("usage_visible"):
            continue
        amount, used = micro(window.get("amount_microusd")), micro(window.get("used_microusd"))
        if amount is None or used is None:
            continue
        windows[(window.get("layer"), window.get("period"), window.get("window_start"))] = (amount, used, bool(window.get("unresolved_usage")))
    return windows


class EgressGuard(threading.Thread):
    """A local proxy that refuses every request it is given and records the
    destination host only. Claude Code reaches the gateway directly (NO_PROXY);
    anything else it tries is refused here and named in the summary."""

    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.blocked = set()

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                try:
                    line = conn.recv(2048).split(b"\r\n", 1)[0].decode("latin-1")
                    target = line.split(" ")[1] if " " in line else ""
                    host = urllib.parse.urlsplit(target if "://" in target else "//" + target).hostname or "unknown"
                    if len(self.blocked) < 32:
                        self.blocked.add(re.sub(r"[^A-Za-z0-9.:-]", "_", host)[:253])
                    conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass

    def close(self):
        self.sock.close()


class Client:
    """The pinned Claude Code CLI, run headless in a throwaway directory with an
    environment built from nothing: no operator settings, credentials or MCP."""

    def __init__(self, binary, origin, host, key, model, work, guard, ca_file, no_experimental_betas=False):
        self.binary, self.origin, self.host, self.key, self.model = binary, origin, host, key, model
        self.work, self.guard, self.ca_file, self.no_experimental_betas = work, guard, ca_file, no_experimental_betas
        self.home = work / "home"
        self.cwd = work / "project"
        for folder in (self.home, self.cwd, work / "tmp"):
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)

    def env(self, session, model=None, thinking=False):
        model = model or self.model
        values = {
            "PATH": f"{Path(self.binary).parent}:/usr/bin:/bin",
            "HOME": str(self.home),
            "CLAUDE_CONFIG_DIR": str(self.home / ".claude"),
            "XDG_CONFIG_HOME": str(self.home / ".config"),
            "XDG_CACHE_HOME": str(self.home / ".cache"),
            "XDG_DATA_HOME": str(self.home / ".local/share"),
            "TMPDIR": str(self.work / "tmp"),
            "LANG": "C.UTF-8",
            "TERM": "dumb",
            "ANTHROPIC_BASE_URL": self.origin,
            "ANTHROPIC_AUTH_TOKEN": self.key,
            "ANTHROPIC_MODEL": model,
            "ANTHROPIC_DEFAULT_OPUS_MODEL": model,
            "ANTHROPIC_DEFAULT_SONNET_MODEL": model,
            "ANTHROPIC_DEFAULT_HAIKU_MODEL": model,
            "ANTHROPIC_SMALL_FAST_MODEL": model,
            "CLAUDE_CODE_SUBAGENT_MODEL": model,
            # Untrusted labels the gateway records in Logs and never forwards:
            # each scenario's requests are found by their session id.
            "ANTHROPIC_CUSTOM_HEADERS": f"X-Session-Id: {session}\nX-Title: omg-claude-code-certification",
            "CLAUDE_CODE_MAX_OUTPUT_TOKENS": str(MAX_OUTPUT_TOKENS),
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
            "DISABLE_AUTOUPDATER": "1",
            "DISABLE_TELEMETRY": "1",
            "DISABLE_ERROR_REPORTING": "1",
            "DISABLE_BUG_COMMAND": "1",
            "HTTPS_PROXY": f"http://127.0.0.1:{self.guard.port}",
            "HTTP_PROXY": f"http://127.0.0.1:{self.guard.port}",
            "https_proxy": f"http://127.0.0.1:{self.guard.port}",
            "http_proxy": f"http://127.0.0.1:{self.guard.port}",
            "NO_PROXY": self.host,
            "no_proxy": self.host,
        }
        if thinking:
            values["MAX_THINKING_TOKENS"] = str(THINKING_TOKENS)
        if self.no_experimental_betas:
            values["CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS"] = "1"
        if self.ca_file:
            values["NODE_EXTRA_CA_CERTS"] = str(self.ca_file)
        return values

    def version(self):
        output = subprocess.run([self.binary, "--version"], env=self.env("version"), cwd=self.cwd, capture_output=True, timeout=30, check=False).stdout
        return output.decode("utf-8", "replace").strip().split(" ", 1)[0][:40]

    def run(self, session, prompt, turns, tools="", resume=None, conversation=None, model=None, thinking=False, cancel=False, budget_usd=None):
        """One headless invocation. Returns what was observed: counts, block
        types, tool names, the result's flags and usage numbers. Never text."""
        argv = [self.binary, "-p", "--output-format", "stream-json", "--verbose", "--include-partial-messages",
                "--max-turns", str(turns), "--tools", tools, "--strict-mcp-config", "--permission-mode", "acceptEdits",
                "--permission-prompts", "none", "--model", model or self.model]
        if budget_usd is not None:
            argv += ["--max-budget-usd", f"{budget_usd:.2f}"]
        argv += ["--resume", resume] if resume else ["--session-id", conversation or str(uuid.uuid4())]
        argv.append(prompt)
        seen = {"text_deltas": 0, "thinking_deltas": 0, "blocks": set(), "tools": [], "compacted": False,
                "result": None, "cancelled": False, "timed_out": False}
        process = subprocess.Popen(argv, env=self.env(session, model, thinking), cwd=self.cwd, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
        timer = threading.Timer(SCENARIO_TIMEOUT, lambda: (seen.update(timed_out=True), stop(process, signal.SIGKILL)))
        timer.start()
        total = 0
        try:
            for raw in process.stdout:
                total += len(raw)
                if len(raw) > STREAM_LINE_LIMIT or total > STREAM_TOTAL_LIMIT:
                    stop(process, signal.SIGKILL)
                    raise Refused("Claude Code's output exceeded its bound")
                try:
                    event = json.loads(raw)
                except ValueError:
                    continue
                observe(event, seen)
                if cancel and seen["text_deltas"] and not seen["cancelled"]:
                    # Mid-stream: the client goes away as a user pressing Ctrl-C would.
                    seen["cancelled"] = True
                    stop(process, signal.SIGINT)
                    threading.Timer(15, lambda: stop(process, signal.SIGKILL)).start()
        finally:
            process.wait()
            timer.cancel()
        seen["exit_code"] = process.returncode
        return seen


def stop(process, sig):
    try:
        os.killpg(process.pid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def observe(event, seen):
    """Fold one stream-json event into counts and flags; no text is kept."""
    kind = event.get("type")
    if kind == "stream_event":
        delta = (event.get("event") or {}).get("delta") or {}
        if delta.get("type") == "text_delta":
            seen["text_deltas"] += 1
        elif delta.get("type") == "thinking_delta":
            seen["thinking_deltas"] += 1
    elif kind == "assistant":
        for block in (event.get("message") or {}).get("content") or []:
            if isinstance(block, dict) and isinstance(block.get("type"), str):
                seen["blocks"].add(block["type"][:40])
                if block["type"] == "tool_use" and isinstance(block.get("name"), str):
                    seen["tools"].append(block["name"][:40])
    elif kind == "system" and event.get("subtype") == "compact_boundary":
        seen["compacted"] = True
    elif kind == "result":
        usage = event.get("usage") if isinstance(event.get("usage"), dict) else {}
        number = lambda name: usage.get(name) if isinstance(usage.get(name), int) else None
        # The status Claude Code reports for a refused request; its error text is never kept.
        status = event.get("api_error_status") if isinstance(event.get("api_error_status"), int) else None
        if status is None and isinstance(event.get("result"), str) and event.get("is_error"):
            found = API_ERROR.search(event["result"])
            status = int(found.group(1)) if found else None
        seen["result"] = {
            "subtype": str(event.get("subtype"))[:40], "is_error": bool(event.get("is_error")),
            "num_turns": event.get("num_turns") if isinstance(event.get("num_turns"), int) else None,
            "usage_present": bool(usage), "input_tokens": number("input_tokens"), "output_tokens": number("output_tokens"),
            "cache_read_input_tokens": number("cache_read_input_tokens"), "cache_creation_input_tokens": number("cache_creation_input_tokens"),
            "api_error_status": status if status is None or 100 <= status <= 599 else None,
            "api_error": re.sub(r"[^a-z_]", "", str(event.get("api_error")))[:40] if event.get("api_error") else None,
        }


def succeeded(seen):
    result = seen["result"]
    return result is not None and result["subtype"] == "success" and not result["is_error"] and not seen["timed_out"]


def scenarios(client, denied_model, budget_usd):
    """Each scenario: (name, run) where run returns (passed, reason, observed)."""
    conversation = str(uuid.uuid4())

    def stream_text(session):
        seen = client.run(session, "Reply with the single word OK.", SCENARIOS["stream_text"], budget_usd=budget_usd())
        ok = succeeded(seen) and seen["text_deltas"] > 0
        return ok, None if ok else ("no_stream" if succeeded(seen) else "not_successful"), seen

    def refusal(session):
        seen = client.run(session, "Reply with the single word OK.", SCENARIOS["refusal"], model=denied_model, budget_usd=budget_usd())
        result = seen["result"] or {}
        # Claude Code shows the refusal as a synthetic assistant text block;
        # that no request reached a route is checked in the accounting (no
        # request row for this session).
        ok = bool(result.get("is_error")) and result.get("api_error_status") in (400, 403, 404)
        return ok, None if ok else "not_refused", seen

    def tool_use(session):
        note = client.cwd / NOTE
        note.write_text("alpha\n")
        prompt = f"Use the Read tool to read {NOTE} in the current directory, then use the Edit tool to replace the word alpha with beta in it. Then reply DONE."
        seen = client.run(session, prompt, SCENARIOS["tool_use"], tools="Read,Edit", budget_usd=budget_usd())
        edited = note.read_text(errors="replace") == "beta\n"
        ok = succeeded(seen) and "Read" in seen["tools"] and "Edit" in seen["tools"] and edited
        seen["file_edited"] = edited
        return ok, None if ok else ("edit_not_applied" if succeeded(seen) else "not_successful"), seen

    def thinking(session):
        seen = client.run(session, "Think it through, then answer with the number only: what is 17 times 23?", SCENARIOS["thinking"], thinking=True, budget_usd=budget_usd())
        ok = succeeded(seen) and ("thinking" in seen["blocks"] or "redacted_thinking" in seen["blocks"])
        return ok, None if ok else ("no_thinking" if succeeded(seen) else "not_successful"), seen

    def cache_write(session):
        seen = client.run(session, "Reply with the single word OK.", SCENARIOS["cache_write"], conversation=conversation, budget_usd=budget_usd())
        return succeeded(seen), None if succeeded(seen) else "not_successful", seen

    def cache_read(session):
        seen = client.run(session, "Reply with the single word OK again.", SCENARIOS["cache_read"], resume=conversation, budget_usd=budget_usd())
        cached = ((seen["result"] or {}).get("cache_read_input_tokens") or 0) > 0
        ok = succeeded(seen) and cached
        return ok, None if ok else ("no_cache_read" if succeeded(seen) else "not_successful"), seen

    def compaction(session):
        seen = client.run(session, "/compact", SCENARIOS["compaction"], resume=conversation, budget_usd=budget_usd())
        ok = seen["compacted"] and not seen["timed_out"]
        return ok, None if ok else "not_compacted", seen

    def cancel(session):
        seen = client.run(session, "Count from 1 to 300, one number per line, and nothing else.", SCENARIOS["cancel"], cancel=True, budget_usd=budget_usd())
        ok = seen["cancelled"] and not seen["timed_out"]
        return ok, None if ok else "not_cancelled_mid_stream", seen

    return [("stream_text", stream_text), ("refusal", refusal), ("tool_use", tool_use), ("thinking", thinking),
            ("cache_write", cache_write), ("cache_read", cache_read), ("compaction", compaction), ("cancel", cancel)]


def discovery(origin, key, context, model):
    """GET /v1/models with the inference key as Claude Code sends it (Bearer),
    redirects refused: the alias is listed."""
    request = urllib.request.Request(origin + "/v1/models", headers={"Authorization": "Bearer " + key, "anthropic-version": "2023-06-01"}, method="GET")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=context))
    try:
        with opener.open(request, timeout=30) as response:
            data = json.loads(response.read(MANAGEMENT_LIMIT + 1))
            status = response.status
    except urllib.error.HTTPError as error:
        return {"result": "fail", "reason": f"http_{error.code}"}
    ids = [m.get("id") for m in data.get("data") or [] if isinstance(m, dict)] if isinstance(data, dict) else []
    listed = model in ids
    return {"result": "pass" if status == 200 and listed else "fail", "reason": None if listed else "alias_not_listed", "http_status": status}


def session_requests(management, workspace, session, day):
    # [the run's start date, tomorrow) in UTC: Logs refuses a later end date.
    end = (datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(days=1)).isoformat()
    rows = management.get("/api/v1/platform/logs/requests", {"workspace_id": workspace, "session_id": session, "start_date": day.isoformat(), "end_date": end, "limit": 100}).get("data") or []
    return [row for row in rows if isinstance(row, dict) and isinstance(row.get("root_request_id"), str)]


def attempts_of(management, root):
    detail = management.get(f"/api/v1/platform/logs/requests/{urllib.parse.quote(root, safe='')}")
    return [a for a in detail.get("attempts") or [] if isinstance(a, dict)]


def account(management, workspace, sessions, day):
    """Every request of the run, once it is terminal: its attempts' states, cost
    states and holds, and what the run added to the workspace budget. Waits
    for settlement up to ACCOUNTING_WAIT seconds."""
    deadline = time.monotonic() + ACCOUNTING_WAIT
    while True:
        report, pending = {}, False
        for name, session in sessions.items():
            requests = []
            for row in session_requests(management, workspace, session, day):
                attempts = attempts_of(management, row["root_request_id"])
                states = [str(a.get("state")) for a in attempts]
                costs = [str(a.get("accounting_state")) for a in attempts]
                if any(s in ("started", "in_progress") for s in states) or any(c == "pending" for c in costs):
                    pending = True
                requests.append({
                    "request_id": row["root_request_id"], "status": str(row.get("status"))[:20], "attempts": len(attempts),
                    "attempt_states": states, "cost_states": costs,
                    "usage_present": [a.get("input_tokens") is not None and a.get("output_tokens") is not None for a in attempts],
                    "attempt_known_cost_microusd": [str(micro(a.get("cost_microusd"))) if micro(a.get("cost_microusd")) is not None else None for a in attempts],
                    "known_cost_microusd": sum(micro(a.get("cost_microusd")) or 0 for a in attempts),
                    "held_microusd": sum(micro(a.get("held_microusd")) or 0 for a in attempts if str(a.get("accounting_state")) in ("pending", "unknown")),
                    "unknown_without_hold": any(str(a.get("accounting_state")) == "unknown" and (micro(a.get("held_microusd")) or 0) <= 0 for a in attempts),
                    "cost_unknown": any(a.get("cost_microusd") is None for a in attempts),
                })
            report[name] = requests
        if not pending or time.monotonic() > deadline:
            return report, pending
        time.sleep(5)


def accounting_findings(report, pending, outcomes):
    """The accounting checks, each a short machine-readable code."""
    findings = []
    if pending:
        findings.append("not_terminal_or_still_held")
    for name, requests in report.items():
        if name == "refusal":
            if requests:
                findings.append("refusal_was_dispatched")
            continue
        if outcomes.get(name) in ("pass", "not_observed") and not requests:
            findings.append(f"{name}:no_requests_in_workspace")
        for r in requests:
            if r["unknown_without_hold"]:
                findings.append(f"{name}:unknown_cost_without_hold")
            if name != "cancel" and "unknown" in r["cost_states"]:
                findings.append(f"{name}:unknown_usage")
            if name == "cancel":
                # Conservative: an attempt cut short is settled from usage the
                # provider reported, or keeps its hold as unknown; never zero.
                for state, usage, cost in zip(r["cost_states"], r["usage_present"], r["attempt_known_cost_microusd"]):
                    if state == "settled" and not usage and cost in (None, "0"):
                        findings.append("cancel:settled_as_zero_without_usage")
                if not any(s in ("cancelled", "failed", "indeterminate") for s in r["attempt_states"]) and r["status"] != "cancelled":
                    findings.append("cancel:not_recorded_as_cancelled")
    return findings


def write_summary(path, summary):
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    tmp.replace(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--origin", required=True, help="Canonical HTTPS gateway origin")
    parser.add_argument("--model", required=True, help="The one model alias the key is granted")
    parser.add_argument("--denied-model", required=True, help="A model alias the key is NOT granted (refusal control)")
    parser.add_argument("--workspace-id", required=True, help="The dedicated Team/Project workspace's id")
    parser.add_argument("--key-file", required=True, type=Path, help="Private file with the short-lived workspace inference key")
    parser.add_argument("--admin-token-file", required=True, type=Path, help="Private file with a platform:read admin API token (accounting reads only)")
    parser.add_argument("--claude", default="claude", help="The Claude Code CLI (must report the pinned version)")
    parser.add_argument("--summary", required=True, type=Path, help="Where to write the sanitized JSON summary")
    parser.add_argument("--max-usd", type=float, default=MAX_USD, help=f"Spend cap in USD (default and maximum {MAX_USD}); the workspace budget must be at most this")
    parser.add_argument("--route", required=True, choices=["native", "translated"], help="native: the model is served by an Anthropic route; translated: OpenAI, OpenRouter or a local route")
    parser.add_argument("--disable-experimental-betas", action="store_true", help="Run Claude Code with CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1 (default: its default request shape)")
    parser.add_argument("--loopback-http", action="store_true", help="Accept plain HTTP for the literal origin 127.0.0.1 or [::1] only (a kubectl port-forward)")
    parser.add_argument("--ca-file", type=Path, help="Optional local rehearsal CA certificate; TLS verification is never disabled")
    parser.add_argument("--allow-paid-request", action="store_true")
    args = parser.parse_args()
    if not args.allow_paid_request:
        parser.error("Nothing sent. Explicit --allow-paid-request is required; configured budgets are estimates, not invoice guarantees.")
    try:
        return run(args)
    except Refused as refusal:
        print(f"Refused: {refusal}", file=sys.stderr)
        return 2


def run(args):
    if not 0 < args.max_usd <= MAX_USD:
        raise Refused(f"--max-usd must be more than 0 and at most {MAX_USD}")
    origin, host = canonical_origin(args.origin, args.loopback_http)
    for alias in (args.model, args.denied_model):
        if not ALIAS.fullmatch(alias):
            raise Refused("A model alias must be 1 to 200 printable characters without spaces")
    if args.model == args.denied_model:
        raise Refused("--denied-model must differ from --model")
    if not WORKSPACE.fullmatch(args.workspace_id):
        raise Refused("--workspace-id must be a lowercase UUID")
    binary = shutil.which(args.claude)
    if not binary:
        raise Refused("The Claude Code CLI was not found")
    binary = str(Path(binary).resolve())
    if args.summary.exists():
        raise Refused("The summary file exists already: choose a new path")
    key = read_token(args.key_file, "key")
    admin = read_token(args.admin_token_file, "admin token", prefix="omg_admin_")
    if key.startswith("omg_admin_") or key == admin:
        raise Refused("--key-file must hold the workspace inference key, not an admin token")
    # Absolute: Claude Code runs in its own working directory.
    ca_file = args.ca_file.resolve() if args.ca_file else None
    context = ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
    management = Management(origin, admin, context)
    cap = int(round(args.max_usd * 1_000_000))
    started = datetime.datetime.now(datetime.timezone.utc)
    with tempfile.TemporaryDirectory(prefix="omg-cc-cert-") as folder:
        guard = EgressGuard()
        guard.start()
        client = Client(binary, origin, host, key, args.model, Path(folder), guard, ca_file, args.disable_experimental_betas)
        version = client.version()
        if version != PINNED_CLAUDE_CODE:
            raise Refused(f"Claude Code {version or 'unknown'} is not the pinned {PINNED_CLAUDE_CODE}")
        # The spend guard: a budget of at most --max-usd on the dedicated workspace.
        before = budget_windows(management.get(f"/api/v1/platform/workspaces/{args.workspace_id}/policy"))
        if not any(amount <= cap for amount, _, _ in before.values()):
            raise Refused(f"The workspace has no visible budget of at most ${args.max_usd:g}: set one before the run")
        if any(used >= amount for amount, used, _ in before.values()):
            raise Refused("A workspace budget is already exhausted")
        run_id = uuid.uuid4().hex[:12]
        summary = {
            "schema": SCHEMA, "claude_code_version": version, "pinned_claude_code_version": PINNED_CLAUDE_CODE,
            "model": args.model, "route": args.route, "experimental_betas_disabled": args.disable_experimental_betas,
            "origin_transport": "http-loopback" if origin.startswith("http://") else "https",
            "denied_model": args.denied_model, "workspace_id": args.workspace_id,
            "max_usd": args.max_usd, "max_output_tokens_per_turn": MAX_OUTPUT_TOKENS, "max_turns": sum(SCENARIOS.values()),
            "run_id": run_id, "started_at": started.isoformat(timespec="seconds"), "discovery": None, "scenarios": [],
            "accounting": None, "egress_refused_hosts": [], "all_checks_passed": False,
        }
        summary["discovery"] = discovery(origin, key, context, args.model)
        print(f"{'PASS' if summary['discovery']['result'] == 'pass' else 'FAIL'} discovery")
        spent = [0]

        def remaining_usd():
            return max(0.01, (cap - spent[0]) / 1_000_000)

        sessions, outcomes = {}, {}
        stopped = summary["discovery"]["result"] != "pass"
        for name, scenario in scenarios(client, args.denied_model, remaining_usd):
            if stopped:
                summary["scenarios"].append({"name": name, "result": "not_run"})
                continue
            session = f"omg-cc-cert-{run_id}-{name}"
            sessions[name] = session
            passed, reason, seen = scenario(session)
            observed_only = args.route == "translated" and OBSERVED_ONLY.get(name) == reason
            outcomes[name] = "pass" if passed else "not_observed" if observed_only else "fail"
            result = seen.get("result") or {}
            summary["scenarios"].append({
                "name": name, "result": outcomes[name], "reason": reason, "session_id": session,
                "client": {"exit_code": seen.get("exit_code"), "num_turns": result.get("num_turns"), "usage_present": result.get("usage_present", False),
                           "text_deltas": seen["text_deltas"], "thinking_deltas": seen["thinking_deltas"], "content_blocks": sorted(seen["blocks"]),
                           "tools": seen["tools"][:8], "compacted": seen["compacted"], "cancelled": seen["cancelled"], "timed_out": seen["timed_out"],
                           "file_edited": seen.get("file_edited"), "api_error_status": result.get("api_error_status"), "api_error": result.get("api_error"),
                           "cache_read_input_tokens_present": (result.get("cache_read_input_tokens") or 0) > 0},
            })
            # The run's spend so far, from the gateway (known cost plus holds).
            rows = session_requests(management, args.workspace_id, session, started.date())
            spent[0] += sum((micro(r.get("cost_microusd")) or 0) + (micro(r.get("held_microusd")) or 0) for r in rows)
            if name == "stream_text" and passed and not rows:
                # The key's requests are not in this workspace: its budget does not cap them.
                summary["scenarios"][-1].update(result="fail", reason="requests_not_in_workspace")
                outcomes[name] = "fail"
                passed = False
                reason = "requests_not_in_workspace"
            label = {"pass": "PASS", "not_observed": "NOT OBSERVED", "fail": "FAIL"}[outcomes[name]]
            print(f"{label} {name}{'' if passed else ': ' + str(reason)}")
            if outcomes[name] == "fail" or spent[0] >= cap:
                stopped = True
        report, pending = account(management, args.workspace_id, sessions, started.date())
        after = budget_windows(management.get(f"/api/v1/platform/workspaces/{args.workspace_id}/policy"))
        findings = accounting_findings(report, pending, outcomes)
        added = sum(r["known_cost_microusd"] + r["held_microusd"] for requests in report.values() for r in requests)
        budgets = []
        for window, (amount, used, unresolved) in after.items():
            if window in before:
                delta = used - before[window][1]
                budgets.append({"layer": window[0], "period": window[1], "amount_microusd": str(amount), "used_before_microusd": str(before[window][1]),
                                "used_after_microusd": str(used), "unresolved_usage": unresolved})
                if delta != added:
                    findings.append(f"budget_{window[0]}_{window[1]}:added_{delta}_run_{added}")
        if not budgets:
            findings.append("no_budget_window_to_compare")
        # Nothing ran: there is nothing to account for, and no pass to claim.
        verdict = "not_run" if not sessions else "pass" if not findings else "fail"
        summary["accounting"] = {"requests": report, "run_known_and_held_microusd": str(added), "budgets": budgets, "findings": findings,
                                 "result": verdict}
        summary["egress_refused_hosts"] = sorted(guard.blocked)
        guard.close()
        print(f"{verdict.upper().replace('_', ' ')} accounting ({sum(len(r) for r in report.values())} requests){': ' + ', '.join(findings) if findings else ''}")
        summary["finished_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
        summary["all_checks_passed"] = (summary["discovery"]["result"] == "pass" and len(outcomes) == len(SCENARIOS)
                                        and all(v in ("pass", "not_observed") for v in outcomes.values()) and verdict == "pass")
        write_summary(args.summary, summary)
        print(f"Summary written to {args.summary}; prompts, responses and credentials withheld.")
        return 0 if summary["all_checks_passed"] else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, urllib.error.URLError, subprocess.SubprocessError):
        print("Certification run failed; credentials and response content withheld. Check TLS/connectivity and authorized gateway views.", file=sys.stderr)
        sys.exit(1)
