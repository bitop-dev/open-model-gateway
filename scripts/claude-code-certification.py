#!/usr/bin/env python3
"""One explicitly authorized, bounded Claude Code certification run (#73).

Drives the real Claude Code CLI, headless, against the gateway with a
short-lived workspace inference key, one scenario at a time, and checks the
gateway's accounting for every request it made with a separate read-only
admin API token (`platform:read`). The spend guard is the dedicated
workspace's lifetime budget on the gateway (checked before the run) and the
key's own lifetime budget (set in the runbook); a one-token probe proves the
key's requests land in that workspace before Claude Code runs. The script also
bounds turns, retries and output tokens and stops at the first unexpected
result.

Never prints or records a key, token, prompt, response text or upstream error
body. The summary holds versions, scenario results, request ids, usage-present
flags and cost states only. See docs/live-acceptance.md, "Claude Code
certification".
"""
import argparse
import datetime
import hashlib
import json
import math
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
# Its Linux binaries' SHA-256, from Anthropic's release manifest
# (https://downloads.claude.ai/claude-code-releases/2.1.326/manifest.json,
# `platforms.<name>.checksum`). Only a binary with one of these is run.
PINNED_SHA256 = {
    "linux-x64": "b6b3647d981130dc44fc670846ae97b6cde531ffb667cf9c4d17cfcafb38cb37",
    "linux-arm64": "98d56f6ffe53469767a74864a38eaf359d62ef557a8de1b1ad524d61a66ec119",
    "linux-x64-musl": "595f563b879d54965e5c4bafa3b6b1829ef34865a434b97408ebcb797eb85d5c",
    "linux-arm64-musl": "827b08bda7ed682685ee770e0e61f8c128d3c951486e96348663893dca5bae41",
}
SCHEMA = "omg.claude-code-certification.v1"
MAX_USD = 10
# Claude Code asks for thinking on every turn. For a model it treats as
# budget-thinking it sends budget_tokens = max(1024, min(max_tokens - 1,
# MAX_THINKING_TOKENS)), which must stay below the output cap, so 1024 needs a
# cap above 1024; for any other model it sends adaptive thinking, bounded by
# the output cap alone.
MAX_OUTPUT_TOKENS = 4096
THINKING_TOKENS = 1024
SCENARIO_TIMEOUT = 300
PROBE_WAIT = 30
ACCOUNTING_WAIT = 180
# A pass of the accounting poll stops this long after ACCOUNTING_WAIT even if
# it is not finished: the result is then incomplete, never a pass.
ACCOUNTING_GRACE = 60
STREAM_LINE_LIMIT = 1024 * 1024
STREAM_TOTAL_LIMIT = 32 * 1024 * 1024
MANAGEMENT_LIMIT = 2 * 1024 * 1024
LOG_PAGES = 10
ALIAS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$")
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
KEY_TOKEN = re.compile(r"^omg_([0-9a-f]{32})\.[0-9a-f]{64}$")
# Each scenario: turns allowed per invocation. The run's turns are bounded by
# their sum; output tokens per turn by MAX_OUTPUT_TOKENS.
SCENARIOS = {"stream_text": 1, "refusal": 1, "tool_use": 4, "thinking": 1, "cache_write": 1, "cache_read": 1, "compaction": 1, "cancel": 1}
# Requests each scenario may make; more means a resend. /compact asks again
# when the first summary comes back without its <summary> tags.
REQUEST_LIMIT = dict(SCENARIOS, compaction=2, probe=1)
NOTE = "notes.txt"
# The only tool names the summary repeats; any other is "other".
TOOLS = ("Read", "Edit")
# On a translated route (OpenAI, OpenRouter, local) the provider decides
# whether thinking text comes back and whether a prompt cache is written or
# read: these three are recorded as observed or not, never as a failure.
# Everything else is required on every route.
OBSERVED_ONLY = {"thinking": "no_thinking", "cache_write": "no_cache_write", "cache_read": "no_cache_read"}
# Machine-managed Claude Code settings apply to every invocation whatever its
# HOME or configuration directory; a run is refused while any exist. On Linux
# that is this directory; macOS and Windows (and WSL, which reads Windows
# policy) have sources this script cannot check, so it runs on Linux only.
MANAGED_SETTINGS = (Path("/etc/claude-code"),)
# The only values of server and client labels the summary repeats; any other
# is "other". Nothing a server or the client chose is copied as text.
ATTEMPT_STATES = ("started", "succeeded", "failed", "cancelled")
COST_STATES = ("pending", "unknown", "settled", "missing")
ROW_STATUSES = ("in_progress", "succeeded", "failed", "cancelled", "blocked")
BUDGET_LAYERS = ("platform", "local")
BUDGET_PERIODS = ("day", "week", "month", "lifetime")
BLOCK_TYPES = ("text", "thinking", "redacted_thinking", "tool_use", "server_tool_use")
RESULT_SUBTYPES = ("success", "error_during_execution", "error_max_budget_usd", "error_max_structured_output_retries", "error_max_turns")
API_ERRORS = ("max_output_tokens", "no_response", "stream_idle_timeout", "empty_completion", "message_over_context_limit", "usage_limit_reached")
# A stopped terminal, `kill` and Ctrl-\\ end the run like Ctrl-C: the summary is kept.
STOP_SIGNALS = (signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT)
LOOPBACK = ("127.0.0.1", "[::1]")
CENT = 10_000


class Refused(Exception):
    """A precondition failed: nothing (more) is sent. The message is safe to print."""


class ClientFailed(Exception):
    """A scenario's client run ended outside its bounds; the code is safe to record."""


class Late(Refused):
    """A management read passed the accounting deadline."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def label(value, allowed):
    """A server- or client-supplied label, if it is one of `allowed`; else "other"."""
    return value if isinstance(value, str) and value in allowed else "other"


def obj(value):
    return value if isinstance(value, dict) else {}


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
    """One bounded ASCII token from a regular file owned by this user and
    readable by nobody else (0600 or 0400). A symbolic link is refused, and
    the checks are made on the open file, not the name."""
    try:
        # Non-blocking: a named pipe is refused by the checks below, never waited on.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        raise Refused(f"The {what} file cannot be opened (it must be a regular file, not a symbolic link)") from None
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) not in (0o600, 0o400) or info.st_uid != os.getuid():
            raise Refused(f"The {what} file must be a regular file you own with mode 600 or 400")
        raw = source.read(4097)
    token = raw.removesuffix(b"\n")
    if not token or len(raw) > 4096 or any(byte < 33 or byte > 126 for byte in token):
        raise Refused(f"The {what} file must contain one bounded nonempty ASCII token")
    text = token.decode("ascii")
    if prefix is not None and not text.startswith(prefix):
        raise Refused(f"The {what} file does not hold an admin API token")
    return text


def platform_checkable():
    """Linux, not WSL: the only platform whose managed policy the script can see."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        return "microsoft" not in Path("/proc/sys/kernel/osrelease").read_text().lower()
    except OSError:
        return False


def managed_settings_present():
    for path in MANAGED_SETTINGS:
        try:
            if path.is_dir() and not any(path.iterdir()):
                continue
            if path.exists() or path.is_symlink():
                return True
        except OSError:
            return True
    return False


def opener(context):
    # No ambient proxy and no redirects: credentials go to the gateway origin only.
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=context))


class Management:
    """Read-only management API calls with the admin token (HTTPS, no redirects)."""

    def __init__(self, origin, token, context):
        self.origin, self.token = origin, token
        self.opener = opener(context)
        # An absolute time.monotonic() bound for every read, or None.
        self.deadline = None

    def remaining(self):
        if self.deadline is None:
            return 30
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise Late("The accounting deadline passed")
        return min(30, left)

    def get(self, path, query=None):
        url = self.origin + path + ("?" + urllib.parse.urlencode(query) if query else "")
        request = urllib.request.Request(url, headers={"Authorization": "Bearer " + self.token, "Accept": "application/json"}, method="GET")
        try:
            with self.opener.open(request, timeout=self.remaining()) as response:
                payload = b""
                # What arrives, chunk by chunk, so the deadline also bounds a slow response.
                while len(payload) <= MANAGEMENT_LIMIT and (chunk := response.read1(65536)):
                    payload += chunk
                    self.remaining()
        except urllib.error.HTTPError as error:
            error.close()
            raise Refused(f"The management API answered HTTP {error.code} for {path.split('?')[0]}; response body withheld") from None
        except (OSError, urllib.error.URLError):
            # A read cut by a timeout clipped to the deadline is the deadline.
            self.remaining()
            raise
        if len(payload) > MANAGEMENT_LIMIT:
            raise Refused("A management response exceeded its bound")
        data = json.loads(payload)
        if not isinstance(data, dict):
            raise Refused("A management response was not an object")
        return data


def count(value):
    """A token count (an integer or a decimal string), or None."""
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return int(value) if isinstance(value, str) and re.fullmatch(r"\d{1,20}", value) else None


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
        start = re.sub(r"[^0-9A-Za-z:.+-]", "", str(window.get("window_start")))[:40]
        windows[(label(window.get("layer"), BUDGET_LAYERS), label(window.get("period"), BUDGET_PERIODS), start)] = (amount, used, bool(window.get("unresolved_usage")))
    return windows


class EgressGuard(threading.Thread):
    """A local proxy that refuses every request it is given and records the
    destination host only. Claude Code reaches the gateway directly (NO_PROXY);
    anything else it sends through its proxy settings is refused here and named
    in the summary. A direct socket bypasses it: it is a record, not a sandbox."""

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
                except (OSError, ValueError):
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

    def base_env(self):
        """Everything but the gateway, the key and the model."""
        proxy = f"http://127.0.0.1:{self.guard.port}"
        values = {
            "PATH": f"{Path(self.binary).parent}:/usr/bin:/bin",
            "HOME": str(self.home),
            "CLAUDE_CONFIG_DIR": str(self.home / ".claude"),
            "XDG_CONFIG_HOME": str(self.home / ".config"), "XDG_CACHE_HOME": str(self.home / ".cache"),
            "XDG_DATA_HOME": str(self.home / ".local/share"), "TMPDIR": str(self.work / "tmp"), "LANG": "C.UTF-8", "TERM": "dumb",
            **{name: "1" for name in ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_AUTOUPDATER", "DISABLE_TELEMETRY",
                                      "DISABLE_ERROR_REPORTING", "DISABLE_BUG_COMMAND")},
        }
        for name in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
            values[name] = proxy
        if self.ca_file:
            values["NODE_EXTRA_CA_CERTS"] = str(self.ca_file)
        return values

    def env(self, session, model=None):
        model = model or self.model
        values = self.base_env()
        values.update({
            "ANTHROPIC_BASE_URL": self.origin,
            "ANTHROPIC_AUTH_TOKEN": self.key,
            **{name: model for name in ("ANTHROPIC_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL",
                                        "ANTHROPIC_DEFAULT_HAIKU_MODEL", "ANTHROPIC_SMALL_FAST_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL")},
            # Untrusted labels the gateway records in Logs and never forwards:
            # each scenario's requests are found by their session id.
            "ANTHROPIC_CUSTOM_HEADERS": f"X-Session-Id: {session}\nX-Title: omg-claude-code-certification",
            "CLAUDE_CODE_MAX_OUTPUT_TOKENS": str(MAX_OUTPUT_TOKENS),
            "MAX_THINKING_TOKENS": str(THINKING_TOKENS),
            # Every attempt is paid: Claude Code never repeats a failed request.
            "CLAUDE_CODE_MAX_RETRIES": "0",
            # Nor resends a failed stream as a non-streaming request.
            "CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK": "1",
            "CLAUDE_CODE_NONSTREAMING_TIMEOUT_RETRIES": "0",
            "NO_PROXY": self.host,
            "no_proxy": self.host,
        })
        if self.no_experimental_betas:
            values["CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS"] = "1"
        return values

    def version(self):
        # Without the gateway or the key: asking the version sends nothing.
        output = subprocess.run([self.binary, "--version"], env=self.base_env(), cwd=self.cwd, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=30, check=False).stdout
        first = output[:200].decode("utf-8", "replace").strip().split(" ", 1)[0]
        return first if re.fullmatch(r"\d{1,4}\.\d{1,4}\.\d{1,6}", first) else None

    def run(self, session, prompt, turns, tools="", resume=None, conversation=None, model=None, cancel=False, budget_usd=None):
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
        process = subprocess.Popen(argv, env=self.env(session, model), cwd=self.cwd, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
        timers = [threading.Timer(SCENARIO_TIMEOUT, lambda: (seen.update(timed_out=True), stop(process, signal.SIGKILL)))]
        timers[0].start()
        total = 0
        try:
            while raw := process.stdout.readline(STREAM_LINE_LIMIT + 1):
                total += len(raw)
                if (len(raw) > STREAM_LINE_LIMIT and not raw.endswith(b"\n")) or total > STREAM_TOTAL_LIMIT:
                    raise ClientFailed("output_exceeded_bound")
                try:
                    event = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(event, dict):
                    continue
                observe(event, seen)
                if cancel and seen["text_deltas"] and not seen["cancelled"]:
                    # Mid-stream: the client goes away as a user pressing Ctrl-C would.
                    seen["cancelled"] = True
                    stop(process, signal.SIGINT)
                    timers.append(threading.Timer(15, lambda: stop(process, signal.SIGKILL)))
                    timers[-1].start()
        except BaseException:
            stop(process, signal.SIGKILL)
            raise
        finally:
            process.stdout.close()
            process.wait()
            for timer in timers:
                timer.cancel()
        seen["exit_code"] = process.returncode
        return seen


def stop(process, sig):
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def observe(event, seen):
    """Fold one stream-json event into counts and flags; no text is kept."""
    kind = event.get("type")
    if kind == "stream_event":
        delta = obj(obj(event.get("event")).get("delta"))
        if delta.get("type") == "text_delta":
            seen["text_deltas"] += 1
        elif delta.get("type") == "thinking_delta":
            seen["thinking_deltas"] += 1
    elif kind == "assistant":
        content = obj(event.get("message")).get("content")
        for block in content if isinstance(content, list) else []:
            if isinstance(block, dict) and isinstance(block.get("type"), str):
                seen["blocks"].add(label(block["type"], BLOCK_TYPES))
                if block["type"] == "tool_use":
                    seen["tools"].append(block.get("name") if block.get("name") in TOOLS else "other")
    elif kind == "system" and event.get("subtype") == "compact_boundary":
        seen["compacted"] = True
    elif kind == "result":
        usage = obj(event.get("usage"))
        number = lambda value: value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None
        # The structured status Claude Code reports for a refused request; its error text is never read.
        status = number(event.get("api_error_status"))
        seen["result"] = {
            "subtype": label(event.get("subtype"), RESULT_SUBTYPES), "is_error": event.get("is_error") is True,
            "num_turns": number(event.get("num_turns")),
            "usage_present": bool(usage), "input_tokens": number(usage.get("input_tokens")), "output_tokens": number(usage.get("output_tokens")),
            "cache_read_input_tokens": number(usage.get("cache_read_input_tokens")), "cache_creation_input_tokens": number(usage.get("cache_creation_input_tokens")),
            "api_error_status": status if status is None or 100 <= status <= 599 else None,
            "api_error": label(event.get("api_error"), API_ERRORS) if event.get("api_error") else None,
        }


def succeeded(seen):
    result = seen["result"]
    return (result is not None and result["subtype"] == "success" and not result["is_error"] and not seen["timed_out"]
            and seen.get("exit_code") == 0)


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
        ok = result.get("is_error") is True and result.get("api_error_status") in (403, 404)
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
        seen = client.run(session, "Think it through step by step, then answer with the number only: what is 4817 times 3923?", SCENARIOS["thinking"], budget_usd=budget_usd())
        ok = succeeded(seen) and ("thinking" in seen["blocks"] or "redacted_thinking" in seen["blocks"])
        return ok, None if ok else ("no_thinking" if succeeded(seen) else "not_successful"), seen

    def cache_write(session):
        seen = client.run(session, "Reply with the single word OK.", SCENARIOS["cache_write"], conversation=conversation, budget_usd=budget_usd())
        written = ((seen["result"] or {}).get("cache_creation_input_tokens") or 0) > 0
        ok = succeeded(seen) and written
        return ok, None if ok else ("no_cache_write" if succeeded(seen) else "not_successful"), seen

    def cache_read(session):
        seen = client.run(session, "Reply with the single word OK again.", SCENARIOS["cache_read"], resume=conversation, budget_usd=budget_usd())
        cached = ((seen["result"] or {}).get("cache_read_input_tokens") or 0) > 0
        ok = succeeded(seen) and cached
        return ok, None if ok else ("no_cache_read" if succeeded(seen) else "not_successful"), seen

    def compaction(session):
        seen = client.run(session, "/compact", SCENARIOS["compaction"], resume=conversation, budget_usd=budget_usd())
        ok = seen["compacted"] and succeeded(seen)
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
    try:
        with opener(context).open(request, timeout=30) as response:
            data = json.loads(response.read(MANAGEMENT_LIMIT + 1))
            status = response.status
    except urllib.error.HTTPError as error:
        return {"result": "fail", "reason": f"http_{error.code}"}
    models = obj(data).get("data")
    ids = [m.get("id") for m in models if isinstance(m, dict)] if isinstance(models, list) else []
    listed = model in ids
    return {"result": "pass" if status == 200 and listed else "fail", "reason": None if listed else "alias_not_listed", "http_status": status}


def send_probe(origin, key, context, model, session):
    """One non-streamed Messages request of at most one output token, sent
    once (no retry, no redirect, no proxy). Returns the HTTP status; the
    response body is read within a bound and discarded."""
    body = json.dumps({"model": model, "max_tokens": 1, "messages": [{"role": "user", "content": "Reply with the single word OK."}]}).encode()
    request = urllib.request.Request(origin + "/v1/messages", data=body, method="POST", headers={
        "Authorization": "Bearer " + key, "anthropic-version": "2023-06-01", "Content-Type": "application/json",
        "X-Session-Id": session, "X-Title": "omg-claude-code-certification"})
    try:
        with opener(context).open(request, timeout=60) as response:
            response.read(MANAGEMENT_LIMIT)
            return response.status
    except urllib.error.HTTPError as error:
        error.close()
        return error.code


def probe(origin, key, context, model, session, management, workspace, day):
    """Before Claude Code runs: the key's request is recorded in the budgeted
    Team/Project workspace, for the granted model. A personal key's request is
    never visible to a platform reader, so it fails here too."""
    status = send_probe(origin, key, context, model, session)
    deadline = time.monotonic() + PROBE_WAIT
    while True:
        rows = session_requests(management, session, day)
        if rows or time.monotonic() > deadline:
            break
        time.sleep(2)
    result = {"result": "fail", "http_status": status, "requests": len(rows), "key_id": None}
    if not rows:
        return dict(result, reason="no_request_in_a_visible_workspace")
    if any(obj(r.get("workspace")).get("id") != workspace for r in rows):
        return dict(result, reason="request_outside_workspace")
    if any(r.get("model") != model for r in rows):
        return dict(result, reason="another_model_recorded")
    keys = {obj(r.get("key")).get("id") for r in rows}
    key_id = keys.pop() if len(keys) == 1 else None
    if not isinstance(key_id, str) or not UUID.fullmatch(key_id):
        return dict(result, reason="key_not_identified")
    # A gateway key names its own id (omg_<id>.<secret>): the recorded key is this one.
    if str(uuid.UUID(KEY_TOKEN.fullmatch(key).group(1))) != key_id:
        return dict(result, reason="another_key_recorded")
    return dict(result, result="pass", reason=None, key_id=key_id)


def session_requests(management, session, day):
    """Every visible request row of one session, across every page. No
    workspace filter: a row in any other workspace is seen and refused."""
    # [the run's start date, tomorrow) in UTC: Logs refuses a later end date.
    end = (datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(days=1)).isoformat()
    query = {"session_id": session, "start_date": day.isoformat(), "end_date": end, "limit": 100}
    rows = []
    for _ in range(LOG_PAGES):
        page = management.get("/api/v1/platform/logs/requests", query)
        data = page.get("data")
        if not isinstance(data, list) or not all(isinstance(r, dict) and isinstance(r.get("root_request_id"), str) and UUID.fullmatch(r["root_request_id"]) for r in data):
            raise Refused("A Logs page was malformed")
        rows += data
        cursor = page.get("next_cursor")
        if cursor is None:
            return rows
        if not isinstance(cursor, str):
            raise Refused("A Logs page had an invalid cursor")
        query = dict(query, cursor=cursor)
    raise Refused("A session had more request rows than the run can make")


def attempts_of(management, root):
    """A request's attempts, each with a known state and accounting state and
    well-formed amounts; anything else refuses the accounting check."""
    detail = management.get(f"/api/v1/platform/logs/requests/{urllib.parse.quote(root, safe='')}")
    attempts = detail.get("attempts")
    money = lambda value: value is None or micro(value) is not None
    if not isinstance(attempts, list) or not all(
            isinstance(a, dict) and a.get("state") in ATTEMPT_STATES and a.get("accounting_state") in COST_STATES
            and money(a.get("cost_microusd")) and money(a.get("held_microusd")) and isinstance(a.get("streamed"), bool) for a in attempts):
        raise Refused("A request detail was malformed")
    return attempts


def account(management, sessions, day, workspace, model):
    """Every request of the run, once it is terminal: whether it is in the
    workspace and for the model, its key, its attempts' states, cost states and
    holds. Waits for settlement up to ACCOUNTING_WAIT seconds; returns
    (report, pending, complete). A read that fails or passes the deadline
    keeps what was read so far, marked incomplete."""
    deadline = time.monotonic() + ACCOUNTING_WAIT
    # Every read, including one in progress, ends by this time.
    management.deadline = deadline + ACCOUNTING_GRACE
    report, current = {}, {}
    try:
        while True:
            current, pending = {}, False
            for name, session in sessions.items():
                management.remaining()
                current[name] = []
                for row in session_requests(management, session, day):
                    attempts = attempts_of(management, row["root_request_id"])
                    pending = pending or any(a["state"] == "started" or a["accounting_state"] == "pending" for a in attempts)
                    current[name].append(record(row, attempts, workspace, model))
            report = current
            if not pending or time.monotonic() > deadline:
                return report, pending, True
            time.sleep(5)
    except (Refused, OSError, ValueError):
        # The ids read so far stay in the summary: the last full pass, updated by the one cut short.
        return {**report, **current}, True, False
    finally:
        management.deadline = None


def record(row, attempts, workspace, model):
    """What the summary keeps of one request: ids, fixed labels, flags and amounts."""
    key_id = obj(row.get("key")).get("id")
    return {
        "request_id": row["root_request_id"], "status": label(row.get("status"), ROW_STATUSES), "attempts": len(attempts),
        "in_workspace": obj(row.get("workspace")).get("id") == workspace, "model_matches": row.get("model") == model,
        "key_id": key_id if isinstance(key_id, str) and UUID.fullmatch(key_id) else None,
        "attempt_states": [a["state"] for a in attempts], "cost_states": [a["accounting_state"] for a in attempts],
        "attempt_streamed": [a["streamed"] for a in attempts],
        # Reported usage: input tokens above zero (a dispatched request always has some) and an output count.
        "usage_present": [(count(a.get("input_tokens")) or 0) > 0 and count(a.get("output_tokens")) is not None for a in attempts],
        "attempt_known_cost_microusd": [str(micro(a.get("cost_microusd"))) if micro(a.get("cost_microusd")) is not None else None for a in attempts],
        "known_cost_microusd": sum(micro(a.get("cost_microusd")) or 0 for a in attempts),
        "held_microusd": sum(micro(a.get("held_microusd")) or 0 for a in attempts if a["accounting_state"] in ("pending", "unknown")),
        "unknown_without_hold": any(a["accounting_state"] == "unknown" and (micro(a.get("held_microusd")) or 0) <= 0 for a in attempts),
    }


def accounting_findings(report, pending, outcomes, key_id=None, complete=True):
    """The accounting checks, each a short machine-readable code."""
    findings = []
    if pending:
        findings.append("not_terminal_or_still_held")
    if not complete:
        findings.append("accounting_incomplete")
    for name, requests in report.items():
        if name == "refusal":
            if requests:
                findings.append("refusal_was_dispatched")
            continue
        if outcomes.get(name) in ("pass", "not_observed") and not requests:
            findings.append(f"{name}:no_requests_recorded")
        if len(requests) > REQUEST_LIMIT.get(name, 1):
            findings.append(f"{name}:more_requests_than_turns")
        # The cancelled turn: exactly one cancelled attempt in the session, and
        # that attempt streamed. Every other request is judged like any other.
        cut = [(r, i) for r in requests for i, state in enumerate(r["attempt_states"]) if name == "cancel" and state == "cancelled"]
        if name == "cancel" and requests and (len(cut) != 1 or not cut[0][0]["attempt_streamed"][cut[0][1]]):
            findings.append("cancel:not_recorded_as_cancelled")
        cut = cut if len(cut) == 1 else []
        for r in requests:
            if not r.get("in_workspace", True):
                findings.append(f"{name}:request_outside_workspace")
            if not r.get("model_matches", True):
                findings.append(f"{name}:another_model_recorded")
            if key_id is not None and r.get("key_id") != key_id:
                findings.append(f"{name}:another_key_recorded")
            if r["attempts"] < 1:
                findings.append(f"{name}:no_attempt_recorded")
            if r["unknown_without_hold"]:
                findings.append(f"{name}:unknown_cost_without_hold")
            if "missing" in r["cost_states"]:
                # An attempt with no reservation was dispatched outside the budget.
                findings.append(f"{name}:attempt_without_reservation")
            if not cut or r is not cut[0][0]:
                if r["status"] != "succeeded":
                    findings.append(f"{name}:not_succeeded")
                if "unknown" in r["cost_states"]:
                    findings.append(f"{name}:unknown_usage")
                continue
            # Conservative: the attempt cut short is settled from usage the
            # provider reported, or keeps its hold as unknown; never zero.
            i = cut[0][1]
            if r["cost_states"][i] == "settled" and not r["usage_present"][i] and r["attempt_known_cost_microusd"][i] in (None, "0"):
                findings.append("cancel:settled_as_zero_without_usage")
    return list(dict.fromkeys(findings))


class SummaryFile:
    """The summary, staged as a new private file beside its destination before
    anything is sent, and published once by a hard link, which never replaces
    an existing file and never follows a link."""

    def __init__(self, path):
        self.path, self.fd = path, None
        if not path.parent.is_dir():
            raise Refused("The summary's directory does not exist")
        self.tmp = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
        try:
            self.fd = os.open(self.tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600)
        except OSError:
            raise Refused("The summary's directory is not writable") from None

    def write(self, summary):
        """Write and publish once. The stopping signals wait until it is done; a
        failure names the staged file, which is left in place."""
        data = (json.dumps(summary, indent=2, sort_keys=True) + "\n").encode()
        if self.fd is None:
            raise Refused("The summary was written already")
        blocked = signal.pthread_sigmask(signal.SIG_BLOCK, STOP_SIGNALS)
        try:
            fd, self.fd = self.fd, None
            try:
                while data:
                    data = data[os.write(fd, data):]
                os.fsync(fd)
            finally:
                os.close(fd)
            os.link(self.tmp, self.path)
            os.unlink(self.tmp)
        except OSError:
            raise Refused(f"The summary could not be published at {self.path}; what was written is in {self.tmp}") from None
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, blocked)

    def discard(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
            self.tmp.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--origin", required=True, help="Canonical HTTPS gateway origin")
    parser.add_argument("--model", required=True, help="The one model alias the key is granted")
    parser.add_argument("--denied-model", required=True, help="A model alias the key is NOT granted (refusal control)")
    parser.add_argument("--workspace-id", required=True, help="The dedicated Team/Project workspace's id")
    parser.add_argument("--key-file", required=True, type=Path, help="Private file with the short-lived workspace inference key")
    parser.add_argument("--admin-token-file", required=True, type=Path, help="Private file with a platform:read admin API token (accounting reads only)")
    parser.add_argument("--claude", required=True, help="Absolute path of the Claude Code CLI (must report the pinned version)")
    parser.add_argument("--summary", required=True, type=Path, help="Where to write the sanitized JSON summary")
    parser.add_argument("--max-usd", type=float, default=MAX_USD, help=f"Spend cap in USD (default and maximum {MAX_USD}); the workspace's lifetime budget must be at most this")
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


def preconditions(args):
    """Every check that needs no network and no client run."""
    if not 0 < args.max_usd <= MAX_USD:
        raise Refused(f"--max-usd must be more than 0 and at most {MAX_USD}")
    origin, host = canonical_origin(args.origin, args.loopback_http)
    for alias in (args.model, args.denied_model):
        if not ALIAS.fullmatch(alias):
            raise Refused("A model alias must be 1 to 200 printable characters without spaces")
    if args.model == args.denied_model:
        raise Refused("--denied-model must differ from --model")
    if not UUID.fullmatch(args.workspace_id):
        raise Refused("--workspace-id must be a lowercase UUID")
    claude = Path(args.claude)
    if not claude.is_absolute():
        raise Refused("--claude must be the absolute path of the installed CLI")
    binary = claude.resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise Refused("--claude is not an executable file")
    if not platform_checkable():
        raise Refused("Run on Linux (not WSL): machine-managed Claude Code policy elsewhere cannot be checked")
    if managed_settings_present():
        raise Refused("Machine-managed Claude Code settings exist in /etc/claude-code: run on a machine without them")
    if os.path.lexists(args.summary):
        raise Refused("The summary file exists already: choose a new path")
    return origin, host, str(binary)


def install(binary, folder):
    """A private copy of the CLI, run only if its SHA-256 is a pinned one: the
    file checked is the file run. Returns its path and platform name."""
    target = folder / "bin" / "claude"
    target.parent.mkdir(mode=0o700)
    shutil.copyfile(binary, target)
    target.chmod(0o700)
    digest = sha256(target)
    platform = next((name for name, pinned in PINNED_SHA256.items() if pinned == digest), None)
    if platform is None:
        raise Refused(f"The Claude Code binary is not an official {PINNED_CLAUDE_CODE} Linux build (its SHA-256 is not pinned)")
    return str(target), platform


def terminate(signum, frame):
    # These end the run through the same path as an interrupt: the summary is kept.
    raise SystemExit(128 + signum)


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        while chunk := source.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def run(args):
    origin, host, binary = preconditions(args)
    summary_file = SummaryFile(args.summary)
    previous = {sig: signal.signal(sig, terminate) for sig in STOP_SIGNALS}
    try:
        return prepare(args, origin, host, binary, summary_file)
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        summary_file.discard()


def prepare(args, origin, host, binary, summary_file):
    key = read_token(args.key_file, "key")
    admin = read_token(args.admin_token_file, "admin token", prefix="omg_admin_")
    if not KEY_TOKEN.fullmatch(key):
        raise Refused("--key-file must hold a gateway inference key (omg_<id>.<secret>), not an admin token")
    # Absolute: Claude Code runs in its own working directory.
    ca_file = args.ca_file.resolve() if args.ca_file else None
    context = ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
    management = Management(origin, admin, context)
    cap = int(round(args.max_usd * 1_000_000))
    started = datetime.datetime.now(datetime.timezone.utc)
    with tempfile.TemporaryDirectory(prefix="omg-cc-cert-") as folder:
        binary, args.claude_platform = install(binary, Path(folder))
        guard = EgressGuard()
        guard.start()
        try:
            return certify(args, origin, host, binary, key, context, management, cap, started, Path(folder), guard, ca_file, summary_file)
        finally:
            guard.close()


def certify(args, origin, host, binary, key, context, management, cap, started, folder, guard, ca_file, summary_file):
    client = Client(binary, origin, host, key, args.model, folder, guard, ca_file, args.disable_experimental_betas)
    if client.version() != PINNED_CLAUDE_CODE:
        raise Refused(f"The Claude Code CLI does not report version {PINNED_CLAUDE_CODE}: install exactly that release")
    version = PINNED_CLAUDE_CODE
    # The spend guard: a lifetime budget of at most --max-usd on the dedicated workspace.
    before = budget_windows(management.get(f"/api/v1/platform/workspaces/{args.workspace_id}/policy"))
    if not any(window[1] == "lifetime" and amount <= cap for window, (amount, _, _) in before.items()):
        raise Refused(f"The workspace has no visible lifetime budget of at most ${args.max_usd:g}: set one before the run")
    if any(used >= amount for amount, used, _ in before.values()):
        raise Refused("A workspace budget is already exhausted")
    run_id = uuid.uuid4().hex[:12]
    summary = {
        "schema": SCHEMA, "claude_code_version": version, "pinned_claude_code_version": PINNED_CLAUDE_CODE, "claude_code_sha256": PINNED_SHA256[args.claude_platform], "claude_code_platform": args.claude_platform,
        "model": args.model, "route": args.route, "experimental_betas_disabled": args.disable_experimental_betas,
        "origin_transport": "http-loopback" if origin.startswith("http://") else "https",
        "denied_model": args.denied_model, "workspace_id": args.workspace_id,
        "max_usd": args.max_usd, "max_output_tokens_per_turn": MAX_OUTPUT_TOKENS, "thinking_budget_tokens_if_budgeted": THINKING_TOKENS, "max_turns": sum(SCENARIOS.values()),
        "run_id": run_id, "started_at": started.isoformat(timespec="seconds"), "discovery": None, "probe": None, "scenarios": [],
        "stopped_at_cap": False, "stop_reason": None, "aborted": False, "accounting": None, "egress_refused_hosts": [], "all_checks_passed": False,
    }
    sessions = {}
    try:
        return exercise(args, origin, key, context, management, cap, started, guard, client, summary, before, sessions, summary_file)
    except BaseException as error:
        # Once anything was sent, the run's ids are kept: the summary is written
        # whatever stopped it, and a refusal is a failed run, not a precondition.
        if summary_file.fd is not None:
            summary.update(aborted=True, egress_refused_hosts=sorted(guard.blocked), all_checks_passed=False,
                           finished_at=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"))
            try:
                summary_file.write(summary)
                print(f"Run aborted; partial summary written to {args.summary}.", file=sys.stderr)
            except Refused as failed:
                print(f"Run aborted; {failed}", file=sys.stderr)
        if isinstance(error, Refused):
            print(f"Refused: {error}", file=sys.stderr)
            return 1
        raise


def exercise(args, origin, key, context, management, cap, started, guard, client, summary, before, sessions, summary_file):
    run_id = summary["run_id"]
    summary["discovery"] = discovery(origin, key, context, args.model)
    print(f"{'PASS' if summary['discovery']['result'] == 'pass' else 'FAIL'} discovery")
    outcomes, spent = {}, [0]

    def charge(session):
        # The run's spend so far, from the gateway (known cost plus holds).
        rows = session_requests(management, session, started.date())
        spent[0] += sum((micro(r.get("cost_microusd")) or 0) + (micro(r.get("held_microusd")) or 0) for r in rows)

    def remaining_usd():
        # Whole cents, rounded down: Claude Code's own cap is never above what is left.
        return math.floor((cap - spent[0]) / CENT) / 100

    stopped = summary["discovery"]["result"] != "pass"
    if stopped:
        summary["stop_reason"] = "discovery_failed"
    else:
        sessions["probe"] = f"omg-cc-cert-{run_id}-probe"
        try:
            summary["probe"] = probe(origin, key, context, args.model, sessions["probe"], management, args.workspace_id, started.date())
            charge(sessions["probe"])
        except (Refused, OSError, ValueError):
            summary["probe"] = {"result": "fail", "reason": "error", "http_status": None, "requests": None, "key_id": None}
        stopped = summary["probe"]["result"] != "pass"
        summary["stop_reason"] = "probe_failed" if stopped else None
        print(f"{'PASS' if not stopped else 'FAIL'} probe{': ' + summary['probe']['reason'] if stopped else ''}")
    key_id = (summary["probe"] or {}).get("key_id")
    for name, scenario in scenarios(client, args.denied_model, remaining_usd):
        if not stopped and cap - spent[0] < CENT:
            stopped = summary["stopped_at_cap"] = True
            summary["stop_reason"] = "cap_reached"
        if stopped:
            summary["scenarios"].append({"name": name, "result": "not_run"})
            continue
        session = f"omg-cc-cert-{run_id}-{name}"
        sessions[name] = session
        try:
            passed, reason, seen = scenario(session)
        except Exception as error:  # noqa: BLE001 - the run stops; accounting and the summary still follow.
            passed, reason = False, "error_" + (error.args[0] if isinstance(error, ClientFailed) else re.sub(r"[^A-Za-z]", "", type(error).__name__)[:40])
            seen = {"text_deltas": 0, "thinking_deltas": 0, "blocks": set(), "tools": [], "compacted": False, "cancelled": False, "timed_out": False, "result": None}
        observed_only = args.route == "translated" and OBSERVED_ONLY.get(name) == reason
        outcomes[name] = "pass" if passed else "not_observed" if observed_only else "fail"
        result = seen.get("result") or {}
        summary["scenarios"].append({
            "name": name, "result": outcomes[name], "reason": reason, "session_id": session,
            "client": {"exit_code": seen.get("exit_code"), "num_turns": result.get("num_turns"), "usage_present": result.get("usage_present", False),
                       "text_deltas": seen["text_deltas"], "thinking_deltas": seen["thinking_deltas"], "content_blocks": sorted(seen["blocks"]),
                       "tools": seen["tools"][:8], "compacted": seen["compacted"], "cancelled": seen["cancelled"], "timed_out": seen["timed_out"],
                       "file_edited": seen.get("file_edited"), "result_subtype": result.get("subtype"),
                       "api_error_status": result.get("api_error_status"), "api_error": result.get("api_error"),
                       "cache_creation_input_tokens_present": (result.get("cache_creation_input_tokens") or 0) > 0,
                       "cache_read_input_tokens_present": (result.get("cache_read_input_tokens") or 0) > 0},
        })
        mark = {"pass": "PASS", "not_observed": "NOT OBSERVED", "fail": "FAIL"}[outcomes[name]]
        print(f"{mark} {name}{'' if passed else ': ' + str(reason)}")
        if outcomes[name] == "fail":
            stopped, summary["stop_reason"] = True, "unexpected_result"
        try:
            charge(session)
        except (Refused, OSError, ValueError):
            stopped, summary["stop_reason"] = True, "management_unavailable"
    summary["accounting"] = accounting(management, args, sessions, outcomes, key_id, started, before, cap)
    summary["egress_refused_hosts"] = sorted(guard.blocked)
    verdict = summary["accounting"]["result"]
    findings = summary["accounting"]["findings"]
    count = sum(len(r) for r in summary["accounting"]["requests"].values())
    print(f"{verdict.upper().replace('_', ' ')} accounting ({count} requests){': ' + ', '.join(findings) if findings else ''}")
    summary["finished_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    summary["all_checks_passed"] = (summary["discovery"]["result"] == "pass" and (summary["probe"] or {}).get("result") == "pass"
                                    and len(outcomes) == len(SCENARIOS) and all(v in ("pass", "not_observed") for v in outcomes.values())
                                    and verdict == "pass")
    summary_file.write(summary)
    print(f"Summary written to {args.summary}; prompts, responses and credentials withheld.")
    return 0 if summary["all_checks_passed"] else 1


def accounting(management, args, sessions, outcomes, key_id, started, before, cap):
    """The accounting check over every session of the run, and the workspace
    budget windows before and after it."""
    report, pending, complete = account(management, sessions, started.date(), args.workspace_id, args.model)
    findings = accounting_findings(report, pending, outcomes, key_id, complete)
    management.deadline = time.monotonic() + ACCOUNTING_GRACE
    try:
        after = budget_windows(management.get(f"/api/v1/platform/workspaces/{args.workspace_id}/policy"))
    except (Refused, OSError, ValueError):
        after = None
        findings.append("budget_unavailable")
    finally:
        management.deadline = None
    added = sum(r["known_cost_microusd"] + r["held_microusd"] for requests in report.values() for r in requests)
    if added > cap:
        findings.append("run_exceeded_max_usd")
    budgets = []
    for window, (amount, used, unresolved) in before.items() if after is not None else ():
        if window not in after:
            findings.append(f"budget_{window[0]}_{window[1]}:missing_after")
            continue
        if after[window][0] != amount:
            findings.append(f"budget_{window[0]}_{window[1]}:amount_changed")
        used_after = after[window][1]
        budgets.append({"layer": window[0], "period": window[1], "amount_microusd": str(amount), "used_before_microusd": str(used),
                        "used_after_microusd": str(used_after), "unresolved_usage": after[window][2]})
        if used_after - used != added:
            findings.append(f"budget_{window[0]}_{window[1]}:added_{used_after - used}_run_{added}")
    if not budgets and after is not None:
        findings.append("no_budget_window_to_compare")
    # Nothing ran: there is nothing to account for, and no pass to claim.
    verdict = "not_run" if not sessions else "pass" if not findings else "fail"
    return {"requests": report, "run_known_and_held_microusd": str(added), "budgets": budgets, "findings": findings, "result": verdict}


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, urllib.error.URLError, subprocess.SubprocessError):
        print("Certification run failed; credentials and response content withheld. Check TLS/connectivity and authorized gateway views.", file=sys.stderr)
        sys.exit(1)
