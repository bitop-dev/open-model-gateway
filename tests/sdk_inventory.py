"""Runs one SDK inventory file (docs/sdk-inventory, #562) through the official
OpenAI Python SDK against a loopback gateway whose mock upstream echoes the
request it received as the reply's text. Prints one JSON report on stdout; a
failure lists the row, the case and what happened instead. Never run against
a provider: the base URL must be an explicit loopback fixture.

The SDK comes from tests/requirements-openai-python.txt
(exact versions and hashes); the gateway test that runs this script
(protocols::sdk_inventory_tests) takes the interpreter from OMG_SDK_PYTHON.
"""

import copy
import importlib
import inspect
import json
import os
import sys
import typing
import urllib.parse

import openai

SDK = "openai-python"
base = os.environ.get("SDK_TEST_BASE_URL", "")
key = os.environ.get("SDK_TEST_API_KEY", "")
path = os.environ.get("SDK_INVENTORY_FILE", "")
assert base and key and path, "explicit fixture URL, key and inventory file required"
url = urllib.parse.urlsplit(base)
assert url.scheme == "http" and url.hostname == "127.0.0.1" and url.port

with open(path, encoding="utf-8") as f:
    inventory = json.load(f)
surface = inventory["surfaces"][SDK]
assert surface["package"] == f"openai=={openai.__version__}", (
    f"{path}: written for {surface['package']}, running openai=={openai.__version__}"
)
client = openai.OpenAI(api_key=key, base_url=f"{base}/v1", max_retries=0)
failures = []
accepted = 0
refused = 0


def resolve(name):
    module, attr = name.split(":")
    return getattr(importlib.import_module(module), attr)


def literal(hint):
    """The first string literal in a `type` annotation (Required, Optional)."""
    for arg in typing.get_args(hint) or ():
        found = literal(arg)
        if found:
            return found
    return hint if isinstance(hint, str) else None


# The SDK's documented request surface: the keys of each params TypedDict the
# inventory names, and the `type` of each member of each union it names. An
# SDK update that documents something new fails here until the inventory has a
# row for it.
fields = [row["field"] for row in inventory["rows"]]


def covers(field):
    return any(f == field or any(f.startswith(field + s) for s in ".[ ") for f in fields)


required = []
for prefix, names in surface.get("typeddicts", {}).items():
    for name in names if isinstance(names, list) else [names]:
        for member in resolve(name).__annotations__:
            required.append((f"{prefix}.{member}" if prefix else member, name))
for field, name in surface.get("unions", {}).items():
    for member in typing.get_args(resolve(name)):
        kind = literal(typing.get_type_hints(member, include_extras=True).get("type"))
        assert kind, f"{member}: no type literal"
        required.append((f"{field}[{kind}]", member.__name__))
for field, name in required:
    if not covers(field):
        failures.append({"row": field, "problem": f"{SDK} documents `{field}` ({name}); the inventory has no row for it"})


def at(value, dotted):
    for part in dotted.split("."):
        if isinstance(value, list):
            value = value[int(part)] if part.isdigit() and int(part) < len(value) else None
        elif isinstance(value, dict):
            value = value.get(part, inspect.Parameter.empty)
            if value is inspect.Parameter.empty:
                return inspect.Parameter.empty
        else:
            return inspect.Parameter.empty
    return value


def same(a, b):
    """JSON equality: numbers by value (1 is 1.0), never a boolean for a number."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(same(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
    return type(a) is type(b) and a == b


def check_upstream(sent, expected):
    for dotted, want in (expected or {}).items():
        got = at(sent, dotted)
        if want == "$absent":
            if got is not inspect.Parameter.empty:
                return f"upstream {dotted}: expected $absent, got {json.dumps(got)}"
        elif got is inspect.Parameter.empty or not same(got, want):
            shown = "undefined" if got is inspect.Parameter.empty else json.dumps(got)
            return f"upstream {dotted}: expected {json.dumps(want)}, got {shown}"
    return None


owner = client
for part in surface["call"].split(".")[:-1]:
    owner = getattr(owner, part)
method = getattr(owner, surface["call"].split(".")[-1])
parameters = set(inspect.signature(method).parameters)


def call(body):
    """SDK parameters as keyword arguments; anything else (a field the SDK
    does not document) in `extra_body`, as a Python caller would send it."""
    known = {k: v for k, v in body.items() if k in parameters}
    extra = {k: v for k, v in body.items() if k not in parameters}
    return method(**known, **({"extra_body": extra} if extra else {}))


def received(value, streamed):
    """The upstream request the reply echoes, after the SDK parsed the reply."""
    if inventory["kind"] == "chat":
        if not streamed:
            assert value.object == "chat.completion"
            assert value.choices[0].finish_reason == "stop"
            return json.loads(value.choices[0].message.content)
        text, finished = "", 0
        for chunk in value:
            if chunk.choices:
                text += chunk.choices[0].delta.content or ""
                finished += chunk.choices[0].finish_reason == "stop"
        assert finished == 1, "one terminal chunk"
        return json.loads(text)
    if not streamed:
        assert value.object == "response" and value.status == "completed"
        return json.loads(value.output_text)
    text, completed = "", 0
    for event in value:
        assert event.type not in ("error", "response.failed"), event.type
        if event.type == "response.output_text.delta":
            text += event.delta
        completed += event.type == "response.completed"
    assert completed == 1, "one response.completed"
    return json.loads(text)


for row in inventory["rows"]:
    for index, case in enumerate(row.get("cases", [])):
        if "sdks" in case and SDK not in case["sdks"]:
            continue
        body = copy.deepcopy({**inventory["base"], **case.get("set", {})})
        for k in case.get("unset", []):
            body.pop(k, None)
        where = {"row": row["field"], "case": index, "set": case.get("set")}
        try:
            sent = received(call(body), body.get("stream") is True)
        except openai.APIStatusError as error:
            observed = {
                "status": error.status_code,
                "type": getattr(error, "type", None),
                "code": getattr(error, "code", None),
                "param": getattr(error, "param", None),
                "message": str(error)[:200],
            }
            if case["expect"] != "refused":
                failures.append({**where, "problem": "refused; the inventory says accepted", "observed": observed})
                continue
            refused += 1
            want = case["error"]
            if observed["status"] != want["status"] or observed["type"] != want["type"] or any(
                k in want and observed[k] != want[k] for k in ("code", "param")
            ):
                failures.append({**where, "problem": "refused with another error", "expected": want, "observed": observed})
            continue
        except Exception as error:  # noqa: BLE001 - reported, not hidden
            failures.append({**where, "problem": f"not an API error: {type(error).__name__}: {error}"[:300]})
            continue
        if case["expect"] != "accepted":
            failures.append({**where, "problem": "accepted; the inventory says refused", "upstream": sent})
            continue
        accepted += 1
        problem = check_upstream(sent, case.get("upstream"))
        if problem:
            failures.append({**where, "problem": problem})

json.dump({"sdk": SDK, "accepted": accepted, "refused": refused, "failures": failures}, sys.stdout)
