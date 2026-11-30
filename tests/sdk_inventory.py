"""Runs one SDK inventory file (docs/sdk-inventory, #562) through the official
OpenAI Python SDK against a loopback gateway in front of a recording mock
upstream. Prints one JSON report on stdout; a failure lists the row, the case
and what happened instead. Never run against a provider: both URLs must be
explicit loopback fixtures. The format and its semantics are the Node
runner's (tests/sdk-inventory.mjs); the two agree case by case.

The SDK comes from tests/requirements-openai-python.txt
(exact versions and hashes); the gateway test that runs this script
(protocols::sdk_inventory_tests) takes the interpreter from OMG_SDK_PYTHON.
"""

import base64
import copy
import importlib
import inspect
import json
import os
import sys
import typing
import urllib.parse
import urllib.request

import openai

SDK = "openai-python"
base = os.environ.get("SDK_TEST_BASE_URL", "")
upstream = os.environ.get("SDK_TEST_UPSTREAM_URL", "")
key = os.environ.get("SDK_TEST_API_KEY", "")
path = os.environ.get("SDK_INVENTORY_FILE", "")
assert base and upstream and key and path, "explicit fixture URLs, key and inventory file required"
for fixture_url in (base, upstream):
    url = urllib.parse.urlsplit(fixture_url)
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
dispatched = 0


def resolve(name):
    module, attr = name.split(":")
    return getattr(importlib.import_module(module), attr)


def literal(hint):
    """The first string literal in an annotation (Required, Optional)."""
    for arg in typing.get_args(hint) or ():
        found = literal(arg)
        if found:
            return found
    return hint if isinstance(hint, str) else None


# The SDK's documented request surface: the keys of each params TypedDict the
# inventory names (inherited keys included), and the discriminator of each
# member of each union it names. An SDK update that documents something new
# fails here until the inventory has a row for it.
fields = [row["field"] for row in inventory["rows"]]


def covers(field):
    return any(f == field or any(f.startswith(field + s) for s in ".[ ") for f in fields)


required = []
for prefix, names in surface.get("typeddicts", {}).items():
    for name in names if isinstance(names, list) else [names]:
        for member in resolve(name).__annotations__:
            required.append((f"{prefix}.{member}" if prefix else member, name))
for field, spec in surface.get("unions", {}).items():
    name, by = (spec, "type") if isinstance(spec, str) else (spec["union"], spec.get("by", "type"))
    for member in typing.get_args(resolve(name)):
        value = literal(typing.get_type_hints(member, include_extras=True).get(by))
        assert value, f"{member}: no {by} literal"
        required.append((f"{field}[{value}]", member.__name__))
for field, name in required:
    if not covers(field):
        failures.append({"row": field, "problem": f"{SDK} documents `{field}` ({name}); the inventory has no row for it"})

MISSING = inspect.Parameter.empty


def at(value, dotted):
    for part in dotted.split("."):
        if isinstance(value, list):
            if not (part.isdigit() and int(part) < len(value)):
                return MISSING
            value = value[int(part)]
        elif isinstance(value, dict):
            if part not in value:
                return MISSING
            value = value[part]
        else:
            return MISSING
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


def compare(label, actual, expected):
    """`expected`: dotted paths into `actual` and the value each must have;
    "$absent" means the key is not there, "$present" that it is,
    {"$not": value} any value but that one, and {"$prefix": text} a string
    that starts with that text."""
    for dotted, want in (expected or {}).items():
        got = at(actual, dotted)
        missing = got is MISSING
        if want == "$absent":
            ok = missing
        elif want == "$present":
            ok = not missing
        elif isinstance(want, dict) and list(want) == ["$not"]:
            ok = not missing and not same(got, want["$not"])
        elif isinstance(want, dict) and list(want) == ["$prefix"]:
            ok = isinstance(got, str) and got.startswith(want["$prefix"])
        else:
            ok = not missing and same(got, want)
        if not ok:
            shown = "undefined" if missing else json.dumps(got)
            return f"{label} {dotted}: expected {json.dumps(want)}, got {shown}"
    return None


def received():
    """What the mock upstream has received: how many requests, and the last body."""
    with urllib.request.urlopen(f"{upstream}/__inventory/received") as reply:
        assert reply.status == 200
        return json.load(reply)


def method_of(call):
    owner = client
    for part in call.split(".")[:-1]:
        owner = getattr(owner, part)
    return getattr(owner, call.split(".")[-1])


# `fixtures`: requests made once, before the cases, whose results the cases
# name ("$file" stands for the created object's `take` field). An argument
# {"$upload": {"name", "text" | "base64"}} is a file of that name and content.
bound = {}


def substitute(value):
    if isinstance(value, dict):
        if "$upload" in value:
            upload = value["$upload"]
            data = base64.b64decode(upload["base64"]) if "base64" in upload else upload["text"].encode("utf-8")
            return (upload["name"], data)
        return {k: substitute(v) for k, v in value.items()}
    if isinstance(value, list):
        return [substitute(v) for v in value]
    return bound.get(value, value) if isinstance(value, str) else value


# What the fixtures send the upstream (creating a video, for one) is counted
# apart from the cases.
def fixture_count():
    return received()["count"]


before_fixtures = fixture_count()
for fixture in inventory.get("fixtures", []):
    made = method_of(fixture["call"])(**substitute(fixture["args"]))
    bound[fixture["bind"]] = getattr(made, fixture["take"])
    assert bound[fixture["bind"]], f"fixture {fixture['bind']}: no {fixture['take']}"

fixture_requests = fixture_count() - before_fixtures
method = method_of(surface["call"])
parameters = set(inspect.signature(method).parameters)
reads = inventory["endpoints"][0].startswith("GET ")


def call(body):
    """Path parameters and SDK parameters as keyword arguments; anything else
    (a field the SDK does not document) in `extra_body`, or `extra_query` for a
    GET, as a Python caller would send it."""
    known = {k: v for k, v in body.items() if k in parameters}
    extra = {k: v for k, v in body.items() if k not in parameters}
    if extra:
        known["extra_query" if reads else "extra_body"] = extra
    return method(**known)


def as_json(value):
    return value.to_dict() if hasattr(value, "to_dict") else value


def result(value, streamed):
    """The SDK's parsed result as JSON, after reading a stream to its end."""
    kind = inventory["kind"]
    if kind == "chat" and streamed:
        finished = sum(1 for chunk in value if chunk.choices and chunk.choices[0].finish_reason == "stop")
        assert finished == 1, "one terminal chunk"
        return {"stream": "ended"}
    if kind == "responses" and streamed:
        completed = 0
        for event in value:
            assert event.type not in ("error", "response.failed"), event.type
            completed += event.type == "response.completed"
        assert completed == 1, "one response.completed"
        return {"stream": "ended"}
    if kind == "page":
        return {"data": [as_json(item) for item in value.data], "has_more": getattr(value, "has_more", None)}
    if kind == "content":
        return {"text": value.text}
    if kind == "bytes":
        return {"length": len(value.content), "content_type": value.response.headers.get("content-type")}
    # A plain-text answer (a transcription as `text`) is {text}.
    return {"text": value} if isinstance(value, str) else as_json(value)


for row in inventory["rows"]:
    for index, case in enumerate(row.get("cases", [])):
        body = substitute(copy.deepcopy({**inventory["base"], **case.get("set", {})}))
        where = {"row": row["field"], "case": index, "set": case.get("set")}
        before = received()["count"]
        error = value = None
        try:
            value = result(call(body), body.get("stream") is True)
        except Exception as failure:  # noqa: BLE001 - classified below, never hidden
            error = failure
        after = received()
        reached = after["count"] - before
        expected_reach = 1 if case.get("upstream") else 0
        if reached != expected_reach:
            failures.append({**where, "problem": f"{reached} upstream requests; the inventory says {expected_reach}"})
        dispatched += reached
        if error is not None:
            if not isinstance(error, openai.APIStatusError):
                failures.append({**where, "problem": f"not an API error: {type(error).__name__}: {error}"[:300]})
                continue
            observed = {
                "status": error.status_code,
                "type": getattr(error, "type", None),
                "code": getattr(error, "code", None),
                "param": getattr(error, "param", None),
                # The API body's own message, not the SDK's rendering of it.
                "message": error.body.get("message") if isinstance(error.body, dict) else None,
            }
            if case["expect"] != "refused":
                failures.append({**where, "problem": "refused; the inventory says accepted", "observed": observed})
                continue
            refused += 1
            want = case["error"]
            # A refusal's `message` is compared only where the inventory states one.
            if any(observed[k] != want[k] for k in ("status", "type", "code", "param")) or (
                "message" in want and observed["message"] != want["message"]
            ):
                failures.append({**where, "problem": "refused with another error", "expected": want, "observed": observed})
            continue
        if case["expect"] != "accepted":
            failures.append({**where, "problem": "accepted; the inventory says refused", "response": value})
            continue
        accepted += 1
        problem = (case.get("upstream") and compare("upstream", after["last"], substitute(case["upstream"]))) or compare(
            "response", value, substitute(case.get("response"))
        )
        if problem:
            failures.append({**where, "problem": problem})

json.dump(
    {
        "sdk": SDK,
        "accepted": accepted,
        "refused": refused,
        "dispatched": dispatched,
        "fixtures": fixture_requests,
        "failures": failures,
    },
    sys.stdout,
)
