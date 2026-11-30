# SDK conformance inventory (#562)

What each public `/v1` endpoint does with every request field the official client SDKs document, and the test that proves it. The inventory is machine-readable and executable: the rows of an endpoint are sent through the SDKs themselves by the gateway's tests, so a regression in the gateway, or a field a new SDK release documents, fails CI.

| File | What it holds |
| --- | --- |
| `endpoints.json` | Every method and route under `/v1/` in `apps/gateway/src/route_policy.rs`, mapped to the inventory file that covers it, or `"pending"` while #562 is in progress. |
| `chat-completions.json` | `POST /v1/chat/completions`: OpenAI Node SDK 7.63.0 and OpenAI Python SDK 3.51.0. |
| `responses.json` | `POST /v1/responses`: the same SDKs. |

## The checks

`apps/gateway/src/protocols/sdk_inventory_tests.rs`:

- **Every `/v1` route has an entry** (`every_v1_route_has_an_inventory_entry`). A route added to `route_policy.rs` fails until it is in `endpoints.json`; an entry for a route that does not exist fails too.
- **Every row is proven or not applicable** (`every_inventory_row_is_proven_or_not_applicable`). A row names a test that exists, has executable cases or a `proof`, and each case states its outcome.
- **The rows hold through the SDKs** (`openai_sdks_chat_completions`, `openai_sdks_responses`, against PostgreSQL). A priced gateway runs with an `openai` connection in front of a mock upstream that answers every request with the JSON it received, as the reply's text. Each SDK runner sends each case:
  - Node: `tests/sdk-inventory.mjs`;
  - Python: `tests/sdk_inventory.py`, when `OMG_SDK_PYTHON` names an interpreter that has the SDK.

  The runner reads the reply through the SDK's own parsing, and checks the outcome:
  - an accepted case must succeed, streamed or not, and the upstream body must match `upstream`, which every accepted case states;
  - a refused case must fail with the stated `error`: its status, `type`, `code` and `param` are compared (not the human-readable message).

  The test also checks that the upstream was called once per accepted case and never for a refused one.
- **The SDK's surface is complete.** Before sending anything, each runner reads the request fields its SDK documents from the installed SDK:
  - Node: the type declarations;
  - Python: the `TypedDict`s.

  It fails when the SDK documents a field, or a member of a union such as an input item or tool type, that has no row. An SDK update therefore cannot add an unreviewed field.

The Python SDK is installed by CI's read-only `sdk-compat-python` job from `tests/requirements-openai-python.txt`, by exact versions and hashes, as binary wheels. Locally, `OMG_SDK_PYTHON` is a CPython 3.11, 3.12 or 3.14 (the versions whose wheels the file lists) with those packages installed. Without it, the Node half runs alone and the test says so; on the Spark test platform it is not set, so only the Node half runs there.

## The format

```json
{
  "endpoints": ["POST /v1/chat/completions"],
  "kind": "chat",
  "test": "apps/gateway/src/protocols/sdk_inventory_tests.rs::openai_sdks_chat_completions",
  "route": "what the cases run against",
  "surfaces": { "openai-node": { … }, "openai-python": { … } },
  "base": { "model": "company/smart", "messages": [{ "role": "user", "content": "hello" }] },
  "rows": [ … ]
}
```

**File-level fields:**
- `kind` tells the runner how to read the reply: `chat` or `responses`.
- `test` is the default proof of every row.
- `surfaces` names, per SDK:
  - the package version, which must equal the installed one;
  - the call, such as `chat.completions.create`;
  - the request types whose fields must all have rows: `interfaces` (Node, from `declarations`) or `typeddicts` (Python, `module:Name`), each keyed by the field prefix its members get. For example, `messages[user]` makes the user message's `name` the row `messages[user].name`.
  - `unions`, keyed by field: one row `field[value]` per member of the union, told apart by its `type` (a union type's name) or by another field (`{"union": "…", "by": "role"}`, as Chat messages are).

**A row** is one field of one endpoint. `field` is the field's path:
- `temperature`;
- `stream_options.include_usage`;
- a member of a union by its `type` or role, such as `messages[assistant].tool_calls` or `input[function_call].call_id`.

A row is one of three kinds:
- **Executable:** `"cases": [...]`, each case one request.
- **Proven elsewhere:** `"test": "<repo path>.rs::<test function>"` (a Rust test the check finds by `fn name(`) and a `"proof"` sentence saying what that test shows.
- **Not applicable:** `"not_applicable": "<reason>"`, with no cases and no test.

A field in parentheses, such as `(required only)` or `(unknown field)`, is not an SDK field: it probes the base request or a field no SDK documents.

**A case** is the `base` request with the case's `set` fields replaced (top-level keys), and one of two outcomes:
- `"expect": "accepted"`, with `upstream`: dotted paths into the body the provider received and the value each must have. `"$absent"` means the key is not sent.
- `"expect": "refused"`, with `error`: `{status, type, code, param}`, the documented OpenAI error shape the SDK raises. This gateway's refusals name no `param` (null).

**Accepted options that are not run.** A documented option the gateway does not run may be accepted when it is null or the documented default, because either means the same as leaving it out (`apps/gateway/src/protocols/omitted.rs`). Such an option is never forwarded, and any other value is refused. The cases for each option show both.

## Adding an endpoint or a row

1. Add or edit the endpoint's file in this directory and point its `endpoints.json` entry at it. Another SDK, such as the Anthropic SDK for `/v1/messages`, is another `surfaces` entry with its own runner; the row format does not change.
2. For each field the SDK documents, add a row:
   - an accepted case with what the upstream must receive, and a refused case for each value outside what the gateway takes;
   - for a nullable field, a null case;
   - for a field with a default, a case at the default.
3. A new `kind` of reply (Messages, for example) is one more branch in three places: the mock upstream's `echo` in `sdk_inventory_tests.rs` and `received` in each runner.
4. Run `cargo test -p open-model-gateway --lib --all-features protocols::sdk_inventory_tests`, with `DATABASE_URL` and, for the Python half, `OMG_SDK_PYTHON`. A failure lists the row, the case and what happened instead.
5. Update `docs/protocol-matrix.md` when the change alters what an endpoint accepts.
