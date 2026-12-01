# SDK conformance inventory (#562)

What each public `/v1` endpoint does with every request field the official client SDKs document, and the test that proves it. The inventory is machine-readable and executable: the rows of an endpoint are sent through the SDKs themselves by the gateway's tests, so a regression in the gateway, or a field a new SDK release documents, fails CI.

| File | What it holds |
| --- | --- |
| `endpoints.json` | Every method and route under `/v1/` in `apps/gateway/src/route_policy.rs`, mapped to the inventory file that covers it, or `"pending"` while #562 is in progress. |
| `chat-completions.json` | `POST /v1/chat/completions`: OpenAI Node SDK 7.63.0 and OpenAI Python SDK 3.51.0. |
| `responses.json` | `POST /v1/responses`: the same SDKs. |
| `embeddings.json` | `POST /v1/embeddings`: the same SDKs. |
| `models-list.json` | `GET /v1/models`: the same SDKs. |
| `files-create.json`, `files-list.json`, `files-retrieve.json`, `files-content.json`, `files-delete.json` | The Files API: the same SDKs. |
| `batches-create.json`, `batches-list.json`, `batches-retrieve.json`, `batches-cancel.json` | The Batch API (gateway-run batches): the same SDKs. |
| `images-generations.json`, `images-edits.json` | Images: the same SDKs. |
| `audio-speech.json`, `audio-transcriptions.json` | Audio: the same SDKs. |
| `videos-create.json`, `videos-list.json`, `videos-retrieve.json`, `videos-content.json`, `videos-delete.json` | Videos, on a server of the OpenAI video contract: the same SDKs. |
| `realtime-client-secrets.json`, `realtime-calls.json` | Realtime's refused routes: the same SDKs. `realtime.json` (the WebSocket session) is proven by the realtime contract tests. |
| `rerank.json`, `systemone.json` | Not applicable: no SDK in scope has these calls. |
| `messages.json` | `POST /v1/messages`: Anthropic TypeScript SDK 1.13.0 and Anthropic Python SDK 2.13.0 (the `messages` namespace), and Claude Code 2.1.326's two recorded request shapes. |
| `messages-count-tokens.json` | `POST /v1/messages/count_tokens`: the same Anthropic SDKs. |

The Anthropic files cover the SDKs' `messages` namespace; of the `beta` namespace's fields, they cover only those Claude Code 2.1.326 sends.

## The checks

`apps/gateway/src/protocols/sdk_inventory_tests.rs`:

- **Every `/v1` route has an entry** (`every_v1_route_has_an_inventory_entry`). A route added to `route_policy.rs` fails until it is in `endpoints.json`; an entry for a route that does not exist fails too.
- **Every row is proven or not applicable** (`every_inventory_row_is_proven_or_not_applicable`). A row names a test that exists, has executable cases or a `proof`, and each case states its outcome.
- **The rows hold through the SDKs** (`openai_sdks_chat_completions`, `openai_sdks_responses`, `openai_sdks_embeddings`, `openai_sdks_models`, `openai_sdks_files`, `openai_sdks_batches`, `openai_sdks_images`, `openai_sdks_audio`, `openai_sdks_videos`, `openai_sdks_realtime`, `anthropic_sdks_messages`, `anthropic_sdks_count_tokens`, against PostgreSQL). A priced gateway runs with an `openai` connection, an `openai_compatible` one for video (an `anthropic` one, on a price with cache rates, for the Anthropic-shaped files: `kind` `messages` or `count_tokens`) and the Files API on an in-memory store, in front of a mock upstream. The mock answers like an OpenAI server and records each body it is sent, which the runner reads back after each case (`/__inventory/received`). Each SDK runner sends each case:
  - Node: `tests/sdk-inventory.mjs` (OpenAI), `tests/sdk-inventory-anthropic.mjs` (Anthropic);
  - Python: `tests/sdk_inventory.py` (OpenAI), `tests/sdk_inventory_anthropic.py` (Anthropic), when `OMG_SDK_PYTHON` names an interpreter that has the SDK.

  The runner reads the reply through the SDK's own parsing, and checks the outcome:
  - an accepted case must succeed, streamed or not. The provider must have received `upstream`, or, for a route that reaches no provider (files, models, creating a batch), the SDK must have returned `response`. Every accepted case states one or both;
  - a refused case must fail with the stated `error`: for OpenAI, its status, `type`, `code` and `param` are compared, and the API's own `message` where the case states one; for Anthropic, its status, `error.type` and message (the gateway's Messages refusals are fixed strings that name the refused field).

  Each case reaches the provider exactly once when it states `upstream`, and never otherwise; the runner and the test both count.
- **The SDK's surface is complete.** Before sending anything, each runner reads the request fields its SDK documents from the installed SDK:
  - Node: the type declarations;
  - Python: the `TypedDict`s.

  It fails when the SDK documents a field, or a member of a union such as an input item or tool type, that has no row. An SDK update therefore cannot add an unreviewed field.

The Python SDKs are installed by CI's read-only `sdk-compat-python` job from `tests/requirements-openai-python.txt` and `tests/requirements-anthropic-python.txt` (into one environment: the packages both list are the same versions), by exact versions and hashes, as binary wheels. Locally, `OMG_SDK_PYTHON` is a CPython 3.11, 3.12 or 3.14 (the versions whose wheels the file lists) with those packages installed. Without it, the Node half runs alone and the test says so; on the Spark test platform it is not set, so only the Node half runs there.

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
- `kind` tells the runner how to read the reply: `chat` or `responses` (streams read to their end), `page` (a list: its `data` and `has_more`), `content` (a file's bytes, as `text`), `bytes` (binary audio: its `length` and `content_type`), `object` (any other JSON object), `messages` (an Anthropic message; streams read to `message_stop`) and `count_tokens` (Anthropic's count), or `none` for a file whose rows are all not applicable (no `surfaces`, run by no test). Extras the SDK does not document go in the body, or in the query string for a `GET` endpoint.
- `fixtures` (optional): requests made once before the cases, whose results the cases name. `{"bind": "$file", "call": "files.create", "args": {…}, "take": "id"}` makes `"$file"` in a case, or in another fixture, stand for the created object's `id`. An argument `{"$upload": {"name": "…", "text": "…"}}` (or `"base64"` for binary content) is a file of that name and content, in cases as in fixtures.
- `test` is the default proof of every row.
- `surfaces` names, per SDK:
  - the package version, which must equal the installed one;
  - the call, such as `chat.completions.create`, and `path`, the request fields the call takes as path parameters, in order (Node passes them positionally, Python by name), such as `["file_id"]`; with `"rest": true` a Node call takes the remaining fields as its query after the path (`videos.downloadContent(id, {variant})`);
  - the request types whose fields must all have rows: `interfaces` (Node, from `declarations`; an interface's `extends` are included) or `typeddicts` (Python, `module:Name`), each keyed by the field prefix its members get. For example, `messages[user]` makes the user message's `name` the row `messages[user].name`.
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
- `"expect": "accepted"`, with `upstream` (dotted paths into the request the provider received) and/or `response` (dotted paths into what the SDK returned), each with the value it must have. `"$absent"` means the key is not there, `"$present"` that it is, `{"$not": value}` any value but that one, `{"$prefix": text}` a string that starts with that text, and a fixture's name stands for its value.
  - The recorded request is its JSON body; for a multipart form, `{"$form": {name: text, or {"filename", "bytes"} for a file part}}` (a repeated name, such as `image[]`, is a list); for any other body, `{"$bytes": length}`. Beside it are `$method` and `$path` (path and query).
- `"expect": "refused"`, with `error`: `{status, type, code, param}`, the documented OpenAI error shape the SDK raises, and optionally `message`, the API's exact message, for a refusal that names what it refused; for an Anthropic-shaped file, `{status, type, message}`, Anthropic's error type and the gateway's message (the grammar's refusals name the field; an ill-typed value, such as a `null` where a string is required, gets the generic 400). Generation refusals name no `param` (null); the Files API's do.

**Accepted options that are not run.** A documented option the gateway does not run may be accepted when it is null or the documented default, because either means the same as leaving it out (`apps/gateway/src/protocols/omitted.rs`; for Messages, `protocols/messages/request/omitted.rs`, which refuses any other value by name). Such an option is never forwarded, and any other value is refused. The cases for each option show both. A top-level option is never forwarded, so its `null` case's `$absent` shows what the upstream received, not that the SDK sent the `null`; the Node SDK sends it as given. A nullable field of a Messages content block or tool, such as a text block's `citations: null`, is part of the block a native Anthropic route receives as sent; a null `output_config.effort` or `.format` is removed before any adapter reads it.

**Claude Code** is not an SDK CI can run: its rows name `protocols/claude_code_shape_tests.rs`, which sends its recorded request shapes as they are.

**The Anthropic `beta` namespace** (`client.beta.messages`) documents further fields for the same routes; the inventory covers the `messages` namespace, and Claude Code's rows cover the beta fields it sends.

## Adding an endpoint or a row

1. Add or edit the endpoint's file in this directory and point its `endpoints.json` entry at it. Another SDK, such as the Anthropic SDK for `/v1/messages`, is another `surfaces` entry with its own runner; the row format does not change.
2. For each field the SDK documents, add a row:
   - an accepted case with what the upstream must receive, and a refused case for each value outside what the gateway takes;
   - for a nullable field, a null case;
   - for a field with a default, a case at the default.
3. A new `kind` of reply (Messages, for example) is one more branch in three places: the mock upstream's `answer` in `sdk_inventory_tests/upstream_tests.rs` and `result` in each runner. A new group of files is one more `#[dbtest::test]` there, and one more name in CI's `sdk-compat-python` step.
4. Run `cargo test -p open-model-gateway --lib --all-features protocols::sdk_inventory_tests`, with `DATABASE_URL` and, for the Python half, `OMG_SDK_PYTHON`. A failure lists the row, the case and what happened instead.
5. Update `docs/protocol-matrix.md` when the change alters what an endpoint accepts.
