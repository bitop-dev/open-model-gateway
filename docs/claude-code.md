# Claude Code through the gateway

The Messages frontend accepts Claude Code's request grammar on `POST /v1/messages`, including `?beta=true`. It uses ordinary inference-key authentication, workspace model grants, routing, admission, per-attempt reservations and settlement. It is not an unmetered proxy.

**Claude Code now works on native Anthropic routes within the documented subset (#70, deliveries 1–2).** System/cache blocks, beta values, thinking controls and signed history, images, context-management hints, deferred tools and task budgets are preserved. Thinking/signature/redacted-thinking blocks stream back without reconstruction. Structured output (`output_config.format`) and strict tools are forwarded unchanged in content (object key order is not preserved); they are generally available on the Anthropic API and need no beta header. Server tools remain refused.

**On OpenAI and OpenRouter models (#70, delivery 3)**, effort, thinking, structured output and strict tools map to the provider's own reasoning and JSON-schema controls. Reasoning text from OpenRouter and from local reasoning parsers comes back as `thinking` blocks without a signature. See [OpenAI-style routes](#openai-style-routes) and the [per-field matrix](protocol-matrix.md#claude-code-field-rules). This is protocol support, not a claim of paid real-client acceptance (#73).

## Configure models by name

1. Have an administrator configure the provider connection and deployment, publish pricing, enable `messages` in the model's supported protocols, and grant the model to your workspace/key.
2. Create a workspace inference key. This is **not** an upstream provider key or dashboard credential. Keep it in your local secret manager; never commit it.
3. Set the gateway origin (without `/v1`) and the gateway's public model names:

```sh
export ANTHROPIC_BASE_URL="https://gateway.example.com"
# Set ANTHROPIC_AUTH_TOKEN from your secret manager to the workspace inference key.
export ANTHROPIC_MODEL="company/main-model"
export ANTHROPIC_DEFAULT_SONNET_MODEL="company/main-model"
export ANTHROPIC_DEFAULT_OPUS_MODEL="company/main-model"
export ANTHROPIC_DEFAULT_HAIKU_MODEL="company/fast-model"
claude
```

Names are resolved exactly as for other gateway requests. They do not need to contain `claude` or identify an Anthropic model. Claude Code's automatic model discovery only lists ids containing `claude`, so configure other models by name rather than relying on discovery. Changing a name does not grant model access or change which provider a deployment uses.

Send one inference credential, not both Bearer and `x-api-key`. The gateway consumes it; upstream requests use the provider connection's own credential. Exactly one `anthropic-version` is required: `2023-06-01` or `2026-10-21`, which current Anthropic SDK majors (TypeScript 1.x, Python 2.x and the others) send by default. Under `2026-10-21`, `temperature`, `top_p` and `top_k` are refused with 400, as Anthropic does. Native Anthropic routes send `2023-06-01` upstream for both versions, since the accepted request means the same under either, and forward the client's beta values verbatim except for the denylist below; the gateway never adds beta features. Translated Messages routes apply the same denylist and bounds without forwarding the headers. No caller field may choose an upstream host, path or arbitrary header, and `metadata.user_id` stays a gateway client label, never upstream metadata.

## Beta headers and cache pricing

Beta names are an open list, as Anthropic's [gateway protocol](https://code.claude.com/docs/en/llm-gateway-protocol) requires. New Claude Code releases need not wait for a gateway allowlist update. `claude-code-20250219`, `extended-cache-ttl-2025-04-11`, tool-search, effort, OAuth and structured-output betas are forwarded verbatim. Body-field validation and cache-price admission still apply independently.

The gateway denies only tokens beginning with these reviewed prefixes (case-insensitive):

- `context-1m-`: unmodeled long-context premium pricing.
- `code-execution-`, `web-search-`, `web-fetch-`, `computer-use-`: unsupported hosted capabilities and additional charges.
- `files-api-`, `mcp-client-`: unsupported upstream files and remote-server capabilities.

Every comma-separated token across repeated headers is checked. Bounds remain 16 header values (1024 header-safe ASCII bytes each, space/tab allowed) and 32 nonempty tokens total. Accepted values are not rewritten. Denied tokens return 400 `invalid_request_error` beginning `Unexpected value(s)` and listing only the rejected names, matching Anthropic's wording; Claude Code can automatically retry without those betas. For example:

```text
Unexpected value(s) `context-1m-2025-08-07` for the `anthropic-beta` header. Please consult our documentation at docs.anthropic.com or try again without the header.
```

Operators may set `CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1` on clients to disable experimental capabilities instead. To request a denylist change, open a GitHub issue with the capability/pricing evidence and a mock wire/refusal contract. See the [matrix](protocol-matrix.md#claude-code-field-rules) for the complete policy.

For native cache hints, ask the administrator to publish a compatible immutable v2/v3 deployment price. Cache reads must always be explicitly priced. The 5-minute cache-write category must be priced for absent/5-minute TTL, and the 1-hour category for `ttl:1h`. Mixed requests need both write categories; the conservative monetary hold must also be finite. Missing prices, v1 single-rate prices and unknown/not-applicable required categories refuse with 400 naming `cache_control` before any reservation or upstream request. The `extended-cache-ttl-*` beta is allowed; its paired `cache_control.ttl:1h` is priced or refused by this cache gate, not the beta filter. Anthropic's usual write prices are 1.25× base input for 5 minutes and 2× for 1 hour; publish the applicable model's rates. Holds use the existing conservative full-input bound for each priced cache category plus `max_tokens`; settlement charges observed disjoint counts without double charging aggregate writes. Cache-enabled batch lines use gateway-run per-line admission rather than native Message Batches.

## OpenAI-style routes

When the model is served by OpenAI or OpenRouter, the gateway maps Claude Code's reasoning and structured-output fields to the provider's controls ([exact rules](protocol-matrix.md#reasoning-and-structured-output-on-openai-style-routes)):

| Claude Code sends | OpenAI Chat | OpenRouter | Local profiles |
|---|---|---|---|
| `output_config.effort` | `reasoning_effort` (same value) | `reasoning.effort` (same value) | Dropped |
| `thinking` | Dropped: Chat has no thinking control | `reasoning`: budget → `max_tokens`, adaptive → `enabled:true`, disabled → `enabled:false`, omitted display → `exclude:true`; an explicit effort wins over a budget | Dropped |
| `output_config.format` | Strict `json_schema` `response_format` | Same, with `provider.require_parameters:true` | 400 |
| Tool `strict` | `function.strict` | `function.strict`; `true` adds `require_parameters` | 400 |
| Reasoning text in the reply (only when thinking is enabled or adaptive and not `display:"omitted"`) | None returned by OpenAI | `thinking` blocks, no signature | `thinking` blocks, no signature |

A model that does not support the mapped control refuses it upstream with HTTP 400. For example, a non-reasoning OpenAI model refuses `reasoning_effort`; the gateway does not retry without the field. Structured-output and strict-tool schemas must also meet the provider's strict-mode rules (for OpenAI: `additionalProperties:false`, every property required, a keyword subset). A schema that Anthropic accepts can be refused there, and the client sees the gateway's generic 400 "The provider rejected the request", without the provider's reason. A model that declines a structured-output request returns `stop_reason: "refusal"` with no content; the provider's refusal text is not returned. Unsigned thinking blocks that Claude Code sends back in the history are removed on these routes, and an assistant turn that held only thinking is removed with them. If a conversation that contains them is moved to a native Anthropic route, the gateway returns 400 `thinking`, because Anthropic requires the signature; an empty signature counts as none. Start a new conversation, or clear the history, when switching to an Anthropic model.

## Current behavior and limits

- Claude Code 2.1.326 sends a mid-conversation `role: "system"` message on every request, by default with a cache hint on its text. The gateway accepts it under Anthropic's placement rules: forwarded in place, with its hint, on native Anthropic routes; sent in place on OpenAI-style and local routes, which drop the hint like every other cache hint; and appended to the system prompt on Bedrock, which refuses any cache hint (`400 cache_control`) as before ([rules](protocol-matrix.md#mid-conversation-system-messages-931)). On Bedrock, set `CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1` so the message is plain text.
- A session that changes effort or tools mid-way, or scopes a note to one turn, can send that message's beta parts: a per-message `output_config`, `clear_at`, and `tool_addition`/`tool_removal` blocks naming a declared tool. Native Anthropic routes forward each when the request's `anthropic-beta` carries its beta and the shape is the documented one. Without the beta, and on every translated route, the request is refused with 400 naming the part ([rules](protocol-matrix.md#beta-parts-of-a-mid-conversation-system-message-562)).
- Text, ordinary function tools, sampling controls and `metadata.user_id` follow the matrix. Bedrock Converse returns 400 before admission for thinking controls and history, cache controls, context management and deferred loading, and drops effort hints and task budgets. It maps `output_config.format` to Converse `outputConfig.textFormat` and `strict:true` tools to `toolSpec.strict`; a model that does not support them is refused by Bedrock (400), not by a gateway model list. Reasoning content that a Bedrock model returns on its own is decoded and withheld, since thinking cannot be requested there ([rules](protocol-matrix.md#structured-output-and-strict-tools-on-anthropic-and-bedrock-routes)). OpenAI-style and local routes drop cache hints, context management, deferred loading and task budgets, and omit foreign thinking history. Local routes also drop thinking and effort; OpenAI-style routes map them as described [below](#openai-style-routes).
- Native Anthropic accepts base64 PNG/JPEG/GIF/WebP images in messages and tool results: strict padded base64, matching format magic, at most 5 MiB decoded per image and 20 images per request. A body above 2 MiB is admitted for its images as on Chat Completions ([image input](protocol-matrix.md#image-input): a declared length, the replica's image input buffer, at most 2 MiB outside the images' base64). URL sources are refused before dispatch; neither the gateway nor the provider fetches client URLs. Translated routes carry the images in their own wire when the deployment allows `image_input`: OpenAI-style and local routes a user turn's image (a `tool_result`'s image is refused naming `tool_result.content.image`), Bedrock both. `count_tokens` with an image is Anthropic's count on Anthropic routes and refused (400) where the gateway would estimate; Claude Code then falls back to its own estimate.
- Native Anthropic preserves `tool_result.is_error` exactly, including explicit false. Translated OpenAI/OpenRouter and local Chat routes prefix failed result text with `[tool_error]` and one newline; Bedrock Converse sets `toolResult.status:"error"` and keeps the original text. AWS documents this field for Amazon Nova and Anthropic Claude 3 and 4 models. [Bedrock field reference](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_ToolResultBlock.html). False/omitted flags leave translated results unchanged. See the exact [provider rules](protocol-matrix.md#messages).
- Server tools such as web search and code execution return 400 naming `tools.type`, even on native Anthropic routes: their additional charges are not priced yet.
- Context-length errors become `400 invalid_request_error` with `prompt is too long`, enabling client compaction. Overload is `529 overloaded_error`; rate limits remain 429. Ordinary error messages are bounded to 1 KiB and never return upstream diagnostic bodies or secrets. Beta rejection messages echo only bounded client token names (at most 17 KiB of text) so Claude Code can remove their exact names; those names are not logged.
- Messages output is bounded to 16 MiB; individual upstream SSE frames remain bounded to 1 MiB. The inbound JSON body is bounded to 2 MiB, except that a body carrying images may reach `GATEWAY_MAX_BODY_BYTES_IMAGE_INPUT` (default 20 MiB) when at most 2 MiB of it lies outside the images' base64 ([body size](protocol-matrix.md#image-input)).
- `max_tokens` remains required and includes thinking; it is the output-token reservation bound. Cache writes use the separate conservative monetary hold described above. Missing usage/rates remain unknown and keep holds. Client hints never reset or bypass limits.
- `POST /v1/messages/count_tokens` works with the same key, workspace and model as `/v1/messages` (#72). Native Anthropic routes return Anthropic's own count; every other route returns a gateway estimate, marked `x-omg-token-count: estimate; method=utf8-bytes-div-4` (about four UTF-8 bytes per token, so expect it to differ from the model's tokenizer). Counting is never billed, writes no usage, and never limits a later request. Each gateway replica bounds counts per key and per provider connection per minute and runs them in a pool separate from generation (defaults: 60 per key, 600 per connection, 8 at once; `docs/operations.md`). See the [rules](protocol-matrix.md#token-counting-post-v1messagescount_tokens).
- Real Claude Code acceptance and paid-provider verification remain separate (#73); this page does not claim they have passed. The runbook and script for that paid run are in [live acceptance](live-acceptance.md#6-claude-code-certification-73): Claude Code 2.1.326 pinned, four models, a $10 cap.
