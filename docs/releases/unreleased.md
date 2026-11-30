# Open Model Gateway: unreleased

Notes for changes on `main` after [v0.21.0](v0.21.0.md). They become the next release's notes.

## Behaviour changes

- **Anthropic SDK conformance on `/v1/messages` and `/v1/messages/count_tokens`** (#562). The SDK conformance inventory now covers both routes through the Anthropic TypeScript SDK 1.13.0 and the Anthropic Python SDK 2.13.0 ([docs/sdk-inventory](../sdk-inventory/README.md)), with rows for Claude Code 2.1.326's two recorded requests.
  - **Taken as their omission, never forwarded:** the documented nullable options `cache_control`, `container`, `diagnostics`, `inference_geo` and `speed` as `null`; `service_tier: "auto"` and `speed: "standard"`; `tool_choice.disable_parallel_tool_use: false`; and, inside blocks, `cache_control: null`, a text block's `citations: null`, an image's `transformations: null`, `toolset_name: null`, a tool's `type: null` and `eager_input_streaming: null`, `thinking.display: null`; and `output_config.effort`/`.format` as `null`, removed before any adapter reads them (an `output_config` left empty is not sent). Each was refused before. A native Anthropic route receives a content block or tool as sent, its `null` included. Any other value of these fields is still refused with 400 naming it, and `tool_choice: {"type":"none"}` takes no `disable_parallel_tool_use`.
  - **Refused by name:** the `anthropic-workspace-id` and `anthropic-user-profile-id` headers (the SDKs' `workspace_id` and `user_profile_id`), on every route, where they were ignored before: the workspace is the key's and the upstream credential the route's. On `/v1/messages`, a `metadata.user_id` over 256 characters now names the field instead of a generic 400 (a Message Batches line reports it as `invalid_body`, as every refused line).
- **Mid-conversation system messages on `/v1/messages`** (#931). A `role: "system"` message inside `messages` (Anthropic's `SystemMessageParam`) is now accepted on `/v1/messages`, `/v1/messages/count_tokens` and Message Batches lines. Claude Code 2.1.326 sends one on every request, and before this release every such request was refused with `400 messages.role`.
  - **Where it may stand.** Never first. Right after a `user` message. Last, or followed by an `assistant` message.
  - **What it may hold.** A string, or text blocks with an optional `cache_control`. Anything else is refused with 400 naming the field. Its beta parts follow their own rules (next item).
  - **Native Anthropic routes** forward it in place.
  - **OpenAI, OpenRouter and local routes** send it in place as a Chat `system` message. A cache hint on it is dropped there, like every other cache hint, and refused on Bedrock (`400 cache_control`).
  - **Bedrock** appends it to the system prompt, in order.
  - **On Anthropic routes, Chat Completions requests** with a system or developer message after the conversation started now send it in place, where they were refused before. A placement Anthropic refuses is refused before admission (400 `messages.role`).
  - **On Bedrock, Chat Completions requests** with a later system message now have it appended to the system prompt, where they were refused before.
  - **Guardrails** read it as system text, and the token estimate counts it.
  - **No migration.** [Rules](../protocol-matrix.md#mid-conversation-system-messages-931).

- **The beta parts of a mid-conversation system message on native Anthropic routes** (#562). A per-message effort (`content: []` with `output_config: {"effort": …}`), a turn-scoped message (`clear_at` `never` or `next_user_message`) and tool changes by reference (`tool_addition`/`tool_removal` naming a tool declared in `tools`) are now forwarded on `/v1/messages` and `/v1/messages/count_tokens` to a native Anthropic route when the request's `anthropic-beta` carries the part's beta (`mid-conversation-output-config-2026-07-01`, `mid-conversation-system-clear-at-2026-08-21`, `mid-conversation-tool-changes-2026-07-01`). Before, each was refused on every route. Without its beta, on a translated route and on Message Batches lines, each is still refused with 400 naming it (a batch line as `invalid_body`). The by-value `tool_definition` and MCP references stay refused. A per-message effort may stand anywhere, first included; a system message removing a tool stands right before an assistant turn or last. [Rules](../protocol-matrix.md#beta-parts-of-a-mid-conversation-system-message-562). No migration.

## Batch scheduling: server metrics behind an auth proxy (#58)

The server load signal of a route's batch scheduling can now read a `/metrics` that needs a credential: a bearer token, or a basic username and password ([batches](../batches.md#server-load-signal)).

- **References only.** Each secret is an `env:` reference on the provider allowlist (`GATEWAY_SECRET_ENV_ALLOWLIST`), resolved the same way as a local provider connection's credential. The management API and the route page never return it.
- **Where it goes.** The credential is sent only to the route's approved metrics URL: no redirects, proxies or retries, and the approval's scheme rule (plain HTTP only to an approved private address).
- **Failures.** A 401 or 403, or a reference that cannot be resolved, pauses the route as `metrics_unavailable`, with the error `unauthorized` or `credential_unavailable`.
- **Editing.** On the route page you set, replace or remove the credential; the stored one is kept while the URL is unchanged.
- **Migration 0107** adds `metrics_auth`, `metrics_username` and `metrics_secret_ref` to `deployment_batch_scheduling`. The runtime grants add `UPDATE` on the three columns: run `grants apply` and `grants verify` after `migrate`, before the new binary starts. Existing rows have no credential and behave as before.
