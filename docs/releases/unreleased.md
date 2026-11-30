# Open Model Gateway: unreleased

Notes for changes on `main` after [v0.21.0](v0.21.0.md). They become the next release's notes.

## Behaviour changes

- **Mid-conversation system messages on `/v1/messages`** (#931). A `role: "system"` message inside `messages` (Anthropic's `SystemMessageParam`) is now accepted on `/v1/messages`, `/v1/messages/count_tokens` and Message Batches lines. Claude Code 2.1.326 sends one on every request, and before this release every such request was refused with `400 messages.role`.
  - **Where it may stand.** Never first. Right after a `user` message. Last, or followed by an `assistant` message.
  - **What it may hold.** A string, or text blocks with an optional `cache_control`. Anything else is refused with 400 naming the field, including the beta parts `clear_at`, a system message's `output_config`, and the `tool_addition`/`tool_removal` blocks.
  - **Native Anthropic routes** forward it in place.
  - **OpenAI, OpenRouter and local routes** send it in place as a Chat `system` message. A cache hint on it is dropped there, like every other cache hint, and refused on Bedrock (`400 cache_control`).
  - **Bedrock** appends it to the system prompt, in order.
  - **On Anthropic routes, Chat Completions requests** with a system or developer message after the conversation started now send it in place, where they were refused before. A placement Anthropic refuses is refused before admission (400 `messages.role`).
  - **On Bedrock, Chat Completions requests** with a later system message now have it appended to the system prompt, where they were refused before.
  - **Guardrails** read it as system text, and the token estimate counts it.
  - **No migration.** [Rules](../protocol-matrix.md#mid-conversation-system-messages-931).
