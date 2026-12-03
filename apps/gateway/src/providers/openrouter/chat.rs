//! OpenRouter's Chat Completions wire: its Messages controls, and the
//! decoding of a complete answer and of a stream. OpenRouter-only members
//! are type-checked and removed here, so the shared OpenAI decoder still
//! refuses every other unknown content field.
use super::*;

/// Remove OpenRouter-only choice fields after type-checking them, so the
/// shared OpenAI decoder still rejects every other unknown content field.
/// Returns the nonempty `reasoning` text (the decoder allows one choice).
fn normalize_choices(value: &mut Value) -> Result<Option<String>> {
    let mut reasoning = None;
    let Some(choices) = value.get_mut("choices").and_then(Value::as_array_mut) else {
        return Ok(reasoning);
    };
    for choice in choices {
        let Some(choice) = choice.as_object_mut() else {
            return Err(InferenceError::InvalidUpstream);
        };
        if let Some(native) = choice.remove("native_finish_reason")
            && !(native.is_null() || native.is_string())
        {
            return Err(InferenceError::InvalidUpstream);
        }
        for key in ["message", "delta"] {
            if let Some(message) = choice.get_mut(key).and_then(Value::as_object_mut) {
                match message.remove("reasoning") {
                    Some(Value::String(text)) if !text.is_empty() => reasoning = Some(text),
                    Some(text) if !(text.is_null() || text.is_string()) => {
                        return Err(InferenceError::InvalidUpstream);
                    }
                    _ => {}
                }
                if let Some(details) = message.remove("reasoning_details")
                    && !(details.is_null() || details.is_array())
                {
                    return Err(InferenceError::InvalidUpstream);
                }
            }
        }
    }
    Ok(reasoning)
}

/// OpenRouter's controls for Messages fields. `reasoning` takes an effort or
/// a token budget, never both: an explicit effort wins over a thinking budget,
/// and thinking turned off (`disabled` or `between_tools`) turns reasoning
/// off whatever the effort. Thinking
/// `display:"omitted"` asks OpenRouter not to return the text. Structured
/// output sets `require_parameters` (see `require_parameters`).
pub(super) fn messages_controls(body: &mut Value, request: &ChatRequest) {
    let Some(options) = &request.messages_options else {
        return;
    };
    let config = options.output_config.as_ref();
    let mut reasoning = serde_json::Map::new();
    if let Some(thinking) = &options.thinking
        && crate::inference::types::thinking_off(thinking)
    {
        reasoning.insert("enabled".into(), json!(false));
    } else {
        if let Some(effort) = config.and_then(|c| c.get("effort")) {
            reasoning.insert("effort".into(), effort.clone());
        } else if let Some(thinking) = &options.thinking {
            match thinking.get("budget_tokens") {
                Some(budget) => reasoning.insert("max_tokens".into(), budget.clone()),
                None => reasoning.insert("enabled".into(), json!(true)),
            };
        }
        if options
            .thinking
            .as_ref()
            .is_some_and(|t| t["display"] == "omitted")
        {
            reasoning.insert("exclude".into(), json!(true));
        }
    }
    if !reasoning.is_empty() {
        body["reasoning"] = Value::Object(reasoning);
    }
    if let Some(format) = config.and_then(|c| c.get("format")) {
        body["response_format"] = openai::json_schema_format(&format["schema"]);
        body["provider"]["require_parameters"] = json!(true);
    }
}

/// OpenRouter may route to a provider that silently ignores a parameter it
/// does not support. A strict tool (from any client protocol) or structured
/// output constrains what the model may return, so it sets
/// `provider.require_parameters`: OpenRouter then routes only to providers
/// that support every sent parameter, or fails the request.
pub(super) fn require_parameters(body: &mut Value, request: &ChatRequest) {
    if request.tools.iter().any(|t| t.strict == Some(true)) {
        body["provider"]["require_parameters"] = json!(true);
    }
}

pub(super) fn decode_chat(bytes: &[u8], messages: bool) -> Result<ChatResponse> {
    let mut value = object(bytes)?;
    let cost = provider_cost(bytes);
    embedded_error(
        &value,
        &["choices"],
        &["usage"],
        &cost,
        |code| error_status(&value, messages, code),
        || {
            value["usage"]
                .is_object()
                .then(|| openai::usage(&value["usage"]))
        },
    )?;
    let cost = cost?;
    let reasoning = normalize_choices(&mut value)?;
    let mut response = openai::decode_complete_protocol(&value, None, messages)?;
    response.usage.provider_cost_microusd = cost;
    // Only Messages clients receive the trace.
    response.reasoning = reasoning.filter(|_| messages);
    Ok(response)
}

enum NormalizedFrame {
    Done,
    Value {
        value: Value,
        cost: Option<i64>,
        reasoning: Option<String>,
    },
}

/// Normalize one SSE data frame. `finish` is the first finish reason seen.
/// Parses the JSON frame once with duplicate-key rejection (`object`),
/// extracts exact `usage.cost` only when `usage` is present, and returns the
/// normalized value for `StreamState::decode_value` without re-serializing.
fn normalize_frame(
    data: &[u8],
    finish: &mut Option<String>,
    messages: bool,
) -> Result<NormalizedFrame> {
    if data == b"[DONE]" {
        return Ok(NormalizedFrame::Done);
    }
    let mut value = object(data)?;
    stream_embedded_error(&value, messages)?;
    let cost = if value["usage"].is_null() {
        None
    } else {
        provider_cost(data)?
    };
    let reasoning = normalize_choices(&mut value)?;
    // For Messages, a frame carrying reasoning is content, never the
    // accounting repeat; other clients never receive reasoning.
    if let Some(previous) = finish.as_deref()
        && (reasoning.is_none() || !messages)
        && !value["usage"].is_null()
        && let Some([choice]) = value["choices"].as_array().map(Vec::as_slice)
    {
        let delta = &choice["delta"];
        let accounting = delta.as_object().is_some_and(|d| {
            d.iter().all(|(k, v)| match k.as_str() {
                "content" | "tool_calls" => empty(v),
                "role" => v.is_null() || v == "assistant",
                _ => false,
            })
        }) && (choice["finish_reason"].is_null()
            || choice["finish_reason"].as_str() == Some(previous))
            && choice["index"].as_u64() == Some(0);
        if accounting {
            value["choices"] = json!([]);
        }
    }
    if finish.is_none()
        && let Some(reason) = value["choices"][0]["finish_reason"].as_str()
    {
        *finish = Some(reason.to_owned());
    }
    Ok(NormalizedFrame::Value {
        value,
        cost,
        reasoning,
    })
}

pub(super) fn decode_chat_stream(response: reqwest::Response, messages: bool) -> EventStream {
    Box::pin(async_stream::try_stream! {
        let mut chunks = response.bytes_stream();
        let mut decoder = super::super::framing::SseDecoder::new();
        let mut state = openai::StreamState::new(None, messages);
        let mut finish = None;
        while let Some(chunk) = chunks.next().await {
            let chunk = chunk.map_err(transport)?;
            let mut rest = chunk.as_ref();
            while let Some(data) = decoder.next_frame(&mut rest)? {
                let (events, cost, reasoning) = match normalize_frame(&data, &mut finish, messages)? {
                    NormalizedFrame::Done => (state.decode_done()?, None, None),
                    NormalizedFrame::Value { value, cost, reasoning } => {
                        // The frame is validated before its reasoning is released.
                        (state.decode_value(&value)?, cost, reasoning)
                    }
                };
                if let Some(reasoning) = reasoning.filter(|_| messages) {
                    yield ChatEvent::Reasoning(reasoning);
                }
                for event in events {
                    let event = match event {
                        ChatEvent::Usage(mut usage) => {
                            usage.provider_cost_microusd = cost;
                            ChatEvent::Usage(usage)
                        }
                        other => other,
                    };
                    let done = matches!(event, ChatEvent::Done);
                    yield event;
                    if done { return; }
                }
            }
        }
        // Only [DONE] proves completion.
        Err(super::super::framing::TRANSPORT)?;
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_frame_rejects_duplicate_keys_and_decodes_single_pass() {
        let mut finish = None;
        let dup = br#"{"choices":[{"index":0,"delta":{"content":"a"}}],"choices":[]}"#;
        assert_eq!(
            normalize_frame(dup, &mut finish, false).err(),
            Some(InferenceError::InvalidUpstream)
        );
        let token = br#"{"choices":[{"index":0,"delta":{"content":"hi"},"finish_reason":null}]}"#;
        let NormalizedFrame::Value {
            value,
            cost,
            reasoning,
        } = normalize_frame(token, &mut finish, false).unwrap()
        else {
            panic!("expected value frame");
        };
        assert_eq!(cost, None);
        assert_eq!(reasoning, None);
        let mut state = openai::StreamState::new(None, false);
        let events = state.decode_value(&value).unwrap();
        assert!(matches!(
            events.as_slice(),
            [ChatEvent::Delta { text: Some(t), .. }] if t == "hi"
        ));
    }
}
