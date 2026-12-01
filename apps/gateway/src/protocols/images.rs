//! `POST /v1/images/generations` (OpenAI-compatible subset):
//! `{model, prompt, n?, size?, quality?, response_format?:"b64_json", seed?}` →
//! `{created, data:[{b64_json, revised_prompt?}], usage?}`.
//!
//! Only base64 responses exist: `response_format:"url"` is an explicit
//! `unsupported_capability` because the gateway never hosts files. `user` is
//! a client label (a Logs session id), never forwarded. The OpenAI options
//! outside the subset (`background`, `output_format`, `style`, ...) are taken
//! only as their own omission (`omitted`: null; `partial_images` also 0 and
//! `stream` also `false`, since nothing streams), and any other value is
//! refused naming the option; an undocumented field is invalid. Prompts and
//! images are never logged.
use crate::http::json_body::JsonBodyRejection;
use crate::{
    auth::Principal,
    http::RequestId,
    inference::{
        Engine,
        error::InferenceError,
        images::{ImageQuality, ImageRequest, ImageResponse, ImageSize},
    },
};
use axum::{
    Extension, Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    model: String,
    prompt: String,
    n: Option<u32>,
    size: Option<String>,
    quality: Option<String>,
    response_format: Option<String>,
    seed: Option<u64>,
    /// A client label only (a Logs session id when no `X-Session-Id` header
    /// was sent, as on Chat Completions); never forwarded upstream.
    #[serde(default)]
    user: Option<String>,
    // OpenAI options outside the subset, kept as sent so that a value other
    // than their omission is refused naming the option (`check_options`).
    #[serde(default)]
    background: Option<Value>,
    #[serde(default)]
    complexity: Option<Value>,
    #[serde(default)]
    frame_count: Option<Value>,
    #[serde(default)]
    frame_duration_ms: Option<Value>,
    #[serde(default)]
    moderation: Option<Value>,
    #[serde(default)]
    output_compression: Option<Value>,
    #[serde(default)]
    output_format: Option<Value>,
    #[serde(default)]
    partial_images: Option<Value>,
    #[serde(default)]
    safety_identifier: Option<Value>,
    #[serde(default)]
    stream: Option<Value>,
    #[serde(default)]
    style: Option<Value>,
    #[serde(default)]
    svg: Option<Value>,
}
impl Request {
    fn check_options(&self) -> Result<(), InferenceError> {
        use super::omitted::{Null, NullOrFalse, NullOrZero, named};
        for (field, sent) in [
            ("background", &self.background),
            ("complexity", &self.complexity),
            ("frame_count", &self.frame_count),
            ("frame_duration_ms", &self.frame_duration_ms),
            ("moderation", &self.moderation),
            ("output_compression", &self.output_compression),
            ("output_format", &self.output_format),
            ("safety_identifier", &self.safety_identifier),
            ("style", &self.style),
            ("svg", &self.svg),
        ] {
            named::<Null>(field, sent.as_ref())?;
        }
        named::<NullOrZero>("partial_images", self.partial_images.as_ref())?;
        named::<NullOrFalse>("stream", self.stream.as_ref())
    }
    fn normalize(self, max_response_bytes: usize) -> Result<ImageRequest, InferenceError> {
        self.check_options()?;
        match self.response_format.as_deref() {
            None | Some("b64_json") => {}
            Some("url") => return Err(InferenceError::Unsupported),
            Some(_) => return Err(InferenceError::InvalidRequest),
        }
        let size = self
            .size
            .as_deref()
            .map(|s| ImageSize::parse(s).ok_or(InferenceError::InvalidRequest))
            .transpose()?;
        let quality = self
            .quality
            .as_deref()
            .map(|q| ImageQuality::parse(q).ok_or(InferenceError::InvalidRequest))
            .transpose()?;
        let request = ImageRequest {
            model: self.model,
            prompt: self.prompt,
            n: self.n.unwrap_or(1),
            size,
            quality,
            seed: self.seed,
            max_response_bytes,
        };
        request.validate()?;
        Ok(request)
    }
}

fn error(e: InferenceError) -> Response {
    super::workload_error(e, StatusCode::BAD_REQUEST)
}

pub async fn handle(
    Extension(engine): Extension<Engine>,
    Extension(principal): Extension<Principal>,
    Extension(request_id): Extension<RequestId>,
    input: Result<crate::http::json_body::JsonBody<Request>, JsonBodyRejection>,
) -> Response {
    let cap = engine.limits().workloads.images_response_bytes;
    let wire = match input {
        Ok(crate::http::json_body::JsonBody(wire)) => wire,
        Err(e) if e.status() == StatusCode::PAYLOAD_TOO_LARGE => return super::payload_too_large(),
        Err(_) => return error(InferenceError::InvalidRequest),
    };
    let labels = crate::inference::client::current().with_body_session(
        crate::inference::client::openai_session(None, wire.user.as_deref()),
    );
    let request = match wire.normalize(cap) {
        Ok(request) => request,
        Err(e) => return error(e),
    };
    match labels
        .scope(engine.execute_workload(principal, request, request_id.0))
        .await
    {
        Ok(response) => Json(render(response)).into_response(),
        Err(e) => error(e),
    }
}

pub(super) fn render(response: ImageResponse) -> Value {
    let data: Vec<Value> = response
        .images
        .into_iter()
        .map(|i| {
            let mut v = json!({"b64_json": i.b64_json});
            if let Some(p) = i.revised_prompt {
                v["revised_prompt"] = json!(p);
            }
            v
        })
        .collect();
    let mut body = json!({"created": response.created, "data": data});
    // Observed counters only; unknown is omitted, never a fabricated zero.
    let u = response.usage;
    let mut usage = serde_json::Map::new();
    if let Some(n) = u.input_tokens {
        usage.insert("input_tokens".into(), n.into());
    }
    if let Some(n) = u.output_tokens {
        usage.insert("output_tokens".into(), n.into());
    }
    if let (Some(i), Some(o)) = (u.input_tokens, u.output_tokens)
        && let Some(total) = i.checked_add(o)
    {
        usage.insert("total_tokens".into(), total.into());
    }
    if !usage.is_empty() {
        body["usage"] = Value::Object(usage);
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inference::{
        images::{GeneratedImage, ImageMediaType, ImageTier, fixtures::PNG_1X1},
        types::Usage,
    };
    fn parse(value: Value) -> Result<ImageRequest, InferenceError> {
        serde_json::from_value::<Request>(value)
            .map_err(|_| InferenceError::InvalidRequest)?
            .normalize(1 << 20)
    }
    #[test]
    fn strict_request_shape_and_bounds() {
        let r = parse(json!({"model":"m","prompt":"a red dot"})).unwrap();
        assert_eq!((r.n, r.size, r.quality, r.seed), (1, None, None, None));
        assert_eq!(r.max_response_bytes, 1 << 20);
        let r = parse(json!({"model":"m","prompt":"p","n":4,"size":"1.5k","quality":"low","response_format":"b64_json","seed":7})).unwrap();
        assert_eq!(r.size, Some(ImageSize::Tier(ImageTier::K1_5)));
        assert_eq!(r.quality, Some(ImageQuality::Low));
        assert_eq!(r.seed, Some(7));
        assert_eq!(
            parse(json!({"model":"m","prompt":"p","response_format":"url"})).err(),
            Some(InferenceError::Unsupported)
        );
        for bad in [
            json!({"model":"m","prompt":"p","n":0}),
            json!({"model":"m","prompt":"p","n":5}),
            json!({"model":"m","prompt":"p","n":-1}),
            json!({"model":"m","prompt":""}),
            json!({"model":"m","prompt":"x".repeat(32_001)}),
            json!({"model":"m","prompt":"p","size":"huge"}),
            json!({"model":"m","prompt":"p","quality":"ultra"}),
            json!({"model":"m","prompt":"p","response_format":"png"}),
            json!({"model":"m","prompt":"p","seed":-1}),
            json!({"model":"m","prompt":"p","provider":{"only":["x"]}}),
            json!({"prompt":"p"}),
        ] {
            assert_eq!(
                parse(bad.clone()).err(),
                Some(InferenceError::InvalidRequest),
                "{bad}"
            );
        }
    }
    #[test]
    fn options_outside_the_subset_are_taken_as_omission_or_refused_by_name() {
        let base = || json!({"model":"m","prompt":"p"});
        let with = |field: &str, value: Value| {
            let mut v = base();
            v[field] = value;
            parse(v)
        };
        // `user` is a label, never part of the request.
        assert!(with("user", json!("u1")).is_ok());
        for (field, omission, refused) in [
            ("background", json!(null), json!("auto")),
            ("complexity", json!(null), json!("low")),
            ("frame_count", json!(null), json!(1)),
            ("frame_duration_ms", json!(null), json!(100)),
            ("moderation", json!(null), json!("auto")),
            ("output_compression", json!(null), json!(100)),
            // An adapter may answer JPEG or WebP: `png` is not the
            // gateway's on every route, so only null is its omission.
            ("output_format", json!(null), json!("png")),
            ("partial_images", json!(0), json!(1)),
            ("partial_images", json!(null), json!(2)),
            ("safety_identifier", json!(null), json!("u1")),
            ("stream", json!(false), json!(true)),
            ("stream", json!(null), json!(true)),
            ("style", json!(null), json!("vivid")),
            ("svg", json!(null), json!({})),
        ] {
            let omitted = with(field, omission.clone()).unwrap();
            assert_eq!(
                (omitted.n, omitted.size, omitted.quality, omitted.seed),
                (1, None, None, None),
                "{field}: {omission}"
            );
            assert_eq!(
                with(field, refused.clone()).err(),
                Some(InferenceError::InvalidField(field)),
                "{field}: {refused}"
            );
        }
        // Undocumented fields stay invalid, null or not.
        for v in [json!(null), json!("x")] {
            assert_eq!(
                with("provider", v).err(),
                Some(InferenceError::InvalidRequest)
            );
        }
    }
    #[test]
    fn renders_base64_only_and_never_fakes_usage() {
        let image = || GeneratedImage {
            b64_json: PNG_1X1.into(),
            media_type: ImageMediaType::Png,
            revised_prompt: None,
        };
        let v = render(ImageResponse {
            created: 9,
            images: vec![image()],
            usage: Usage::default(),
        });
        assert_eq!(v, json!({"created":9,"data":[{"b64_json":PNG_1X1}]}));
        let mut revised = image();
        revised.revised_prompt = Some("a red dot, centered".into());
        let v = render(ImageResponse {
            created: 9,
            images: vec![revised],
            usage: Usage {
                input_tokens: Some(9),
                output_tokens: Some(272),
                ..Default::default()
            },
        });
        assert_eq!(v["data"][0]["revised_prompt"], "a red dot, centered");
        assert_eq!(
            v["usage"],
            json!({"input_tokens":9,"output_tokens":272,"total_tokens":281})
        );
        assert!(v["data"][0].get("url").is_none());
    }
}
