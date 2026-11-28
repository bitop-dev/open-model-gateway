//! `POST /v1/images/edits` (OpenAI-compatible subset, #50), as the official
//! SDKs send it: `multipart/form-data` with
//!
//! - `image` (one file part) or `image[]` (one to
//!   [`EDIT_MAX_IMAGES`](crate::inference::image_edits::EDIT_MAX_IMAGES)
//!   file parts): PNG, JPEG or WebP, identified by magic bytes; a part's
//!   `Content-Type`, when it is an image type, must agree with them;
//! - `mask` (optional file part): a PNG of the first image's size;
//! - `prompt`, `model`, `n?` (1–4), `size?`, `quality?`,
//!   `response_format?` (`b64_json` only; `url` is `unsupported_capability`,
//!   the gateway never hosts files) and `stream?` (`false` only).
//!
//! OpenAI options outside the subset (`background`, `input_fidelity`,
//! `output_format`, `output_compression`, `partial_images`, `stream=true`,
//! `moderation`, `user`, `safety_identifier`, `markup`, `complexity`,
//! `frame_count`, `frame_duration_ms`) are refused by name before routing,
//! never dropped; any other field is invalid. Image bytes stay slices of the
//! received body. Filenames are read by the parser only to tell file parts
//! from fields: never kept, logged or echoed, and neither is the prompt.
use axum::{
    Extension, Json,
    body::Bytes,
    extract::rejection::BytesRejection,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};

use super::audio::multipart;
use crate::{
    auth::Principal,
    http::RequestId,
    inference::{
        Engine,
        error::InferenceError,
        image_edits::{EDIT_MAX_IMAGES, EditImage, ImageEditRequest},
        images::{IMAGE_MAX_PROMPT_CHARS, ImageQuality, ImageSize},
        types::ImageType,
    },
};

type Result<T> = std::result::Result<T, InferenceError>;

/// Images, the mask and every field at most once, with room to spare.
const MAX_PARTS: usize = EDIT_MAX_IMAGES + 24;
/// A field other than the prompt (`model`, `size`, ...).
const MAX_FIELD_BYTES: usize = 256;
/// The prompt: its character bound at four UTF-8 bytes each.
const MAX_PROMPT_BYTES: usize = IMAGE_MAX_PROMPT_CHARS * 4;

/// OpenAI edit options the gateway does not implement, refused by name.
const UNSUPPORTED: [&str; 12] = [
    "background",
    "input_fidelity",
    "output_format",
    "output_compression",
    "partial_images",
    "moderation",
    "user",
    "safety_identifier",
    "markup",
    "complexity",
    "frame_count",
    "frame_duration_ms",
];

/// The text fields of the subset.
const FIELDS: [&str; 7] = [
    "model",
    "prompt",
    "n",
    "size",
    "quality",
    "response_format",
    "stream",
];

/// How the request names its images: one `image`, or `image[]` parts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ImageField {
    Single,
    Array,
}

fn image_part(body: &Bytes, part: &multipart::Part<'_>, field: &'static str) -> Result<EditImage> {
    let invalid = InferenceError::InvalidField(field);
    let image = EditImage::new(body.slice_ref(part.data)).ok_or(invalid)?;
    // A declared image type must be the one the bytes are; a generic type
    // (`application/octet-stream`, as SDKs send for unnamed bytes) or none
    // leaves the magic bytes to decide.
    match part.content_type.as_deref() {
        None | Some("application/octet-stream") => {}
        Some(declared) => {
            let kind = ImageType::ALL
                .into_iter()
                .find(|t| t.mime() == declared)
                .ok_or(invalid)?;
            if kind != image.media_type() {
                return Err(invalid);
            }
        }
    }
    Ok(image)
}

fn text(data: &[u8], max: usize, field: &'static str) -> Result<String> {
    if data.len() > max {
        return Err(InferenceError::InvalidField(field));
    }
    String::from_utf8(data.to_vec()).map_err(|_| InferenceError::InvalidField(field))
}

/// A canonical decimal `n` (no sign, no leading zero, no spaces).
fn count(value: &str) -> Result<u32> {
    let canonical = !value.is_empty()
        && value.len() <= 2
        && !value.starts_with('0')
        && value.bytes().all(|b| b.is_ascii_digit());
    canonical
        .then(|| value.parse().ok())
        .flatten()
        .ok_or(InferenceError::InvalidField("n"))
}

/// Strictly parse a multipart edit request into its canonical form.
pub(crate) fn parse_multipart(
    content_type: &str,
    body: &Bytes,
    max_response_bytes: usize,
) -> Result<ImageEditRequest> {
    let invalid = InferenceError::InvalidRequest;
    let boundary = multipart::boundary(content_type)?;
    let parts = multipart::parse(body, &boundary, MAX_PARTS)?;
    let (mut images, mut form, mut mask) = (Vec::new(), None, None);
    let (mut model, mut prompt, mut n, mut size, mut quality) = (None, None, None, None, None);
    let mut seen = std::collections::BTreeSet::new();
    for part in &parts {
        let name = part.name.as_str();
        if let Some(field) = UNSUPPORTED.into_iter().find(|f| *f == name) {
            return Err(InferenceError::InvalidField(field));
        }
        match (name, part.filename.is_some()) {
            ("image" | "image[]", true) => {
                let this = if name == "image" {
                    ImageField::Single
                } else {
                    ImageField::Array
                };
                if form
                    .replace(this)
                    .is_some_and(|f| f != this || f == ImageField::Single)
                    || images.len() == EDIT_MAX_IMAGES
                {
                    return Err(InferenceError::InvalidField("image"));
                }
                images.push(image_part(body, part, "image")?);
                continue;
            }
            ("mask", true) => {
                if mask.is_some() {
                    return Err(InferenceError::InvalidField("mask"));
                }
                mask = Some(image_part(body, part, "mask")?);
                continue;
            }
            // A field sent as a file is refused by its name; an unknown
            // part is invalid either way.
            (_, true) => {
                return Err(FIELDS
                    .into_iter()
                    .find(|f| *f == name)
                    .map_or(invalid, InferenceError::InvalidField));
            }
            _ => {}
        }
        let field: &'static str = match name {
            "image" | "image[]" => return Err(InferenceError::InvalidField("image")),
            "mask" => return Err(InferenceError::InvalidField("mask")),
            _ => FIELDS.into_iter().find(|f| *f == name).ok_or(invalid)?,
        };
        if !seen.insert(field) {
            return Err(InferenceError::InvalidField(field));
        }
        // A field is plain text: a part declaring another type (a nested
        // multipart, an image) is not read as one.
        if part
            .content_type
            .as_deref()
            .is_some_and(|t| t != "text/plain")
        {
            return Err(InferenceError::InvalidField(field));
        }
        let max = if field == "prompt" {
            MAX_PROMPT_BYTES
        } else {
            MAX_FIELD_BYTES
        };
        let value = text(part.data, max, field)?;
        match field {
            "model" => model = Some(value),
            "prompt" => prompt = Some(value),
            "n" => n = Some(count(&value)?),
            "size" => {
                size = Some(ImageSize::parse(&value).ok_or(InferenceError::InvalidField("size"))?);
            }
            "quality" => {
                quality = Some(
                    ImageQuality::parse(&value).ok_or(InferenceError::InvalidField("quality"))?,
                );
            }
            "response_format" => match value.as_str() {
                "b64_json" => {}
                "url" => return Err(InferenceError::Unsupported),
                _ => return Err(InferenceError::InvalidField("response_format")),
            },
            // Streaming partial images is not implemented.
            _ if value == "false" => {}
            _ => return Err(InferenceError::InvalidField("stream")),
        }
    }
    let request = ImageEditRequest {
        model: model.ok_or(InferenceError::InvalidField("model"))?,
        prompt: prompt.ok_or(InferenceError::InvalidField("prompt"))?,
        images,
        mask,
        n: n.unwrap_or(1),
        size,
        quality,
        max_response_bytes,
    };
    request.validate()?;
    Ok(request)
}

pub async fn handle(
    Extension(engine): Extension<Engine>,
    Extension(principal): Extension<Principal>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    body: std::result::Result<Bytes, BytesRejection>,
) -> Response {
    let body = match body {
        Ok(body) => body,
        Err(e) if e.status() == StatusCode::PAYLOAD_TOO_LARGE => return super::payload_too_large(),
        Err(_) => return error(InferenceError::InvalidRequest),
    };
    let Some(content_type) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return error(InferenceError::InvalidRequest);
    };
    let cap = engine.limits().workloads.images_response_bytes;
    let request = match parse_multipart(content_type, &body, cap) {
        Ok(request) => request,
        Err(e) => return error(e),
    };
    // The request's images are slices of `body`; dropping this handle
    // leaves them as the only references.
    drop(body);
    match engine
        .execute_workload(principal, request, request_id.0)
        .await
    {
        Ok(response) => Json(super::images::render(response)).into_response(),
        Err(e) => error(e),
    }
}

fn error(e: InferenceError) -> Response {
    super::workload_error(e, StatusCode::BAD_REQUEST)
}

#[cfg(test)]
mod tests;
