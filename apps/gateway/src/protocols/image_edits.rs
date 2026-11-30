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
//!   the gateway never hosts files), `stream?` (`false` only) and
//!   `partial_images?` (`0` only: nothing streams);
//! - `user?`: a client label (a Logs session id), never forwarded.
//!
//! OpenAI options outside the subset (`background`, `input_fidelity`,
//! `output_format`, `output_compression`, `moderation`, `safety_identifier`,
//! `markup`, `complexity`, `frame_count`, `frame_duration_ms`, `svg`, and
//! `partial_images` or `stream` other than above) are refused by name before
//! routing, never dropped; any other field is invalid. A form has no null:
//! the SDKs leave a null option out of it. Image bytes stay slices of the
//! received body. Filenames are read by the parser only to tell file parts
//! from fields: never kept, logged or echoed, and neither is the prompt.
use axum::{
    Extension, Json,
    body::Bytes,
    extract::FromRequest,
    http::{StatusCode, header},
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

/// OpenAI edit options the gateway does not implement, refused by name (an
/// object such as `svg` arrives as `svg[...]` parts).
pub(super) const UNSUPPORTED: [&str; 11] = [
    "background",
    "input_fidelity",
    "output_format",
    "output_compression",
    "moderation",
    "safety_identifier",
    "markup",
    "complexity",
    "frame_count",
    "frame_duration_ms",
    "svg",
];

/// The text fields of the subset.
const FIELDS: [&str; 9] = [
    "model",
    "prompt",
    "n",
    "size",
    "quality",
    "response_format",
    "stream",
    "partial_images",
    "user",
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

/// The longest value a text field may have.
fn max_bytes(field: &str) -> usize {
    match field {
        "prompt" => MAX_PROMPT_BYTES,
        // Any label the session rules keep, at four UTF-8 bytes per
        // character (a longer one is not recorded, as in JSON).
        "user" => crate::inference::client::MAX_SESSION_CHARS * 4,
        _ => MAX_FIELD_BYTES,
    }
}

/// A canonical decimal `n` (no sign, no leading zero, no spaces).
pub(super) fn count(value: &str) -> Result<u32> {
    let canonical = !value.is_empty()
        && value.len() <= 2
        && !value.starts_with('0')
        && value.bytes().all(|b| b.is_ascii_digit());
    canonical
        .then(|| value.parse().ok())
        .flatten()
        .ok_or(InferenceError::InvalidField("n"))
}

/// Strictly parse a multipart edit request into its canonical form and its
/// `user` label.
pub(crate) fn parse_multipart(
    content_type: &str,
    body: &Bytes,
    max_response_bytes: usize,
) -> Result<(ImageEditRequest, Option<String>)> {
    let invalid = InferenceError::InvalidRequest;
    let boundary = multipart::boundary(content_type)?;
    let parts = multipart::parse(body, &boundary, MAX_PARTS)?;
    let (mut images, mut form, mut mask) = (Vec::new(), None, None);
    let (mut model, mut prompt, mut n, mut size, mut quality) = (None, None, None, None, None);
    let mut user = None;
    let mut seen = std::collections::BTreeSet::new();
    for part in &parts {
        let name = part.name.as_str();
        let option = name.split_once('[').map_or(name, |(option, _)| option);
        if let Some(field) = UNSUPPORTED.into_iter().find(|f| *f == option) {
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
        let value = text(part.data, max_bytes(field), field)?;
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
            "user" => user = Some(value),
            // Streaming partial images is not implemented: no partial
            // image is ever sent.
            "partial_images" if value == "0" => {}
            "partial_images" => return Err(InferenceError::InvalidField("partial_images")),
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
    Ok((request, user))
}

pub async fn handle(
    files_context: super::file_input::Context,
    Extension(engine): Extension<Engine>,
    Extension(principal): Extension<Principal>,
    Extension(request_id): Extension<RequestId>,
    request: axum::extract::Request,
) -> Response {
    let Some(content_type) = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return error(InferenceError::InvalidRequest);
    };
    let cap = engine.limits().workloads.images_response_bytes;
    // Both forms are read from the request itself, with its extensions,
    // so the route's body limit (`DefaultBodyLimit`) is the one applied.
    if !crate::http::json_content_type(request.headers()) {
        let body = match Bytes::from_request(request, &()).await {
            Ok(body) => body,
            Err(e) if e.status() == StatusCode::PAYLOAD_TOO_LARGE => {
                return super::payload_too_large();
            }
            Err(_) => return error(InferenceError::InvalidRequest),
        };
        let (request, user) = match parse_multipart(&content_type, &body, cap) {
            Ok(parsed) => parsed,
            Err(e) => return error(e),
        };
        // The request's images are slices of `body`; dropping this handle
        // leaves them as the only references.
        drop(body);
        return respond(&engine, principal, request_id, request, user.as_deref()).await;
    }
    // The JSON form is read by the shared JSON body extractor, as every
    // other inference body is, with its refusals: 413 past the body's
    // bound, otherwise 400 for a body that is not JSON or not the shape.
    let wire =
        match crate::http::json_body::JsonBody::<json::Wire>::from_request(request, &()).await {
            Ok(crate::http::json_body::JsonBody(wire)) => wire,
            Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
                return super::payload_too_large();
            }
            Err(_) => return error(InferenceError::InvalidRequest),
        };
    let form = match json::parse(wire, cap) {
        Ok(form) => form,
        Err(e) => return error(e),
    };
    // Referenced files are resolved before routing and become images the
    // same checks take (`file_input`; images only: any other file is
    // refused naming its field).
    let fields = form
        .images
        .iter()
        .map(|s| (s, "images"))
        .chain(form.mask.iter().map(|s| (s, "mask")));
    let references: Vec<super::file_input::Reference> = fields
        .filter_map(|(source, field)| match source {
            json::Source::File(id) => Some(super::file_input::Reference {
                id: id.clone(),
                field,
                images_only: true,
            }),
            json::Source::Inline(_) => None,
        })
        .collect();
    let files = match files_context.resolve(&principal, &references).await {
        Ok(files) => files,
        Err(refused) => return refused.response(),
    };
    let permit = files.permit;
    let mut resolved = files.contents.into_iter();
    let mut take = |source: json::Source, field: &'static str| -> Result<EditImage> {
        match source {
            json::Source::Inline(image) => Ok(image),
            json::Source::File(_) => match resolved.next() {
                Some(super::file_input::Resolved::Image(url)) => json::data_url(&url, field),
                _ => Err(InferenceError::InvalidField(field)),
            },
        }
    };
    let json::Form {
        mut request,
        images,
        mask,
        user,
    } = form;
    let built = images
        .into_iter()
        .map(|s| take(s, "images"))
        .collect::<Result<Vec<_>>>()
        .and_then(|images| {
            request.images = images;
            request.mask = mask.map(|m| take(m, "mask")).transpose()?;
            request.validate()
        });
    let after = engine.limits().request_timeout + crate::inference::SETTLEMENT_DEADLINE;
    let response = match built {
        Ok(()) => respond(&engine, principal, request_id, request, user.as_deref()).await,
        Err(e) => error(e),
    };
    super::file_input::holding(response, permit, after)
}

/// Runs the edit, with `user` as the request's Logs session label when no
/// `X-Session-Id` header was sent, as on Chat Completions.
async fn respond(
    engine: &Engine,
    principal: Principal,
    request_id: RequestId,
    request: ImageEditRequest,
    user: Option<&str>,
) -> Response {
    let labels = crate::inference::client::current()
        .with_body_session(crate::inference::client::openai_session(None, user));
    match labels
        .scope(engine.execute_workload(principal, request, request_id.0))
        .await
    {
        Ok(response) => Json(super::images::render(response)).into_response(),
        Err(e) => error(e),
    }
}

fn error(e: InferenceError) -> Response {
    super::workload_error(e, StatusCode::BAD_REQUEST)
}

pub(crate) mod json;

#[cfg(test)]
mod tests;
