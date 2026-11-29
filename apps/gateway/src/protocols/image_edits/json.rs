//! The JSON form of `POST /v1/images/edits` (OpenAI's `application/json`
//! request): `{model, prompt, images: [{image_url} | {file_id}], mask?:
//! {image_url} | {file_id}, n?, size?, quality?, response_format?, stream?}`.
//!
//! An `image_url` is a base64 data URL of a PNG, JPEG or WebP image; any
//! other URL is refused naming the field, since the gateway never fetches a
//! caller's URL and never asks a provider to. A `file_id` names an image
//! uploaded through the Files API, resolved by `protocols::file_input` (the
//! key's own workspace and visibility, one refusal for every file the key
//! may not have) before routing; only an image answers it. Every image then
//! takes the same checks as a multipart part (`EditImage::new`). The OpenAI
//! options outside the subset are refused by name, as in the multipart form.
use axum::body::Bytes;
use base64::Engine as _;
use serde::{Deserialize, de::IgnoredAny};

use super::{UNSUPPORTED, count as count_field};
use crate::inference::{
    error::InferenceError,
    image_edits::{EDIT_MAX_IMAGES, EditImage, ImageEditRequest},
    images::{ImageQuality, ImageSize},
    types::ImageType,
};

type Result<T> = std::result::Result<T, InferenceError>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    model: String,
    prompt: String,
    images: Vec<WireImage>,
    mask: Option<WireImage>,
    n: Option<u32>,
    size: Option<String>,
    quality: Option<String>,
    response_format: Option<String>,
    stream: Option<bool>,
    // OpenAI options outside the subset: read only to be refused by name,
    // `null` included (the key alone is refused).
    #[serde(default, deserialize_with = "present")]
    background: bool,
    #[serde(default, deserialize_with = "present")]
    input_fidelity: bool,
    #[serde(default, deserialize_with = "present")]
    output_format: bool,
    #[serde(default, deserialize_with = "present")]
    output_compression: bool,
    #[serde(default, deserialize_with = "present")]
    partial_images: bool,
    #[serde(default, deserialize_with = "present")]
    moderation: bool,
    #[serde(default, deserialize_with = "present")]
    user: bool,
    #[serde(default, deserialize_with = "present")]
    safety_identifier: bool,
    #[serde(default, deserialize_with = "present")]
    markup: bool,
    #[serde(default, deserialize_with = "present")]
    complexity: bool,
    #[serde(default, deserialize_with = "present")]
    frame_count: bool,
    #[serde(default, deserialize_with = "present")]
    frame_duration_ms: bool,
}

/// The key was present, whatever its value (`null` included).
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<bool, D::Error> {
    IgnoredAny::deserialize(d)?;
    Ok(true)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireImage {
    image_url: Option<String>,
    file_id: Option<String>,
}

/// An image of the request: checked inline, or a stored file to resolve.
pub(crate) enum Source {
    Inline(EditImage),
    File(String),
}

/// A parsed JSON edit whose stored files are still to be resolved.
pub(crate) struct Form {
    pub(crate) request: ImageEditRequest,
    pub(crate) images: Vec<Source>,
    pub(crate) mask: Option<Source>,
}

/// An inline image's data URL: a PNG, JPEG or WebP prefix, then strict
/// padded base64 of bytes `EditImage::new` takes.
pub(crate) fn data_url(url: &str, field: &'static str) -> Result<EditImage> {
    let invalid = InferenceError::InvalidField(field);
    // The image input bound: at most 5 MiB decoded, checked on the base64
    // length before decoding (the body scan sets aside no longer string).
    if url.len()
        > crate::inference::image_buffer::LONGEST_IMAGE_PREFIX
            + crate::protocols::image_input::MAX_BASE64_BYTES
    {
        return Err(invalid);
    }
    let kind = [ImageType::Png, ImageType::Jpeg, ImageType::Webp]
        .into_iter()
        .find(|t| url.starts_with(t.data_url_prefix()))
        .ok_or(invalid)?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&url[kind.data_url_prefix().len()..])
        .map_err(|_| invalid)?;
    if bytes.len() > crate::protocols::image_input::MAX_DECODED_BYTES {
        return Err(invalid);
    }
    let image = EditImage::new(Bytes::from(bytes)).ok_or(invalid)?;
    // The declared type is the one the bytes are.
    (image.media_type() == kind).then_some(image).ok_or(invalid)
}

fn source(image: WireImage, field: &'static str) -> Result<Source> {
    match (image.image_url, image.file_id) {
        (Some(url), None) => data_url(&url, field).map(Source::Inline),
        (None, Some(id)) => Ok(Source::File(id)),
        _ => Err(InferenceError::InvalidField(field)),
    }
}

/// Strictly parse a JSON edit body.
pub(crate) fn parse(body: &[u8], max_response_bytes: usize) -> Result<Form> {
    let wire: Wire = serde_json::from_slice(body).map_err(|_| InferenceError::InvalidRequest)?;
    let named = [
        wire.background,
        wire.input_fidelity,
        wire.output_format,
        wire.output_compression,
        wire.partial_images,
        wire.moderation,
        wire.user,
        wire.safety_identifier,
        wire.markup,
        wire.complexity,
        wire.frame_count,
        wire.frame_duration_ms,
    ];
    if let Some((field, _)) = UNSUPPORTED.into_iter().zip(named).find(|(_, set)| *set) {
        return Err(InferenceError::InvalidField(field));
    }
    if wire.stream == Some(true) {
        return Err(InferenceError::InvalidField("stream"));
    }
    match wire.response_format.as_deref() {
        None | Some("b64_json") => {}
        Some("url") => return Err(InferenceError::Unsupported),
        Some(_) => return Err(InferenceError::InvalidField("response_format")),
    }
    let n = match wire.n {
        None => 1,
        Some(n) => count_field(&n.to_string())?,
    };
    let size = wire
        .size
        .as_deref()
        .map(|s| ImageSize::parse(s).ok_or(InferenceError::InvalidField("size")))
        .transpose()?;
    let quality = wire
        .quality
        .as_deref()
        .map(|q| ImageQuality::parse(q).ok_or(InferenceError::InvalidField("quality")))
        .transpose()?;
    if wire.images.is_empty() || wire.images.len() > EDIT_MAX_IMAGES {
        return Err(InferenceError::InvalidField("images"));
    }
    let images = wire
        .images
        .into_iter()
        .map(|i| source(i, "images"))
        .collect::<Result<Vec<_>>>()?;
    let mask = wire.mask.map(|m| source(m, "mask")).transpose()?;
    // An inline mask is checked now, so a request it refuses reads no
    // stored file: a PNG that can carry alpha, of the first image's size
    // when that one is inline too.
    if let Some(Source::Inline(m)) = &mask {
        let fits = match images.first() {
            Some(Source::Inline(first)) => m.dimensions() == first.dimensions(),
            _ => true,
        };
        if !m.may_have_alpha() || !fits {
            return Err(InferenceError::InvalidField("mask"));
        }
    }
    let request = ImageEditRequest {
        model: wire.model,
        prompt: wire.prompt,
        images: Vec::new(),
        mask: None,
        n,
        size,
        quality,
        max_response_bytes,
    };
    // Before any stored file is read.
    request.validate_fields()?;
    Ok(Form {
        request,
        images,
        mask,
    })
}

#[cfg(test)]
mod tests;
