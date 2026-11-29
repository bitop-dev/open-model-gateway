//! OpenAI `POST /v1/images/edits` for the `gpt-image-*` family (#50).
//!
//! - The gateway writes its own multipart body: `model`, `prompt`, `n`,
//!   `size?`, `quality?`, then `image[]` parts and an optional `mask`, each
//!   with a fixed filename (`image-<i>.<ext>`, `mask.png`) and the type its
//!   magic bytes showed. Client filenames, headers and part types are never
//!   forwarded. `stream` and `response_format` are not sent: GPT image
//!   models always answer one JSON body of base64 images.
//! - The image parts are the received body's own bytes: the upstream body
//!   is a stream of shared slices plus a few small headers, so no image is
//!   copied for the upstream call, and its length is declared exactly.
//! - Sizes, qualities, the fixed origin, response handling and usage are
//!   generation's (`super`): `input_tokens` includes the image input tokens,
//!   reported as `input_tokens_details.image_tokens`, which an edit's
//!   settlement values at the price's `input_image_tokens` rate.
use axum::body::Bytes;
use reqwest::header;

use super::{OpenAiAdapter, authorization, respond, supported_size, transport_error};
use crate::inference::{
    error::InferenceError,
    image_edits::{EditImage, ImageEditRequest},
    images::ImageResponse,
    types::{Deployment, ImageType},
};

type Result<T> = std::result::Result<T, InferenceError>;

pub(in crate::providers::openai) fn supports(
    target: &Deployment,
    request: &ImageEditRequest,
) -> bool {
    target.upstream_model.starts_with("gpt-image-") && request.size.is_none_or(supported_size)
}

fn extension(kind: ImageType) -> &'static str {
    match kind {
        ImageType::Png => "png",
        ImageType::Jpeg => "jpg",
        ImageType::Webp => "webp",
        // `EditImage` never holds a GIF; named for an exhaustive match.
        ImageType::Gif => "gif",
    }
}

/// A multipart body as a list of chunks: small owned headers, and the
/// images' shared bytes.
pub(super) struct Body {
    boundary: String,
    chunks: Vec<Bytes>,
}
impl Body {
    fn new() -> Self {
        Self {
            boundary: format!("omg-{}", uuid::Uuid::new_v4().simple()),
            chunks: Vec::new(),
        }
    }
    fn head(&mut self, disposition: &str, content_type: Option<&str>) {
        let mut head = format!(
            "--{}\r\nContent-Disposition: form-data; {disposition}\r\n",
            self.boundary
        );
        if let Some(t) = content_type {
            head.push_str(&format!("Content-Type: {t}\r\n"));
        }
        head.push_str("\r\n");
        self.chunks.push(Bytes::from(head));
    }
    fn text(&mut self, name: &'static str, value: &str) {
        self.head(&format!("name=\"{name}\""), None);
        self.chunks.push(Bytes::from(format!("{value}\r\n")));
    }
    fn file(&mut self, name: &'static str, filename: &str, image: &EditImage) {
        self.head(
            &format!("name=\"{name}\"; filename=\"{filename}\""),
            Some(image.media_type().mime()),
        );
        self.chunks.push(image.bytes().clone());
        self.chunks.push(Bytes::from_static(b"\r\n"));
    }
    fn finish(mut self) -> (String, u64, Vec<Bytes>) {
        self.chunks
            .push(Bytes::from(format!("--{}--\r\n", self.boundary)));
        let length = self.chunks.iter().map(|c| c.len() as u64).sum();
        (
            format!("multipart/form-data; boundary={}", self.boundary),
            length,
            self.chunks,
        )
    }
}

/// The upstream form: `(content type, length, chunks)`.
pub(super) fn encode(model: &str, request: &ImageEditRequest) -> (String, u64, Vec<Bytes>) {
    let mut body = Body::new();
    body.text("model", model);
    body.text("prompt", &request.prompt);
    body.text("n", &request.n.to_string());
    if let Some(size) = request.size {
        body.text("size", &size.to_wire());
    }
    if let Some(quality) = request.quality {
        body.text("quality", quality.as_str());
    }
    for (i, image) in request.images.iter().enumerate() {
        let filename = format!("image-{}.{}", i + 1, extension(image.media_type()));
        body.file("image[]", &filename, image);
    }
    if let Some(mask) = &request.mask {
        body.file("mask", "mask.png", mask);
    }
    body.finish()
}

pub(in crate::providers::openai) async fn execute(
    adapter: &OpenAiAdapter,
    target: &Deployment,
    request: ImageEditRequest,
) -> Result<ImageResponse> {
    request.validate()?;
    if !supports(target, &request) {
        return Err(InferenceError::Unsupported);
    }
    let auth = authorization(adapter, target)?;
    let (content_type, length, chunks) = encode(&target.upstream_model, &request);
    let stream = futures_util::stream::iter(chunks.into_iter().map(Ok::<_, std::io::Error>));
    let response = adapter
        .client
        .post(format!("{}/images/edits", adapter.base))
        .header(header::AUTHORIZATION, auth)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, length)
        .body(reqwest::Body::wrap_stream(stream))
        .send()
        .await
        .map_err(transport_error)?;
    respond(
        response,
        request.n,
        request.size,
        request.max_response_bytes,
    )
    .await
}

#[cfg(test)]
mod tests;
