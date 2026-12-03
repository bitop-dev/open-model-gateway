//! Converse image blocks for inline images (#24) and document blocks for
//! PDF documents (#51). Converse takes an image's
//! raw bytes (the SDK writes them as base64 in the request body), so each
//! image is decoded once more, at encoding; the pre-admission dry run
//! (`validate_chat_request`) checks the same limits without decoding, which
//! cannot fail for an image `Images::take` already decoded.
use aws_sdk_bedrockruntime::types as aws;
use aws_smithy_types::Blob;
use base64::Engine as _;

use crate::{
    inference::{
        error::InferenceError,
        types::{ImageType, Part},
    },
    providers::image_body::{DocumentLimits, ImageLimits},
};

/// Bedrock's limits for Converse images: 3.75 MB, 8000 px a side and 20
/// images (API reference, `Message.content`), and 20 MB per request
/// (Anthropic's documentation of Claude on Bedrock), counted over the
/// images' base64 and everything else the request sends. Megabytes are
/// taken as 10^6 bytes, the smaller reading.
pub(super) const LIMITS: ImageLimits = ImageLimits {
    per_image: 3_750_000,
    per_image_base64: usize::MAX,
    count: 20,
    side: 8000,
    request_bytes: 20_000_000,
    detail: false,
};

/// Converse's documented limits for documents: 4.5 MB each and 5 per
/// request (API reference, `DocumentBlock`).
pub(super) const DOCUMENTS: DocumentLimits = DocumentLimits {
    per_document: 4_500_000,
    count: 5,
    total: usize::MAX,
    // The request size of [`LIMITS`] counts documents too.
    request_bytes: usize::MAX,
};

/// Text, image and document blocks of content with parts, in order.
pub(super) fn blocks(parts: &[Part]) -> Result<Vec<aws::ContentBlock>, InferenceError> {
    each(
        parts,
        aws::ContentBlock::Text,
        aws::ContentBlock::Image,
        Some(aws::ContentBlock::Document),
    )
}

/// A tool result's text and image blocks, in order (Converse carries images
/// in a tool result, as Messages does).
pub(super) fn tool_result_blocks(
    parts: &[Part],
) -> Result<Vec<aws::ToolResultContentBlock>, InferenceError> {
    // Documents come only in user content (`protocols::file_input`).
    each(
        parts,
        aws::ToolResultContentBlock::Text,
        aws::ToolResultContentBlock::Image,
        None,
    )
}

/// Validates message parts without decoding images/documents or building SDK
/// blocks. Returns `true` when at least one non-blank block would be emitted.
pub(super) fn validate_parts(parts: &[Part]) -> Result<bool, InferenceError> {
    validate_each(parts, true)
}

/// Validates tool-result parts without decoding images or building SDK blocks.
pub(super) fn validate_tool_result_parts(parts: &[Part]) -> Result<(), InferenceError> {
    validate_each(parts, false).map(|_| ())
}

fn validate_each(parts: &[Part], allow_documents: bool) -> Result<bool, InferenceError> {
    let documents = parts.iter().any(|p| matches!(p, Part::Document(_)));
    if documents
        && !parts
            .iter()
            .any(|p| matches!(p, Part::Text(t) if !t.trim().is_empty()))
    {
        return Err(InferenceError::InvalidField("document"));
    }
    let mut emitted = false;
    for part in parts {
        match part {
            Part::Text(t) if t.trim().is_empty() => {}
            Part::Text(_) | Part::Image(_) => emitted = true,
            Part::Document(_) => {
                if !allow_documents {
                    return Err(InferenceError::InvalidField("document"));
                }
                emitted = true;
            }
        }
    }
    Ok(emitted)
}

fn each<B>(
    parts: &[Part],
    text: fn(String) -> B,
    image_block: fn(aws::ImageBlock) -> B,
    document_block: Option<fn(aws::DocumentBlock) -> B>,
) -> Result<Vec<B>, InferenceError> {
    let refuse = || InferenceError::InvalidField("image");
    let mut blocks = Vec::new();
    // Converse takes a document only with text in the same message (user
    // guide, "Using the Converse API").
    let documents = parts.iter().any(|p| matches!(p, Part::Document(_)));
    if documents
        && !parts
            .iter()
            .any(|p| matches!(p, Part::Text(t) if !t.trim().is_empty()))
    {
        return Err(InferenceError::InvalidField("document"));
    }
    for part in parts {
        match part {
            // Converse refuses a blank text block; beside an image it
            // carries nothing.
            Part::Text(t) if t.trim().is_empty() => {}
            Part::Text(t) => blocks.push(text(t.clone())),
            Part::Image(image) => {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(image.base64())
                    .map_err(|_| refuse())?;
                let block = aws::ImageBlock::builder()
                    .format(format(image.media_type()))
                    .source(aws::ImageSource::Bytes(Blob::new(bytes)))
                    .build()
                    .map_err(|_| refuse())?;
                blocks.push(image_block(block));
            }
            Part::Document(document) => {
                let refuse = || InferenceError::InvalidField("document");
                let wrap = document_block.ok_or_else(refuse)?;
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(document.base64())
                    .map_err(|_| refuse())?;
                // The gateway's name (`document-1`, …): Converse allows
                // letters, digits, single spaces, hyphens, parentheses and
                // square brackets.
                let block = aws::DocumentBlock::builder()
                    .format(aws::DocumentFormat::Pdf)
                    .name(document.name())
                    .source(aws::DocumentSource::Bytes(Blob::new(bytes)))
                    .build()
                    .map_err(|_| refuse())?;
                blocks.push(wrap(block));
            }
        }
    }
    Ok(blocks)
}

fn format(kind: ImageType) -> aws::ImageFormat {
    match kind {
        ImageType::Png => aws::ImageFormat::Png,
        ImageType::Jpeg => aws::ImageFormat::Jpeg,
        ImageType::Webp => aws::ImageFormat::Webp,
        ImageType::Gif => aws::ImageFormat::Gif,
    }
}
