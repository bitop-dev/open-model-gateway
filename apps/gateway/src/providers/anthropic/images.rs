//! Anthropic's limits for inline images (#24) and PDF documents (#51).
use crate::providers::image_body::{DocumentLimits, ImageLimits};

/// The Claude API's PDF support documentation: a request of at most
/// 32 MB, counted over the documents' and images' base64 and everything
/// else the request sends (the page limit is not checked: the gateway does
/// not read a PDF's pages).
pub(super) const DOCUMENTS: DocumentLimits = DocumentLimits {
    per_document: usize::MAX,
    count: usize::MAX,
    total: usize::MAX,
    request_bytes: 32_000_000,
};

/// The Claude API's documented limits (vision documentation): 10 MB of
/// base64 per image, 100 images and 128 MB per request, 8000 px per side.
/// The gateway's own bounds (`protocols::image_input`) are tighter except
/// for the side, which the image's header states.
pub(super) const LIMITS: ImageLimits = ImageLimits {
    per_image: usize::MAX,
    per_image_base64: 10_000_000,
    count: 100,
    side: 8000,
    request_bytes: 128_000_000,
    detail: false,
};
