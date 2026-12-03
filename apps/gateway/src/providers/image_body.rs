//! Upstream JSON bodies that carry inline images (#24) and PDF documents
//! (#51), serialized without copying one into an intermediate JSON value.
//!
//! An encoder writes [`placeholder`]`(k)` where the `k`-th image or
//! document of the request (in message order, one count for both) belongs; [`json_body`] serializes the value
//! and splices each image's data URL into its placeholder, so every image is
//! copied once, into the body that is sent. A placeholder holds a nonce
//! drawn once per process from the OS generator, so client text cannot
//! forge one; each must occur exactly once in the serialized value, or the
//! request is refused before anything is sent.
use std::sync::LazyLock;

use serde_json::Value;

use serde_json::json;

use crate::inference::{
    error::InferenceError,
    types::{ChatRequest, Content, DocumentInput, ImageInput, Part},
};

static NONCE: LazyLock<String> =
    LazyLock::new(|| format!("omg-image-{}", uuid::Uuid::new_v4().simple()));

/// The stand-in for the `index`-th image of the request being encoded.
pub(crate) fn placeholder(index: usize) -> String {
    format!("{}-{index}", *NONCE)
}

/// The request's images, in message order.
pub(crate) fn images(request: &ChatRequest) -> impl Iterator<Item = &ImageInput> {
    request
        .messages
        .iter()
        .filter_map(|m| m.content.as_ref())
        .flat_map(Content::images)
}

/// An image or a document, as a body splices it.
#[derive(Clone, Copy)]
enum Inline<'a> {
    Image(&'a ImageInput),
    Document(&'a DocumentInput),
}
impl<'a> Inline<'a> {
    fn data_url(self) -> &'a str {
        match self {
            Self::Image(image) => image.data_url(),
            Self::Document(document) => document.data_url(),
        }
    }
    fn base64(self) -> &'a str {
        match self {
            Self::Image(image) => image.base64(),
            Self::Document(document) => document.base64(),
        }
    }
}

/// The request's images and documents, in the order encoders number them.
fn inline(request: &ChatRequest) -> impl Iterator<Item = Inline<'_>> {
    request
        .messages
        .iter()
        .filter_map(|m| match m.content.as_ref()? {
            Content::Parts(parts) => Some(parts),
            Content::Text(_) => None,
        })
        .flatten()
        .filter_map(|part| match part {
            Part::Image(image) => Some(Inline::Image(image)),
            Part::Document(document) => Some(Inline::Document(document)),
            Part::Text(_) => None,
        })
}

/// What one provider's wire takes of PDF documents (#51). A document over
/// any of these is refused before admission naming `document`.
pub(crate) struct DocumentLimits {
    /// Decoded bytes per document.
    pub per_document: usize,
    /// Documents per request.
    pub count: usize,
    /// Decoded bytes of every document of the request together.
    pub total: usize,
    /// The provider's request size with documents: their base64 and
    /// everything else the wire sends ([`check_document_request_size`]).
    pub request_bytes: usize,
}

/// Refuses a request whose documents the provider's wire cannot carry.
pub(crate) fn check_documents(
    request: &ChatRequest,
    limits: &DocumentLimits,
) -> Result<(), InferenceError> {
    let (mut count, mut total) = (0usize, 0usize);
    for document in request
        .messages
        .iter()
        .filter_map(|m| m.content.as_ref())
        .flat_map(Content::documents)
    {
        count += 1;
        total = total.saturating_add(document.decoded_bytes());
        if count > limits.count
            || document.decoded_bytes() > limits.per_document
            || total > limits.total
        {
            return Err(InferenceError::InvalidField("document"));
        }
    }
    Ok(())
}

/// Chat Completions content: a string, or parts whose images are
/// placeholders the body splices (`image_body`), numbered in message order.
pub(crate) fn chat_content(content: Option<&Content>, images: &mut usize) -> Value {
    match content {
        None => Value::Null,
        Some(Content::Text(text)) => json!(text),
        Some(Content::Parts(parts)) => Value::Array(
            parts
                .iter()
                .map(|part| match part {
                    Part::Text(text) => json!({"type":"text","text":text}),
                    Part::Image(image) => {
                        let mut url = json!({"url": placeholder(*images)});
                        *images += 1;
                        if let Some(detail) = image.detail() {
                            url["detail"] = json!(detail.as_str());
                        }
                        json!({"type":"image_url","image_url":url})
                    }
                    Part::Document(document) => {
                        let data = placeholder(*images);
                        *images += 1;
                        json!({"type":"file","file":{"filename":format!("{}.pdf", document.name()),"file_data":data}})
                    }
                })
                .collect(),
        ),
    }
}

/// Messages content blocks for content with parts (Anthropic): text blocks,
/// and base64 image and document blocks whose `data` is a placeholder that
/// [`json_body_base64`] splices, numbered in message order. A blank text
/// part beside an image carries nothing and is not sent: Messages refuses
/// a text block without visible text.
pub(crate) fn messages_blocks(parts: &[Part], images: &mut usize) -> Vec<Value> {
    parts
        .iter()
        .filter(|part| !matches!(part, Part::Text(text) if text.trim().is_empty()))
        .map(|part| match part {
            Part::Text(text) => json!({"type":"text","text":text}),
            Part::Image(image) => {
                let data = placeholder(*images);
                *images += 1;
                json!({"type":"image","source":{"type":"base64","media_type":image.media_type().mime(),"data":data}})
            }
            Part::Document(_) => {
                let data = placeholder(*images);
                *images += 1;
                json!({"type":"document","source":{"type":"base64","media_type":DocumentInput::MEDIA_TYPE,"data":data}})
            }
        })
        .collect()
}

/// What one provider's wire takes (#24). An image over any of these is
/// refused before admission with the field named, never dropped and never
/// left for the provider to refuse after a hold.
pub(crate) struct ImageLimits {
    /// Decoded bytes per image.
    pub per_image: usize,
    /// Base64 characters per image, for a provider that states its limit on
    /// the encoded form.
    pub per_image_base64: usize,
    /// Images per request.
    pub count: usize,
    /// Pixels per side, checked when the image's header states them.
    pub side: u32,
    /// The images' base64 and everything else the wire sends, against the
    /// provider's request size ([`check_request_size`]).
    pub request_bytes: usize,
    /// The wire takes OpenAI's `detail` hint. Without it only `auto`, the
    /// provider's own behaviour, is accepted: `low` or `high` would be
    /// dropped, so it is refused.
    pub detail: bool,
}

/// Refuses a request whose images the provider's wire cannot carry, one by
/// one and by count.
pub(crate) fn check_limits(
    request: &ChatRequest,
    limits: &ImageLimits,
) -> Result<(), InferenceError> {
    let refuse = InferenceError::InvalidField("image");
    let mut count = 0usize;
    for image in images(request) {
        count += 1;
        let over_side = image
            .dimensions()
            .is_some_and(|(w, h)| w > limits.side || h > limits.side);
        if !limits.detail
            && image
                .detail()
                .is_some_and(|d| d != crate::inference::types::ImageDetail::Auto)
        {
            return Err(InferenceError::InvalidField("detail"));
        }
        if count > limits.count
            || image.decoded_bytes() > limits.per_image
            || image.base64().len() > limits.per_image_base64
            || over_side
        {
            return Err(refuse);
        }
    }
    Ok(())
}

/// Refuses a request with images or documents whose base64 and `other`,
/// the bytes of everything else the encoder will send (text, tools,
/// schemas, tool arguments), exceed the provider's request size.
pub(crate) fn check_request_size(
    request: &ChatRequest,
    other: usize,
    limits: &ImageLimits,
) -> Result<(), InferenceError> {
    let total = inline(request)
        .map(|i| i.base64().len())
        .fold(0usize, usize::saturating_add);
    if total > 0 && total.saturating_add(other) > limits.request_bytes {
        return Err(InferenceError::InvalidField(if request.has_documents() {
            "document"
        } else {
            "image"
        }));
    }
    Ok(())
}

/// Refuses a request with documents whose images' and documents' base64
/// and `other` (as for [`check_request_size`]) exceed the provider's
/// request size with documents.
pub(crate) fn check_document_request_size(
    request: &ChatRequest,
    other: usize,
    limits: &DocumentLimits,
) -> Result<(), InferenceError> {
    if !request.has_documents() {
        return Ok(());
    }
    let total = inline(request)
        .map(|i| i.base64().len())
        .fold(0usize, usize::saturating_add);
    if total.saturating_add(other) > limits.request_bytes {
        return Err(InferenceError::InvalidField("document"));
    }
    Ok(())
}

/// `value` as JSON bytes, with the request's images and documents spliced
/// in (data URLs).
pub(crate) fn json_body(value: &Value, request: &ChatRequest) -> Result<Vec<u8>, InferenceError> {
    splice(value, request, |inline| inline.data_url())
}

/// `value` as JSON bytes, with each image's and document's base64 alone
/// spliced in (a wire that states the media type separately, such as
/// Messages).
pub(crate) fn json_body_base64(
    value: &Value,
    request: &ChatRequest,
) -> Result<Vec<u8>, InferenceError> {
    splice(value, request, |inline| inline.base64())
}

struct CountingWriter(usize);

impl std::io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Exact compact JSON byte length of `value` without allocating an output buffer.
pub(crate) fn json_byte_len(value: &Value) -> Result<usize, InferenceError> {
    let mut counter = CountingWriter(0);
    serde_json::to_writer(&mut counter, value).map_err(|_| InferenceError::InvalidRequest)?;
    Ok(counter.0)
}

fn splice(
    value: &Value,
    request: &ChatRequest,
    part: for<'a> fn(Inline<'a>) -> &'a str,
) -> Result<Vec<u8>, InferenceError> {
    let json = serde_json::to_vec(value).map_err(|_| InferenceError::InvalidRequest)?;
    let images: Vec<Inline<'_>> = inline(request).collect();
    if images.is_empty() {
        return Ok(json);
    }
    let nonce = NONCE.as_bytes();
    if occurrences(&json, nonce) != images.len() {
        return Err(InferenceError::InvalidField("image"));
    }
    let extra: usize = images.iter().map(|i| part(*i).len()).sum();
    let mut out = Vec::with_capacity(json.len() + extra);
    // Encoders number placeholders in message order and serialization keeps
    // that order, so each marker is found after the previous one; a body in
    // another order fails the search and is refused, never misspliced.
    let mut rest = &json[..];
    for (index, image) in images.iter().enumerate() {
        let marker = format!("\"{}\"", placeholder(index));
        let at = find(rest, marker.as_bytes()).ok_or(InferenceError::InvalidField("image"))?;
        // Keep both quotes; neither form needs JSON escaping (base64 and
        // the fixed `data:<type>;base64,` prefix only).
        out.extend_from_slice(&rest[..=at]);
        out.extend_from_slice(part(*image).as_bytes());
        rest = &rest[at + marker.len() - 1..];
    }
    out.extend_from_slice(rest);
    Ok(out)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn occurrences(haystack: &[u8], needle: &[u8]) -> usize {
    let mut count = 0;
    let mut rest = haystack;
    while let Some(at) = find(rest, needle) {
        count += 1;
        rest = &rest[at + needle.len()..];
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inference::types::{ImageDetail, ImageType, Message, Part, Role};
    use base64::Engine as _;

    fn image(bytes: &[u8]) -> ImageInput {
        let url = format!(
            "data:image/png;base64,{}",
            base64::engine::general_purpose::STANDARD.encode(bytes)
        );
        ImageInput::new(url, ImageType::Png, None, bytes.len(), None)
    }

    fn request(parts: Vec<Part>) -> ChatRequest {
        let messages = if parts.is_empty() {
            vec![]
        } else {
            vec![Message {
                role: Role::User,
                content: Some(Content::Parts(parts)),
                tool_calls: vec![],
                tool_call_id: None,
                tool_result_is_error: false,
            }]
        };
        ChatRequest {
            messages_options: None,
            model: "m".into(),
            messages,
            tools: std::sync::Arc::new(vec![]),
            tool_choice: None,
            temperature: None,
            max_output_tokens: None,
            stream: false,
        }
    }

    #[test]
    fn images_are_spliced_in_order_and_text_is_untouched() {
        let png = b"\x89PNG\r\n\x1a\n1";
        let gif = b"\x89PNG\r\n\x1a\n2";
        let r = request(vec![
            Part::Text("look \"here\"".into()),
            Part::Image(image(png)),
            Part::Image(image(gif)),
        ]);
        let value = serde_json::json!({"content":[
            {"type":"text","text":"look \"here\""},
            {"url": placeholder(0)},
            {"url": placeholder(1)},
        ]});
        let body = json_body(&value, &r).unwrap();
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        let urls: Vec<&ImageInput> = images(&r).collect();
        assert_eq!(parsed["content"][0]["text"], "look \"here\"");
        assert_eq!(parsed["content"][1]["url"], urls[0].data_url());
        assert_eq!(parsed["content"][2]["url"], urls[1].data_url());
        assert!(!String::from_utf8_lossy(&body).contains(NONCE.as_str()));
    }

    #[test]
    fn a_provider_refuses_what_its_wire_cannot_carry() {
        let limits = ImageLimits {
            per_image: 100,
            per_image_base64: 200,
            count: 2,
            side: 50,
            request_bytes: 400,
            detail: false,
        };
        let sized = |decoded: usize, base64: usize, side: Option<(u32, u32)>| {
            let url = format!("data:image/png;base64,{}", "A".repeat(base64));
            Part::Image(ImageInput::new(url, ImageType::Png, None, decoded, side))
        };
        let ok = |parts: Vec<Part>| check_limits(&request(parts), &limits);
        let refused = Err(InferenceError::InvalidField("image"));
        assert_eq!(ok(vec![]), Ok(()));
        assert_eq!(ok(vec![sized(100, 200, Some((50, 50)))]), Ok(()));
        // An unknown size is the provider's to decide.
        assert_eq!(ok(vec![sized(100, 200, None)]), Ok(()));
        assert_eq!(ok(vec![sized(101, 200, None)]), refused);
        assert_eq!(ok(vec![sized(100, 201, None)]), refused);
        assert_eq!(ok(vec![sized(1, 4, Some((51, 1)))]), refused);
        assert_eq!(ok(vec![sized(1, 4, Some((1, 51)))]), refused);
        assert_eq!(
            ok(vec![
                sized(1, 4, None),
                sized(1, 4, None),
                sized(1, 4, None)
            ]),
            refused
        );
        // The images' base64 and everything else sent: 2 × 199 + 3 > 400.
        let two = request(vec![sized(1, 199, None), sized(1, 199, None)]);
        assert_eq!(check_request_size(&two, 2, &limits), Ok(()));
        assert_eq!(check_request_size(&two, 3, &limits), refused);
        // No image: the provider's own size rules, not these.
        assert_eq!(
            check_request_size(&request(vec![]), usize::MAX, &limits),
            Ok(())
        );
        // `detail`: `auto` is the provider's own behaviour; `low` and `high`
        // would be dropped.
        for (detail, verdict) in [
            (ImageDetail::Auto, Ok(())),
            (
                ImageDetail::Low,
                Err(InferenceError::InvalidField("detail")),
            ),
            (
                ImageDetail::High,
                Err(InferenceError::InvalidField("detail")),
            ),
        ] {
            let url = "data:image/png;base64,AAAA".to_owned();
            let image = ImageInput::new(url, ImageType::Png, Some(detail), 3, None);
            assert_eq!(ok(vec![Part::Image(image)]), verdict, "{detail:?}");
        }
    }

    #[test]
    fn a_missing_or_repeated_placeholder_refuses_the_body() {
        let r = request(vec![Part::Image(image(b"\x89PNG\r\n\x1a\n"))]);
        for value in [
            serde_json::json!({"url": "nothing"}),
            serde_json::json!({"a": placeholder(0), "b": placeholder(0)}),
            serde_json::json!({"a": placeholder(0), "text": format!("x {}", placeholder(0))}),
        ] {
            assert_eq!(
                json_body(&value, &r).err(),
                Some(InferenceError::InvalidField("image")),
                "{value}"
            );
        }
        // Text-only requests serialize exactly as before.
        let text = request(vec![]);
        let value = serde_json::json!({"model":"m","messages":[]});
        assert_eq!(
            json_body(&value, &text).unwrap(),
            serde_json::to_vec(&value).unwrap()
        );
    }

    fn document(bytes: &[u8], ordinal: usize) -> DocumentInput {
        let url = format!(
            "{}{}",
            DocumentInput::PREFIX,
            base64::engine::general_purpose::STANDARD.encode(bytes)
        );
        DocumentInput::new(url, bytes.len(), ordinal)
    }

    #[test]
    fn images_and_documents_share_one_numbering_in_each_wire() {
        let png = image(b"\x89PNG\r\n\x1a\n");
        let (first, second) = (document(b"%PDF-1 one", 1), document(b"%PDF-1 two", 2));
        let parts = vec![
            Part::Document(first.clone()),
            Part::Text("between".into()),
            Part::Image(png.clone()),
            Part::Document(second.clone()),
        ];
        let r = request(parts.clone());
        // Chat: `file` parts with the gateway's names, spliced as data URLs.
        let mut n = 0;
        let chat = chat_content(r.messages[0].content.as_ref(), &mut n);
        assert_eq!(n, 3);
        let body: Value = serde_json::from_slice(&json_body(&chat, &r).unwrap()).unwrap();
        assert_eq!(
            body,
            json!([
                {"type":"file","file":{"filename":"document-1.pdf","file_data":first.data_url()}},
                {"type":"text","text":"between"},
                {"type":"image_url","image_url":{"url":png.data_url()}},
                {"type":"file","file":{"filename":"document-2.pdf","file_data":second.data_url()}},
            ])
        );
        // Messages: base64 document blocks, spliced as base64 alone.
        let mut n = 0;
        let blocks = Value::Array(messages_blocks(&parts, &mut n));
        let body: Value = serde_json::from_slice(&json_body_base64(&blocks, &r).unwrap()).unwrap();
        assert_eq!(
            body[0],
            json!({"type":"document","source":{"type":"base64","media_type":"application/pdf","data":first.base64()}})
        );
        assert_eq!(body[2]["source"]["data"], png.base64());
        assert_eq!(body[3]["source"]["data"], second.base64());
        // The request size counts documents' base64 too, and names them.
        let limits = ImageLimits {
            per_image: usize::MAX,
            per_image_base64: usize::MAX,
            count: usize::MAX,
            side: u32::MAX,
            request_bytes: first.base64().len() + second.base64().len() + png.base64().len(),
            detail: false,
        };
        assert_eq!(check_request_size(&r, 0, &limits), Ok(()));
        assert_eq!(
            check_request_size(&r, 1, &limits),
            Err(InferenceError::InvalidField("document"))
        );
    }

    #[test]
    fn documents_are_held_to_each_provider_s_count_size_and_total() {
        let r = request(vec![
            Part::Document(document(&[b'%'; 10], 1)),
            Part::Document(document(&[b'%'; 20], 2)),
        ]);
        let limits = |per_document, count, total| DocumentLimits {
            per_document,
            count,
            total,
            request_bytes: usize::MAX,
        };
        let refused = Err(InferenceError::InvalidField("document"));
        assert_eq!(check_documents(&r, &limits(20, 2, 30)), Ok(()));
        assert_eq!(check_documents(&r, &limits(19, 2, 30)), refused);
        assert_eq!(check_documents(&r, &limits(20, 1, 30)), refused);
        assert_eq!(check_documents(&r, &limits(20, 2, 29)), refused);
        assert_eq!(check_documents(&request(vec![]), &limits(0, 0, 0)), Ok(()));
    }

    #[test]
    fn json_byte_len_matches_serialized_bytes() {
        for value in [
            json!({}),
            json!({"model": "claude", "messages": [{"role": "user", "content": "caf\u{e9} \"quoted\" \n"}]}),
            json!([1, 2, 3, true, null, {"nested": {"a": []}}]),
        ] {
            assert_eq!(
                json_byte_len(&value).unwrap(),
                serde_json::to_vec(&value).unwrap().len()
            );
        }
    }
}
