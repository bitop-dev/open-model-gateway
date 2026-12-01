use super::*;
use crate::inference::{
    image_edits::fixtures::{jpeg, mask_png, png},
    images::fixtures::encode_base64,
};
use serde_json::{Value, json};

fn url(prefix: &str, bytes: &[u8]) -> String {
    format!("data:image/{prefix};base64,{}", encode_base64(bytes))
}
/// The body as the shared extractor deserializes it, then checked.
fn parse_value(v: Value) -> Result<Form> {
    let wire: Wire = serde_json::from_value(v).map_err(|_| InferenceError::InvalidRequest)?;
    parse(wire, 1 << 20)
}
fn base() -> Value {
    json!({"model":"m","prompt":"add a hat","images":[{"image_url":url("png",&png())}]})
}

#[test]
fn inline_images_and_file_references_parse_in_order() {
    let form = parse_value(json!({
        "model":"m","prompt":"p",
        "images":[{"image_url":url("png",&png())},{"file_id":"file-abc"},{"image_url":url("jpeg",&jpeg())}],
        "mask":{"image_url":url("png",&mask_png())},
        "n":2,"size":"1024x1024","quality":"high","response_format":"b64_json","stream":false
    }))
    .unwrap();
    assert!(matches!(form.images[0], Source::Inline(_)));
    assert!(matches!(&form.images[1], Source::File(id) if id == "file-abc"));
    assert!(matches!(&form.images[2], Source::Inline(i) if i.media_type() == ImageType::Jpeg));
    assert!(matches!(form.mask, Some(Source::Inline(_))));
    assert_eq!(
        (form.request.n, form.request.quality),
        (2, Some(ImageQuality::High))
    );
    let form = parse_value(
        json!({"model":"m","prompt":"p","images":[{"file_id":"f"}],"mask":{"file_id":"g"}}),
    )
    .unwrap();
    assert!(matches!(form.mask, Some(Source::File(_))));
}

#[test]
fn refusals_name_their_field() {
    let named = |f| Some(InferenceError::InvalidField(f));
    for field in UNSUPPORTED {
        let mut v = base();
        v[field] = json!("x");
        assert_eq!(parse_value(v).err(), named(field), "{field}");
    }
    let with = |key: &str, value: Value| {
        let mut v = base();
        v[key] = value;
        parse_value(v).err()
    };
    assert_eq!(with("stream", json!(true)), named("stream"));
    assert_eq!(
        with("response_format", json!("url")),
        Some(InferenceError::Unsupported)
    );
    assert_eq!(
        with("response_format", json!("png")),
        named("response_format")
    );
    assert_eq!(with("n", json!(5)), named("n"));
    assert_eq!(with("n", json!(0)), named("n"));
    assert_eq!(with("size", json!("huge")), named("size"));
    assert_eq!(with("quality", json!("ultra")), named("quality"));
    for images in [
        json!([]),
        json!(vec![json!({"file_id":"f"}); EDIT_MAX_IMAGES + 1]),
        // A remote URL is never fetched; a GIF, a mislabelled type, junk.
        json!([{"image_url":"https://example.invalid/a.png"}]),
        json!([{"image_url":url("gif",b"GIF89a\x01\0\x01\0")}]),
        json!([{"image_url":url("jpeg",&png())}]),
        json!([{"image_url":"data:image/png;base64,not base64"}]),
        // Exactly one source per image.
        json!([{"image_url":url("png",&png()),"file_id":"f"}]),
        json!([{}]),
    ] {
        assert_eq!(with("images", images.clone()), named("images"), "{images}");
    }
    assert_eq!(
        with("mask", json!({"image_url":"https://example.invalid/m.png"})),
        named("mask")
    );
    // Unknown fields, and an unknown key in an image, are invalid, unnamed.
    assert_eq!(
        with("provider", json!("x")),
        Some(InferenceError::InvalidRequest)
    );
    assert_eq!(
        with(
            "images",
            json!([{"image_url":url("png",&png()),"detail":"low"}])
        ),
        Some(InferenceError::InvalidRequest)
    );
}

#[test]
fn a_null_option_outside_the_subset_is_its_omission() {
    // Null (and `partial_images: 0`, `stream: false`: nothing streams) asks
    // for nothing the request would not do without it.
    let mut v = base();
    for field in UNSUPPORTED {
        v[field] = Value::Null;
    }
    v["partial_images"] = json!(0);
    v["stream"] = json!(false);
    v["user"] = json!("u1");
    let form = parse_value(v).unwrap();
    assert_eq!(form.user.as_deref(), Some("u1"));
    assert_eq!((form.request.n, form.request.size), (1, None));
    let mut v = base();
    v["partial_images"] = json!(1);
    assert_eq!(
        parse_value(v).err(),
        Some(InferenceError::InvalidField("partial_images"))
    );
}

#[test]
fn an_inline_mask_is_checked_before_any_stored_file_is_read() {
    use crate::inference::image_edits::fixtures::png_coloured;
    // Stored images, and an inline mask that cannot be one: refused by the
    // parser, so no file is resolved.
    let with_mask = |mask: Bytes, images: Value| {
        parse_value(
            json!({"model":"m","prompt":"p","images":images,"mask":{"image_url":url("png",&mask)}}),
        )
        .err()
    };
    let stored = json!([{"file_id":"f"}]);
    assert_eq!(
        with_mask(png(), stored.clone()),
        Some(InferenceError::InvalidField("mask")),
        "truecolour, no alpha"
    );
    assert!(with_mask(mask_png(), stored).is_none());
    // Of another size than an inline first image.
    let inline = json!([{"image_url":url("png",&png())}]);
    assert_eq!(
        with_mask(png_coloured(2, 2, 6), inline.clone()),
        Some(InferenceError::InvalidField("mask"))
    );
    assert!(with_mask(mask_png(), inline).is_none());
}

#[test]
fn an_inline_image_is_at_most_five_mib_decoded() {
    let limit = crate::protocols::image_input::MAX_DECODED_BYTES;
    let mut bytes = png().to_vec();
    bytes.resize(limit, 0);
    assert!(data_url(&url("png", &bytes), "images").is_ok());
    bytes.push(0);
    assert_eq!(
        data_url(&url("png", &bytes), "images").err(),
        Some(InferenceError::InvalidField("images"))
    );
}
