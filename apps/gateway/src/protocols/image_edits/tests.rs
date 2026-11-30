use super::*;
use crate::inference::image_edits::fixtures::{jpeg, mask_png, png, png_coloured, png_sized};

const BOUNDARY: &str = "edit-boundary";

#[derive(Clone)]
enum P<'a> {
    Field(&'a str, &'a str),
    File(&'a str, Option<&'a str>, Bytes),
}

fn body(parts: &[P<'_>]) -> Bytes {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
        match part {
            P::Field(name, value) => {
                out.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}")
                        .as_bytes(),
                );
            }
            P::File(name, content_type, data) => {
                out.extend_from_slice(
                    format!(
                        "Content-Disposition: form-data; name=\"{name}\"; filename=\"secret-name.png\"\r\n"
                    )
                    .as_bytes(),
                );
                if let Some(t) = content_type {
                    out.extend_from_slice(format!("Content-Type: {t}\r\n").as_bytes());
                }
                out.extend_from_slice(b"\r\n");
                out.extend_from_slice(data);
            }
        }
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    Bytes::from(out)
}

fn parse(parts: &[P<'_>]) -> Result<ImageEditRequest> {
    parse_multipart(
        &format!("multipart/form-data; boundary={BOUNDARY}"),
        &body(parts),
        1 << 20,
    )
    .map(|(request, _)| request)
}

fn base<'a>() -> Vec<P<'a>> {
    vec![
        P::Field("model", "company/image"),
        P::Field("prompt", "add a hat"),
        P::File("image", Some("image/png"), png()),
    ]
}

#[test]
fn the_sdk_forms_parse_into_one_canonical_request() {
    let r = parse(&base()).unwrap();
    assert_eq!(
        (r.model.as_str(), r.prompt.as_str()),
        ("company/image", "add a hat")
    );
    assert_eq!((r.images.len(), r.n, r.size, r.quality), (1, 1, None, None));
    assert!(r.mask.is_none());
    assert_eq!(r.max_response_bytes, 1 << 20);

    let r = parse(&[
        P::Field("model", "m"),
        P::Field("prompt", "p"),
        P::File("image[]", Some("image/png"), png()),
        P::File("image[]", Some("image/jpeg"), jpeg()),
        P::File("image[]", Some("application/octet-stream"), jpeg()),
        P::File("image[]", None, png()),
        P::File("mask", Some("image/png"), mask_png()),
        P::Field("n", "4"),
        P::Field("size", "1024x1536"),
        P::Field("quality", "high"),
        P::Field("response_format", "b64_json"),
        P::Field("stream", "false"),
    ])
    .unwrap();
    assert_eq!(r.images.len(), 4);
    assert_eq!(r.images[1].media_type(), ImageType::Jpeg);
    assert!(r.mask.is_some());
    assert_eq!(r.n, 4);
    assert_eq!(
        r.size,
        Some(ImageSize::Pixels {
            width: 1024,
            height: 1536
        })
    );
    assert_eq!(r.quality, Some(ImageQuality::High));
}

#[test]
fn image_bytes_are_slices_of_the_received_body() {
    let bytes = body(&base());
    let r = parse_multipart(
        &format!("multipart/form-data; boundary={BOUNDARY}"),
        &bytes,
        1 << 20,
    )
    .unwrap()
    .0;
    let range = bytes.as_ptr_range();
    assert!(range.contains(&r.images[0].bytes().as_ptr()));
}

#[test]
fn options_outside_the_subset_are_refused_by_name() {
    for field in UNSUPPORTED {
        let mut parts = base();
        parts.push(P::Field(field, "x"));
        assert_eq!(
            parse(&parts).err(),
            Some(InferenceError::InvalidField(field)),
            "{field}"
        );
    }
    let mut parts = base();
    parts.push(P::Field("stream", "true"));
    assert_eq!(
        parse(&parts).err(),
        Some(InferenceError::InvalidField("stream"))
    );
    let mut parts = base();
    parts.push(P::Field("response_format", "url"));
    assert_eq!(parse(&parts).err(), Some(InferenceError::Unsupported));
    // An object option arrives as bracketed parts, refused by its name.
    let mut parts = base();
    parts.push(P::Field("svg[background]", "transparent"));
    assert_eq!(
        parse(&parts).err(),
        Some(InferenceError::InvalidField("svg"))
    );
    let mut parts = base();
    parts.push(P::Field("partial_images", "1"));
    assert_eq!(
        parse(&parts).err(),
        Some(InferenceError::InvalidField("partial_images"))
    );
}

#[test]
fn user_is_a_label_and_partial_images_zero_its_omission() {
    let mut parts = base();
    parts.push(P::Field("user", "u1"));
    parts.push(P::Field("partial_images", "0"));
    let (request, user) = parse_multipart(
        &format!("multipart/form-data; boundary={BOUNDARY}"),
        &body(&parts),
        1 << 20,
    )
    .unwrap();
    assert_eq!(user.as_deref(), Some("u1"));
    // Any label the session rules keep fits: 128 characters of four bytes.
    let long = "\u{1F600}".repeat(crate::inference::client::MAX_SESSION_CHARS);
    let mut labelled = base();
    labelled.push(P::Field("user", &long));
    let (_, user) = parse_multipart(
        &format!("multipart/form-data; boundary={BOUNDARY}"),
        &body(&labelled),
        1 << 20,
    )
    .unwrap();
    assert_eq!(user.as_deref(), Some(long.as_str()));
    let longer = format!("{long}x");
    let mut labelled = base();
    labelled.push(P::Field("user", &longer));
    assert_eq!(
        parse(&labelled).err(),
        Some(InferenceError::InvalidField("user"))
    );
    assert_eq!((request.n, request.size), (1, None));
    // Each at most once.
    parts.push(P::Field("user", "u2"));
    assert_eq!(
        parse(&parts).err(),
        Some(InferenceError::InvalidField("user"))
    );
}

#[test]
fn malformed_requests_are_refused_with_the_field_named() {
    let named = |f| Some(InferenceError::InvalidField(f));
    let with = |extra: P<'static>| {
        let mut parts = base();
        parts.push(extra);
        parse(&parts).err()
    };
    let cases: Vec<(Option<InferenceError>, &str)> = vec![
        (with(P::Field("n", "0")), "n"),
        (with(P::Field("n", "5")), "n"),
        (with(P::Field("n", "01")), "n"),
        (with(P::Field("n", "+1")), "n"),
        (with(P::Field("size", "huge")), "size"),
        (with(P::Field("quality", "ultra")), "quality"),
        (with(P::Field("response_format", "png")), "response_format"),
        (with(P::Field("model", "again")), "model"),
        (with(P::File("image", Some("image/png"), png())), "image"),
        (with(P::File("image[]", Some("image/png"), png())), "image"),
        (with(P::Field("image", "not a file")), "image"),
        (with(P::Field("mask", "not a file")), "mask"),
        (with(P::File("mask", Some("image/jpeg"), jpeg())), "mask"),
        (with(P::File("mask", Some("image/png"), png())), "mask"),
        (
            with(P::File("mask", Some("image/png"), png_coloured(1, 1, 0))),
            "mask",
        ),
        (
            with(P::File("mask", Some("image/png"), png_sized(2, 2))),
            "mask",
        ),
    ];
    for (got, field) in cases {
        assert_eq!(got, named(field), "{field}");
    }
    // The type a part declares must be the one its bytes are.
    for (declared, data) in [
        (Some("image/jpeg"), png()),
        (Some("image/gif"), png()),
        (Some("text/plain"), png()),
        (Some("image/png"), Bytes::from_static(b"GIF89a\x01\0\x01\0")),
        (None, Bytes::from_static(b"<svg/>")),
        (None, Bytes::new()),
    ] {
        let parts = [
            P::Field("model", "m"),
            P::Field("prompt", "p"),
            P::File("image", declared, data),
        ];
        assert_eq!(parse(&parts).err(), named("image"));
    }
    // Required fields.
    assert_eq!(parse(&base()[1..]).err(), named("model"));
    assert_eq!(
        parse(&[base().remove(0), base().remove(2)]).err(),
        named("prompt")
    );
    assert_eq!(parse(&base()[..2]).err(), named("image"));
    // Too many images.
    let mut parts = base()[..2].to_vec();
    for _ in 0..=EDIT_MAX_IMAGES {
        parts.push(P::File("image[]", None, png()));
    }
    assert_eq!(parse(&parts).err(), named("image"));
    // A field sent as a file is named; unknown parts are invalid, unnamed.
    assert_eq!(with(P::File("model", None, png())), named("model"));
    assert_eq!(with(P::File("n", None, png())), named("n"));
    for unknown in [P::Field("provider", "x"), P::File("provider", None, png())] {
        assert_eq!(with(unknown), Some(InferenceError::InvalidRequest));
    }
    // Not multipart, or another boundary.
    assert!(parse_multipart("application/json", &body(&base()), 1 << 20).is_err());
    assert!(
        parse_multipart(
            "multipart/form-data; boundary=other",
            &body(&base()),
            1 << 20
        )
        .is_err()
    );
}

fn raw(parts: &[&str]) -> Bytes {
    let mut out = String::new();
    for part in parts {
        out.push_str(&format!("--{BOUNDARY}\r\n{part}\r\n"));
    }
    out.push_str(&format!("--{BOUNDARY}--\r\n"));
    Bytes::from(out)
}
fn parse_raw(body: Bytes) -> Result<ImageEditRequest> {
    parse_multipart(
        &format!("multipart/form-data; boundary={BOUNDARY}"),
        &body,
        1 << 20,
    )
    .map(|(request, _)| request)
}

#[test]
fn framing_the_parser_will_not_take() {
    let model = "Content-Disposition: form-data; name=\"model\"\r\n\r\nm";
    // A field that declares a nested multipart (or any type but text).
    for declared in [
        "multipart/mixed; boundary=inner",
        "image/png",
        "application/json",
    ] {
        let prompt = format!(
            "Content-Disposition: form-data; name=\"prompt\"\r\nContent-Type: {declared}\r\n\r\n--inner\r\n\r\nx\r\n--inner--"
        );
        assert_eq!(
            parse_raw(raw(&[model, &prompt])).err(),
            Some(InferenceError::InvalidField("prompt")),
            "{declared}"
        );
    }
    let text =
        "Content-Disposition: form-data; name=\"prompt\"\r\nContent-Type: text/plain\r\n\r\np";
    assert_eq!(
        parse_raw(raw(&[model, text])).err(),
        Some(InferenceError::InvalidField("image")),
        "a text/plain field is read"
    );
    // A part header other than Content-Disposition/Content-Type, an
    // oversized header block, and more parts than the bound.
    let extra = "Content-Disposition: form-data; name=\"prompt\"\r\nX-Other: 1\r\n\r\np";
    assert_eq!(
        parse_raw(raw(&[model, extra])).err(),
        Some(InferenceError::InvalidRequest)
    );
    let long = format!(
        "Content-Disposition: form-data; name=\"prompt\"; filename=\"{}\"\r\n\r\np",
        "a".repeat(9 * 1024)
    );
    assert_eq!(
        parse_raw(raw(&[model, &long])).err(),
        Some(InferenceError::InvalidRequest)
    );
    let many: Vec<String> = (0..=MAX_PARTS)
        .map(|_| {
            "Content-Disposition: form-data; name=\"image[]\"; filename=\"a.png\"\r\n\r\nx"
                .to_owned()
        })
        .collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert_eq!(
        parse_raw(raw(&many)).err(),
        Some(InferenceError::InvalidRequest)
    );
    // A preamble, or a body that does not end with the closing delimiter.
    let mut preamble = b"preamble\r\n".to_vec();
    preamble.extend_from_slice(&raw(&[model]));
    assert!(parse_raw(Bytes::from(preamble)).is_err());
    let cut = raw(&[model]);
    assert!(parse_raw(cut.slice(..cut.len() - 4)).is_err());
}
