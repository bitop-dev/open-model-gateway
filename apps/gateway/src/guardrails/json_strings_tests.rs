//! String-by-string decoding of JSON text.
/// Tool-call arguments decoded for a model detector: only the escapes inside
/// strings are undone; keys, duplicates, numbers and structure stay as
/// written; text that is not one JSON document is not decoded.
#[test]
fn a_document_is_decoded_string_by_string_and_nothing_else() {
    for (raw, decoded) in [
        (r#"{"q":"ABC\/x"}"#, Some(r#"{"q":"ABC/x"}"#)),
        (r#"{"a":1,"a":2}"#, Some(r#"{"a":1,"a":2}"#)),
        (
            r#"{"n":1234567890123456789012,"f":1.50}"#,
            Some(r#"{"n":1234567890123456789012,"f":1.50}"#),
        ),
        (
            r#"{"s":"say \"hi\" \\ \n done","kéy":[true,null,{"x":"/"}]}"#,
            Some(r#"{"s":"say \"hi\" \\ \n done","kéy":[true,null,{"x":"/"}]}"#),
        ),
        (r#"  [ "a" , "b" ]  "#, Some(r#"  [ "a" , "b" ]  "#)),
        // A lone surrogate is U+FFFD, as a client decodes it; the rest of
        // its string and the document are still decoded.
        (
            r#"{"q":"\u0073ecret\ud800","r":"\u0041"}"#,
            Some("{\"q\":\"secret\u{fffd}\",\"r\":\"A\"}"),
        ),
        (
            r#""\ud83d\ude00 \udc00x \ud800\n""#,
            Some("\"😀 \u{fffd}x \u{fffd}\\n\""),
        ),
        (r#"{"q":"cut"#, None),
        ("not json", None),
        ("", None),
    ] {
        assert_eq!(super::decoded_document(raw).as_deref(), decoded, "{raw}");
    }
}

/// Every string a pattern rule reads decoded: keys and values in document
/// order, duplicates kept, a lone surrogate as U+FFFD beside a decoded
/// value (a tree would read nothing: `serde_json` refuses the document).
#[test]
fn every_string_is_read_decoded_also_beside_a_lone_surrogate() {
    let raw = r#"{"key":"\u0073k-\u0070roj","z":"\ud800","key":"two","n":[1,"\u0041"]}"#;
    assert!(
        serde_json::from_str::<serde_json::Value>(raw).is_err(),
        "a tree reads nothing"
    );
    assert_eq!(
        super::decoded_strings(raw),
        ["key", "sk-proj", "z", "\u{fffd}", "key", "two", "n", "A"]
    );
    assert!(super::decoded_strings("not json").is_empty());
    assert!(super::decoded_strings("12").is_empty());
    // A literal left open (a cut stream) ends the scan.
    assert_eq!(
        super::decoded_strings(r#"{"a":"\u0041","b":"cu"#),
        ["a", "A", "b"]
    );
}

/// No depth or size keeps an escaped value from being read: past serde's
/// recursion limit, and past the parse budget a tree would be refused at,
/// every literal is still decoded.
#[test]
fn no_depth_or_size_hides_an_escaped_value() {
    let secret = r#""\u0073\u006b-proj""#;
    let deep = format!("{}{secret}{}", "[".repeat(1_000), "]".repeat(1_000));
    assert!(
        serde_json::from_str::<serde_json::Value>(&deep).is_err(),
        "past the limit"
    );
    assert_eq!(super::decoded_strings(&deep), ["sk-proj"]);
    let padded = format!(r#"{{"k":{secret},"pad":[{}0]}}"#, "0,".repeat(400_000));
    assert!(!crate::inference::json_weight::within_budget(
        padded.as_bytes()
    ));
    assert_eq!(super::decoded_strings(&padded), ["k", "sk-proj", "pad"]);
}

#[test]
fn unicode_escape_requires_four_ascii_hex_digits() {
    assert_eq!(super::decoded_strings(r#""\u004a\u004B\u0030""#), ["JK0"]);
    for invalid in [r#""\u+041""#, r#""\u123""#, r#""\u123g""#, r#""\u00é1""#] {
        assert!(
            super::decoded_strings(invalid).is_empty(),
            "invalid escape must not decode: {invalid}"
        );
    }
}
