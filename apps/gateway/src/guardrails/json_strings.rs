//! JSON text decoded string by string, as a client decodes it (#844):
//! for detectors reading tool-call arguments. A tree (`serde_json::Value`)
//! drops a duplicate key's first value and fails a whole document on one
//! lone surrogate (which JavaScript and Python accept), on a depth past its
//! recursion limit, or past the parse budget; these read every string, in
//! document order, a lone surrogate as U+FFFD.

/// Whether `raw` is one JSON document within the parse budget.
fn valid(raw: &str) -> bool {
    crate::inference::json_weight::within_budget(raw.as_bytes())
        && serde_json::from_str::<serde::de::IgnoredAny>(raw).is_ok()
}

/// Every string literal of JSON text (keys and values, duplicates kept, in
/// order), decoded as a client decodes it: what pattern rules read beside the
/// raw text. A lenient scan, one pass over the text and never more bytes
/// than it: no document check, so no depth, size or one odd escape keeps an
/// escaped value from being read. In a valid document every quote outside a
/// string opens one, so it reads exactly the document's strings; of text that
/// is not one (a cut stream), it reads the literals it finds, and none past
/// one left open.
pub(crate) fn decoded_strings(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = raw;
    while let Some(open) = rest.find('"') {
        let Some(end) = string_end(&rest[open + 1..]) else {
            break;
        };
        let close = open + 1 + end;
        out.extend(unescaped(&rest[open + 1..close]));
        rest = &rest[close + 1..];
    }
    out
}

/// A JSON document (tool-call arguments) with every string decoded and
/// written again in its shortest JSON form (`\u0041` is `A`, `\/` is `/`; a
/// quote, a backslash and a control character stay escaped), and nothing
/// else changed: keys stay in document order with duplicates kept, numbers
/// as written, so a model detector reads what
/// the client decodes and nothing a tree would drop (a duplicate key's first
/// value, a number past what a float holds). One pass over the text once it
/// is known to be one JSON document within the parse budget; `None` when it
/// is not (or holds a string a client cannot decode either).
pub(crate) fn decoded_document(raw: &str) -> Option<String> {
    if !valid(raw) {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    // In a valid document every quote outside a string opens one.
    while let Some(open) = rest.find('"') {
        out.push_str(&rest[..open]);
        let close = open + 1 + string_end(&rest[open + 1..])?;
        let text = unescaped(&rest[open + 1..close])?;
        out.push_str(&serde_json::to_string(&text).ok()?);
        rest = &rest[close + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// A JSON string's body (between its quotes, already validated) decoded as
/// a client decodes it: a surrogate pair is its character, and a lone
/// surrogate (which JavaScript and Python accept) is U+FFFD, so one odd
/// escape never keeps the rest of the document from being read decoded.
fn unescaped(body: &str) -> Option<String> {
    if !body.as_bytes().contains(&b'\\') {
        return Some(body.to_owned());
    }
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars();
    let hex = |chars: &mut std::str::Chars<'_>| -> Option<u32> {
        let mut value = 0u32;
        for _ in 0..4 {
            let digit = chars.next()?.to_digit(16)?;
            value = (value << 4) | digit;
        }
        Some(value)
    };
    let mut pending: Option<u32> = None;
    while let Some(c) = chars.next() {
        let unit = match c {
            '\\' => match chars.next()? {
                'u' => Some(hex(&mut chars)?),
                e => {
                    out.push(match e {
                        'b' => '\u{8}',
                        'f' => '\u{c}',
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        other => other,
                    });
                    None
                }
            },
            other => {
                if pending.take().is_some() {
                    out.push('\u{fffd}');
                }
                out.push(other);
                continue;
            }
        };
        let Some(unit) = unit else {
            if pending.take().is_some() {
                // A lone high surrogate before a simple escape.
                let last = out.pop();
                out.push('\u{fffd}');
                out.extend(last);
            }
            continue;
        };
        match (pending.take(), unit) {
            (Some(high), 0xDC00..=0xDFFF) => {
                let c = 0x10000 + ((high - 0xD800) << 10) + (unit - 0xDC00);
                out.push(char::from_u32(c)?);
            }
            (high, 0xD800..=0xDBFF) => {
                if high.is_some() {
                    out.push('\u{fffd}');
                }
                pending = Some(unit);
            }
            (high, _) => {
                if high.is_some() {
                    out.push('\u{fffd}');
                }
                out.push(char::from_u32(unit).unwrap_or('\u{fffd}'));
            }
        }
    }
    if pending.is_some() {
        out.push('\u{fffd}');
    }
    Some(out)
}

/// The byte offset of the quote that ends a JSON string whose body is
/// `body` (after its opening quote).
fn string_end(body: &str) -> Option<usize> {
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some(i),
            _ => i += 1,
        }
    }
    None
}

#[cfg(test)]
#[path = "json_strings_tests.rs"]
mod tests;
