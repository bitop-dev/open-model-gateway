//! Documented request options outside a protocol's supported subset, taken
//! only as their own omission (#562). The official SDKs document these
//! options as nullable, or with a fixed default; a client that sends null,
//! or that default, asks for nothing the request would not do without it, so
//! the request is served exactly as if the option were absent. Any other
//! value fails the request's parse like any unsupported field (400): an
//! option the gateway does not run is refused, never dropped. Nothing here
//! is kept or forwarded upstream.
use serde::{Deserialize, Deserializer, de::Error};
use serde_json::Value;
use std::marker::PhantomData;

/// An option sent as its own omission: `#[serde(default)]` for absence, and
/// `D` says which values mean the same as absence.
pub(super) struct Omitted<D>(PhantomData<D>);
impl<D> Default for Omitted<D> {
    fn default() -> Self {
        Self(PhantomData)
    }
}
/// The values of an option that mean its omission.
pub(super) trait Omission {
    fn omits(value: &Value) -> bool;
}
impl<'de, D: Omission> Deserialize<'de> for Omitted<D> {
    fn deserialize<De: Deserializer<'de>>(deserializer: De) -> Result<Self, De::Error> {
        if D::omits(&Value::deserialize(deserializer)?) {
            Ok(Self::default())
        } else {
            Err(De::Error::custom("an option this gateway does not run"))
        }
    }
}
macro_rules! omissions {
    ($($(#[$doc:meta])* $name:ident: |$v:ident| $omits:expr;)*) => {$(
        $(#[$doc])*
        pub(super) enum $name {}
        impl Omission for $name {
            fn omits($v: &Value) -> bool {
                $omits
            }
        }
    )*};
}
omissions! {
    /// Null only: an option with no documented default value.
    Null: |v| v.is_null();
    /// Null or 0 (penalties).
    NullOrZero: |v| v.is_null() || v.as_f64() == Some(0.0);
    /// Null or 1 (`top_p`).
    NullOrOne: |v| v.is_null() || v.as_f64() == Some(1.0);
    /// Null or `false` (`logprobs`, `store`, `background`).
    NullOrFalse: |v| v.is_null() || *v == Value::Bool(false);
    /// `true` (Chat's `parallel_tool_calls`, which the SDK does not make
    /// nullable).
    True: |v| *v == Value::Bool(true);
    /// Null or `true` (Responses' `parallel_tool_calls`).
    NullOrTrue: |v| v.is_null() || *v == Value::Bool(true);
    /// Null or `"auto"` (`service_tier`: the project's own tier).
    NullOrAuto: |v| v.is_null() || v == "auto";
    /// Null or `"disabled"` (Responses' `truncation`).
    NullOrDisabled: |v| v.is_null() || v == "disabled";
    /// Null or `["text"]` (Chat's `modalities`).
    NullOrText: |v| v.is_null() || v.as_array().is_some_and(|a| a.len() == 1 && a[0] == "text");
    /// Null or an empty list (Responses' `include`).
    NullOrEmptyList: |v| v.is_null() || v.as_array().is_some_and(Vec::is_empty);
    /// Null or an empty object (Chat's `logit_bias`).
    NullOrEmptyMap: |v| v.is_null() || v.as_object().is_some_and(serde_json::Map::is_empty);
    /// `{"type":"text"}` (Chat's `response_format`, which the SDK does not
    /// make nullable).
    TextFormat: |v| v.as_object().is_some_and(|o| o.len() == 1 && o.get("type").is_some_and(|t| t == "text"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn takes<D: Omission>(value: Value) -> bool {
        serde_json::from_value::<Omitted<D>>(value).is_ok()
    }

    #[test]
    fn only_the_omission_values_parse() {
        assert!(takes::<Null>(json!(null)));
        for v in [json!(0), json!(""), json!({}), json!(false)] {
            assert!(!takes::<Null>(v));
        }
        for v in [json!(null), json!(0), json!(0.0), json!(-0.0)] {
            assert!(takes::<NullOrZero>(v));
        }
        for v in [json!(0.1), json!("0"), json!(false), json!([0])] {
            assert!(!takes::<NullOrZero>(v));
        }
        assert!(takes::<NullOrOne>(json!(1)) && takes::<NullOrOne>(json!(1.0)));
        assert!(!takes::<NullOrOne>(json!(0.99)) && !takes::<NullOrOne>(json!(true)));
        assert!(takes::<NullOrFalse>(json!(false)) && !takes::<NullOrFalse>(json!(true)));
        assert!(!takes::<NullOrFalse>(json!(0)));
        assert!(takes::<True>(json!(true)) && !takes::<True>(json!(null)));
        assert!(!takes::<True>(json!(false)));
        assert!(takes::<NullOrTrue>(json!(null)) && !takes::<NullOrTrue>(json!(false)));
        assert!(takes::<NullOrAuto>(json!("auto")) && !takes::<NullOrAuto>(json!("flex")));
        assert!(!takes::<NullOrAuto>(json!("AUTO")));
        assert!(
            takes::<NullOrDisabled>(json!("disabled")) && !takes::<NullOrDisabled>(json!("auto"))
        );
        assert!(takes::<NullOrText>(json!(["text"])));
        for v in [
            json!([]),
            json!(["text", "audio"]),
            json!(["audio"]),
            json!("text"),
        ] {
            assert!(!takes::<NullOrText>(v));
        }
        for v in [json!(null), json!([])] {
            assert!(takes::<NullOrEmptyList>(v));
        }
        for v in [json!({}), json!(["x"]), json!("")] {
            assert!(!takes::<NullOrEmptyList>(v));
        }
        for v in [json!(null), json!({})] {
            assert!(takes::<NullOrEmptyMap>(v));
        }
        for v in [json!([]), json!({"1": 2}), json!("")] {
            assert!(!takes::<NullOrEmptyMap>(v));
        }
        assert!(takes::<TextFormat>(json!({"type": "text"})));
        for v in [
            json!(null),
            json!({"type": "json_object"}),
            json!({"type": "text", "x": 1}),
        ] {
            assert!(!takes::<TextFormat>(v));
        }
    }
}
