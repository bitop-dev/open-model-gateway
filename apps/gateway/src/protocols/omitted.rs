//! Documented request options outside a protocol's supported subset, taken
//! only as their own omission (#562). The official SDKs document these
//! options as nullable; a client that sends null asks for nothing the request
//! would not do without it, so the request is served exactly as if the
//! option were absent. A non-null default is taken too only where it states
//! what this gateway does on every route whatever the provider (text output,
//! no log probabilities, no background run): a sampling or penalty default
//! is a provider's, and a local server's or Bedrock model's can differ, so
//! those take null only. Any other
//! value fails the request's parse like any unsupported field (400): an
//! option the gateway does not run is refused, never dropped. Nothing here
//! is kept or forwarded upstream.
use crate::inference::error::InferenceError;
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
/// An option kept as sent (`#[serde(default)] Option<Value>`: absent and
/// null are both `None`), for a route that refuses any other value naming
/// the option rather than failing the parse: `Ok` when it is its omission.
pub(super) fn named<D: Omission>(
    field: &'static str,
    sent: Option<&Value>,
) -> Result<(), InferenceError> {
    match sent {
        Some(value) if !D::omits(value) => Err(InferenceError::InvalidField(field)),
        _ => Ok(()),
    }
}
// Each marker is an empty enum whose `omits` lists the values that mean
// the option's omission.
macro_rules! omissions {
    ($($name:ident: |$v:ident| $omits:expr;)*) => {$(
        pub(super) enum $name {}
        impl Omission for $name {
            fn omits($v: &Value) -> bool {
                $omits
            }
        }
    )*};
}
omissions! {
    // Null only: an option with no default this gateway can stand behind.
    Null: |v| v.is_null();
    // Null or `false` (`logprobs`, `store`, `background`).
    NullOrFalse: |v| v.is_null() || *v == Value::Bool(false);
    // Null or zero (images' `partial_images`: nothing streams, so no
    // partial image is ever sent).
    NullOrZero: |v| v.is_null() || v.as_f64() == Some(0.0);
    // `true` (Chat's `parallel_tool_calls`, which the SDK does not make
    // nullable).
    True: |v| *v == Value::Bool(true);
    // Null or `true` (Responses' `parallel_tool_calls`).
    NullOrTrue: |v| v.is_null() || *v == Value::Bool(true);
    // Null or `"auto"` (`service_tier`: the project's own tier).
    NullOrAuto: |v| v.is_null() || v == "auto";
    // Null or `["text"]` (Chat's `modalities`).
    NullOrText: |v| v.is_null() || v.as_array().is_some_and(|a| a.len() == 1 && a[0] == "text");
    // Null or an empty list (Responses' `include`).
    NullOrEmptyList: |v| v.is_null() || v.as_array().is_some_and(Vec::is_empty);
    // Null or an empty object (Chat's `logit_bias`).
    NullOrEmptyMap: |v| v.is_null() || v.as_object().is_some_and(serde_json::Map::is_empty);
    // `{"type":"text"}` (Chat's `response_format`, which the SDK does not
    // make nullable).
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
        assert!(takes::<NullOrFalse>(json!(false)) && !takes::<NullOrFalse>(json!(true)));
        assert!(!takes::<NullOrFalse>(json!(0)));
        for v in [json!(0), json!(0.0), json!(null)] {
            assert!(takes::<NullOrZero>(v));
        }
        for v in [json!(1), json!(0.5), json!("0"), json!(false)] {
            assert!(!takes::<NullOrZero>(v));
        }
        assert_eq!(named::<Null>("style", None), Ok(()));
        assert_eq!(
            named::<Null>("style", Some(&json!("vivid"))),
            Err(InferenceError::InvalidField("style"))
        );
        assert_eq!(
            named::<NullOrZero>("partial_images", Some(&json!(0))),
            Ok(())
        );
        assert!(takes::<True>(json!(true)) && !takes::<True>(json!(null)));
        assert!(!takes::<True>(json!(false)));
        assert!(takes::<NullOrTrue>(json!(null)) && !takes::<NullOrTrue>(json!(false)));
        assert!(takes::<NullOrAuto>(json!("auto")) && !takes::<NullOrAuto>(json!("flex")));
        assert!(!takes::<NullOrAuto>(json!("AUTO")));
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
