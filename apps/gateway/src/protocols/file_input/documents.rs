//! The documents a request's references resolved to, on their way from the
//! handler to normalization (#51), and the part type that marks where each
//! one goes.
use crate::inference::error::InferenceError;

/// The part type a resolved document's part is given before normalization
/// takes it: drawn once per process from the OS generator and never sent or
/// shown, so no client can write one. Normalization gives each such part
/// the request's next document ([`Documents::take`]).
static DOCUMENT_PART: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| format!("omg-document-{}", uuid::Uuid::new_v4().simple()));

/// The part type for a resolved document's part (see [`DOCUMENT_PART`]).
pub fn document_part() -> &'static str {
    &DOCUMENT_PART
}

/// The documents a request's references resolved to, in order, until
/// normalization takes them. Set by the handler only (never deserialized).
#[derive(Default)]
pub struct Documents(std::collections::VecDeque<crate::inference::types::DocumentInput>);
impl Documents {
    pub fn push(&mut self, document: crate::inference::types::DocumentInput) {
        self.0.push_back(document);
    }
    /// `None` for a part of any other `kind`; else the next document, as the
    /// part of a user message (a marked part elsewhere, or one more than
    /// was resolved, cannot be made by a client and is refused).
    pub fn take(
        &mut self,
        kind: &str,
        role: crate::inference::types::Role,
    ) -> Option<Result<crate::inference::types::Part, InferenceError>> {
        if kind != DOCUMENT_PART.as_str() {
            return None;
        }
        Some(match (role, self.0.pop_front()) {
            (crate::inference::types::Role::User, Some(document)) => {
                Ok(crate::inference::types::Part::Document(document))
            }
            _ => Err(InferenceError::InvalidRequest),
        })
    }
    /// Every resolved document was taken.
    pub fn finished(&self) -> Result<(), InferenceError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(InferenceError::InvalidRequest)
        }
    }
}
