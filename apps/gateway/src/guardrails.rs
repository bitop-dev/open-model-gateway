//! Guardrails (docs/guardrails-design.md): rules that inspect request text
//! before it reaches a provider.
//!
//! Phase 1 (#840): rule storage in three layers, tighten-only composition and
//! the management API; the pattern detector (built-in secret shapes and
//! custom patterns); and input enforcement in the engine for generation and
//! embeddings, with monitor and block, recorded in `guardrail_events`. Phase 2
//! (#841): personal data, redaction and content a rule cannot read. Phase 3
//! (#842): the output monitor (`output`, `enforce::output`), which reads a
//! delivered attempt's output after the response and never changes it.
pub mod detector;
pub mod enforce;
pub mod json_strings;
pub mod judge;
pub mod limits;
pub mod model;
pub mod output;
pub mod patterns;
pub mod personal;
pub mod policy;
pub mod secrets;
pub mod shared;
pub mod stop;
pub mod stored;
pub mod systemone;
pub mod view;
pub mod write;

/// The char boundary at or after `i`.
fn boundary_up(text: &str, mut i: usize) -> usize {
    while i < text.len() && !text.is_char_boundary(i) {
        i += 1;
    }
    i
}
