use std::fmt;

/// Policy layer that denied admission. Carries no identifiers or amounts.
/// There is no installation scope: installation-wide limits were removed
/// (migration 0026); every limit belongs to a workspace or a key lineage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitScope {
    Workspace,
    ApiKey,
}
impl LimitScope {
    /// The scope of a policy layer of the admitting workspace: the key
    /// lineage layer when it carries a key, otherwise a workspace layer.
    pub fn of<T>(key: Option<T>) -> Self {
        if key.is_some() {
            Self::ApiKey
        } else {
            Self::Workspace
        }
    }
}

/// A bounded request-field identifier, not a value or a serde diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldName {
    bytes: [u8; 64],
    len: u8,
}
impl FieldName {
    pub fn parse(name: &str) -> Option<Self> {
        if name.is_empty()
            || name.len() > 64
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return None;
        }
        let mut bytes = [0; 64];
        bytes[..name.len()].copy_from_slice(name.as_bytes());
        Some(Self {
            bytes,
            len: name.len() as u8,
        })
    }
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..self.len as usize]).unwrap_or_default()
    }
    /// A fixed name, checked as [`Self::parse`] checks one. Meant for
    /// constants, where an invalid name fails the build.
    pub const fn from_static(name: &'static str) -> Self {
        let src = name.as_bytes();
        assert!(!src.is_empty() && src.len() <= 64, "field name length");
        let mut bytes = [0; 64];
        let mut i = 0;
        while i < src.len() {
            assert!(
                src[i].is_ascii_alphanumeric() || src[i] == b'_',
                "field name character"
            );
            bytes[i] = src[i];
            i += 1;
        }
        Self {
            bytes,
            len: src.len() as u8,
        }
    }
}

/// `Retry-After` of [`InferenceError::ScopeBusy`]: about the time a scope's
/// queue behind a short stall takes to drain once it ends.
pub const SCOPE_BUSY_RETRY_SECONDS: u32 = 2;

/// Seconds a client should wait before retrying a request whose guardrail
/// scan could not run now.
pub const GUARDRAIL_RETRY_SECONDS: u32 = 1;

/// Safe errors only. Never embed upstream bodies, URLs, credentials or prompts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InferenceError {
    InvalidRequest,
    /// Static, reviewed field names only; never client values or upstream text.
    InvalidField(&'static str),
    UnknownField(FieldName),
    ContextLength,
    Overloaded,
    /// The key is no longer valid (revoked, disabled, expired, its user,
    /// membership, service account or workspace no longer active), found by a
    /// live re-check after authentication (for example a per-replica key
    /// cache hit just before invalidation arrived). Rendered exactly like the
    /// authentication layer's refusal of an unknown key (HTTP 401
    /// `authentication_error`), never as `model_not_found`.
    Unauthenticated,
    ModelUnavailable,
    Unsupported,
    Configuration,
    Busy,
    /// Admission waited longer than its bound (`governance::ADMISSION_LOCK_WAIT`)
    /// for the scope rows it must lock, so it ended before anything existed:
    /// no reservation, no counter or hold, no upstream call. Transient: an HTTP 503 with
    /// `Retry-After` ([`SCOPE_BUSY_RETRY_SECONDS`]); gateway-run batch lines
    /// retry it with their backoff. Never failed over: every route of the
    /// scope locks the same rows.
    ScopeBusy,
    /// Admission would exceed a budget (in its current day/week/month window) at this scope.
    BudgetExceeded(LimitScope),
    /// Unresolved unbounded-cost usage blocks budgeted admission at this scope.
    UnresolvedUsage(LimitScope),
    /// The pinned price's per-attempt token reservation (input ceiling plus
    /// output reservation) alone exceeds a tokens-per-minute limit at this
    /// scope, so the request can never be admitted until configuration changes.
    TokenReservationExceedsLimit(LimitScope),
    /// The pinned pricing-v3 price cannot bound this attempt's cost (a meter
    /// it may use has no line, is explicitly unknown, or has no `max_units`),
    /// so no budget can be enforced. A configuration problem, never a budget
    /// denial; refused before dispatch whenever a budget applies.
    PriceUnbounded,
    /// An image edit, and no route that can serve it has a latest price
    /// that rates image input tokens (a v3 `input_image_tokens` line): its
    /// image tokens could not be valued, so it is refused before admission.
    /// A configuration problem the message names the remedy for.
    ImageEditNotPriced,
    /// The "jobs at once" limit (concurrent active video/batch jobs) at this
    /// scope is reached. Retryable once a job finishes or is cancelled.
    JobLimitExceeded(LimitScope),
    /// Every route that could serve the model is in its circuit-breaker
    /// cooldown after consecutive provider failures. Transient: retry after
    /// the carried number of seconds (at least 1). The model exists; this is
    /// never reported as `model_not_found`.
    RouteCoolingDown(u32),
    /// Every route that could serve the model is drained by an operator
    /// (`routing::drain`). Transient, as a cooldown is, and never
    /// `model_not_found`; `Retry-After` only for a drain that ends soon. The
    /// operator's reason is never part of it.
    RouteDrained(Option<u32>),
    Timeout,
    UpstreamRejected,
    UpstreamUnavailable,
    InvalidUpstream,
    Storage,
    /// A guardrail refused the request before admission (nothing was
    /// reserved or sent): ids and fixed codes only, never matched text.
    Guardrail(crate::guardrails::enforce::Refusal),
    /// The guardrail step could not run now (no scan slot was free in time,
    /// or the workspace's policy could not be read): nothing was inspected,
    /// reserved or sent. Retryable after the indicated delay.
    GuardrailUnavailable,
    /// This key's guardrail refusals reached the per-replica limit for the
    /// current minute: refused before any scan. Retryable after the
    /// indicated seconds.
    GuardrailThrottled(u32),
}

impl InferenceError {
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidRequest | Self::InvalidField(_) | Self::UnknownField(_) => {
                "invalid_request_error"
            }
            Self::ContextLength => "context_length_exceeded",
            Self::Overloaded => "overloaded_error",
            Self::Unauthenticated => "authentication_error",
            Self::ModelUnavailable => "model_not_found",
            Self::Unsupported => "unsupported_capability",
            Self::Configuration => "provider_configuration_error",
            Self::PriceUnbounded => "price_unbounded",
            Self::ImageEditNotPriced => "image_edit_not_priced",
            Self::Busy => "rate_limit_error",
            Self::ScopeBusy => "scope_busy",
            Self::BudgetExceeded(_) => "budget_exceeded",
            Self::UnresolvedUsage(_) => "unresolved_usage",
            Self::TokenReservationExceedsLimit(_) => "token_reservation_exceeds_limit",
            Self::JobLimitExceeded(_) => "job_limit_exceeded",
            Self::RouteCoolingDown(_) | Self::RouteDrained(_) => "model_temporarily_unavailable",
            Self::Timeout => "timeout_error",
            Self::UpstreamRejected => "upstream_rejected",
            Self::UpstreamUnavailable => "upstream_unavailable",
            Self::InvalidUpstream => "invalid_upstream_response",
            Self::Storage => "accounting_unavailable",
            Self::Guardrail(r) => match r.kind {
                crate::guardrails::enforce::RefusalKind::InputBlocked => "guardrail_input_blocked",
                crate::guardrails::enforce::RefusalKind::DetectorFailed => {
                    "guardrail_detector_failed"
                }
                crate::guardrails::enforce::RefusalKind::NotSupported => "guardrail_not_supported",
                crate::guardrails::enforce::RefusalKind::Unavailable => "guardrail_unavailable",
                crate::guardrails::enforce::RefusalKind::InputTooLarge => {
                    "guardrail_input_too_large"
                }
                crate::guardrails::enforce::RefusalKind::OutputBlocked => {
                    "guardrail_output_blocked"
                }
                crate::guardrails::enforce::RefusalKind::OutputTooLarge => {
                    "guardrail_output_too_large"
                }
            },
            Self::GuardrailUnavailable => "guardrail_unavailable",
            Self::GuardrailThrottled(_) => "guardrail_rate_limited",
        }
    }
    /// Budget/accounting denials are not transient; SDKs must not auto-retry them.
    pub fn is_budget_denial(self) -> bool {
        matches!(self, Self::BudgetExceeded(_) | Self::UnresolvedUsage(_))
    }
    /// Permanent capability/admission refusals (`x-should-retry: false`).
    pub fn is_non_retryable_denial(self) -> bool {
        self.is_budget_denial()
            || matches!(
                self,
                Self::Unsupported
                    | Self::InvalidField(_)
                    | Self::UnknownField(_)
                    | Self::ContextLength
                    | Self::TokenReservationExceedsLimit(_)
                    | Self::PriceUnbounded
                    | Self::ImageEditNotPriced
            )
            // A guardrail decision does not change on retry, and a retry
            // would run the detectors again; an unavailable scan of the input
            // may succeed. An output refusal comes after the response was
            // generated and charged: a retry would generate (and charge) it
            // again, so none is ever invited.
            || matches!(self, Self::Guardrail(r) if r.output || r.kind != crate::guardrails::enforce::RefusalKind::Unavailable)
    }
    /// Seconds a client should wait before retrying (`Retry-After`), if known.
    pub fn retry_after_seconds(self) -> Option<u32> {
        match self {
            Self::RouteCoolingDown(seconds) => Some(seconds.max(1)),
            Self::RouteDrained(seconds) => seconds.map(|s| s.max(1)),
            Self::ScopeBusy => Some(SCOPE_BUSY_RETRY_SECONDS),
            Self::GuardrailUnavailable => Some(GUARDRAIL_RETRY_SECONDS),
            Self::Guardrail(r)
                if r.kind == crate::guardrails::enforce::RefusalKind::Unavailable && !r.output =>
            {
                Some(GUARDRAIL_RETRY_SECONDS.max(r.retry_after))
            }
            Self::GuardrailThrottled(seconds) => Some(seconds.max(1)),
            _ => None,
        }
    }
    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidRequest => "Invalid or unsupported chat request fields",
            Self::InvalidField(field) => field,
            Self::UnknownField(_) => "Unknown request field",
            Self::ContextLength => "prompt is too long",
            Self::Overloaded => "The provider is overloaded",
            // The authentication layer's message (`http::unauthorized`).
            Self::Unauthenticated => "Invalid or missing API key",
            Self::ModelUnavailable => "Model not found or not available to this workspace",
            Self::Unsupported => "No registered deployment supports the requested capabilities",
            Self::Configuration => "Provider configuration is unavailable",
            Self::PriceUnbounded => {
                "The model's price cannot bound this request's cost (a meter it may use is unknown or has no per-request maximum), so budgeted keys cannot use it until a Platform Admin publishes a complete price"
            }
            Self::ImageEditNotPriced => {
                "No route of this model prices image input tokens, so image edits are refused: a Platform Admin must publish a price with an input_image_tokens line, with an input token limit sized for the images"
            }
            Self::Busy => "Gateway or provider concurrency/rate limit reached",
            Self::ScopeBusy => {
                "This workspace's or API key's accounting is busy; nothing was admitted or sent. Retry after the indicated delay"
            }
            Self::BudgetExceeded(LimitScope::ApiKey) => {
                "Budget for this API key would be exceeded in its current period"
            }
            Self::BudgetExceeded(LimitScope::Workspace) => {
                "Budget for this workspace would be exceeded in its current period"
            }
            Self::UnresolvedUsage(LimitScope::ApiKey) => {
                "Unresolved usage with unbounded cost blocks budgeted admission for this API key until reconciled"
            }
            Self::UnresolvedUsage(LimitScope::Workspace) => {
                "Unresolved usage with unbounded cost blocks budgeted admission for this workspace until reconciled"
            }
            Self::TokenReservationExceedsLimit(LimitScope::ApiKey) => {
                "The model's input+output token ceiling exceeds this API key's tokens-per-minute limit; lower the price ceilings or raise the limit"
            }
            Self::TokenReservationExceedsLimit(LimitScope::Workspace) => {
                "The model's input+output token ceiling exceeds this workspace's tokens-per-minute limit; lower the price ceilings or raise the limit"
            }
            Self::JobLimitExceeded(LimitScope::ApiKey) => {
                "Too many jobs are running for this API key (jobs at once limit); wait for one to finish or cancel one"
            }
            Self::JobLimitExceeded(LimitScope::Workspace) => {
                "Too many jobs are running for this workspace (jobs at once limit); wait for one to finish or cancel one"
            }
            Self::RouteCoolingDown(_) => {
                "The model is temporarily unavailable after repeated provider failures; retry after the indicated delay"
            }
            Self::RouteDrained(_) => {
                "The model is temporarily unavailable: its routes are paused for maintenance; retry later"
            }
            Self::Timeout => "Inference deadline exceeded",
            Self::UpstreamRejected => "The provider rejected the request",
            Self::UpstreamUnavailable => "The provider is unavailable",
            Self::InvalidUpstream => "The provider returned an invalid or incomplete response",
            Self::Storage => "Inference accounting is unavailable",
            Self::Guardrail(r) if r.output => match r.kind {
                crate::guardrails::enforce::RefusalKind::DetectorFailed => {
                    "The response was generated and charged, but a guardrail detector could not check it and its rule fails closed, so it was not delivered; error.guardrail names the rule"
                }
                crate::guardrails::enforce::RefusalKind::Unavailable => {
                    "The response was generated and charged, but a guardrail rule that holds it could not check it, so it was not delivered; error.guardrail names the rule"
                }
                crate::guardrails::enforce::RefusalKind::OutputTooLarge => {
                    "The response is larger than a fail-closed guardrail rule checks; it was not delivered in full (the provider's work is charged); error.guardrail names the rule"
                }
                // Refused before anything was sent (a native batch, whose
                // results this release never reads): nothing was generated.
                crate::guardrails::enforce::RefusalKind::NotSupported => {
                    "A guardrail rule holds this request's output until it is checked, but this release never reads it (a native batch's results); nothing was sent. Run the batch in the gateway (metadata.omg_mode=gateway); error.guardrail names the rule"
                }
                _ => {
                    "The response was blocked by a guardrail policy (the provider's work is charged); error.guardrail names the rule and the category"
                }
            },
            Self::Guardrail(r) => match r.kind {
                crate::guardrails::enforce::RefusalKind::InputBlocked
                | crate::guardrails::enforce::RefusalKind::OutputBlocked
                | crate::guardrails::enforce::RefusalKind::OutputTooLarge => {
                    "Blocked by a guardrail policy; error.guardrail names the rule and the category"
                }
                crate::guardrails::enforce::RefusalKind::DetectorFailed => {
                    "A guardrail detector could not run and its rule fails closed; error.guardrail names the rule"
                }
                crate::guardrails::enforce::RefusalKind::NotSupported => {
                    "A guardrail policy enforces on this request, but it cannot be inspected: it holds an image, audio or an encoded document, or it is a request this release never reads (image generation, transcription, a realtime session, a native batch); nothing was matched; error.guardrail names the rule"
                }
                crate::guardrails::enforce::RefusalKind::Unavailable => {
                    "A guardrail rule could not finish inspecting the request now; nothing was sent. Retry after the indicated delay"
                }
                crate::guardrails::enforce::RefusalKind::InputTooLarge => {
                    "The request's new content is larger than a guardrail detector reads, and its rule fails closed; nothing was sent; error.guardrail names the rule"
                }
            },
            Self::GuardrailUnavailable => {
                "Guardrail inspection is busy or unavailable; nothing was inspected or sent. Retry after the indicated delay"
            }
            Self::GuardrailThrottled(_) => {
                "Too many requests from this API key were refused by guardrails; retry after the indicated delay"
            }
        }
    }
}

impl fmt::Display for InferenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}
impl std::error::Error for InferenceError {}
