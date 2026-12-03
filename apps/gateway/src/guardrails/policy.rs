//! The guardrail policy model (docs/guardrails-design.md §5): rules, layers,
//! what phase 1 accepts on write, and tighten-only composition.
//!
//! A rule set belongs to one layer: the workspace-type default, a platform
//! per-workspace override that replaces it, or the workspace's local layer.
//! The effective policy is the platform layer's rules (the override when one
//! exists, else the type default) plus the local layer's rules. Every rule runs
//! on its own and the strictest outcome wins, so a local rule can only add
//! protection. A local *tightening entry* names a platform rule and makes some
//! of its fields stricter; composition takes the stricter of the two values for
//! each field, so an entry written against an older platform rule never makes
//! the current one weaker. Nothing is dropped silently: a rule that cannot run
//! is listed with an `inactive_reason`.
use std::collections::{BTreeMap, BTreeSet, HashSet};

use uuid::Uuid;

pub use super::view::{detectors_json, effective_json, rule_json};
pub use super::write::{Expected, LayerIn, WriteContext, validate};

/// Most entries (rules and tightening entries) in one layer.
pub const MAX_RULES: usize = 50;
/// Most custom patterns in one layer, and their size.
pub const MAX_PATTERNS: usize = 50;
pub const MAX_PATTERN_BYTES: usize = 512;

macro_rules! names {
    ($name:ident { $($variant:ident = $text:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name { $($variant),+ }
        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }
            pub fn parse(value: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|v| v.as_str() == value)
            }
        }
    };
}

names!(Layer {
    TypeDefault = "type_default",
    WorkspaceOverride = "workspace_override",
    WorkspaceLocal = "workspace_local",
});
names!(DetectorKind {
    Pattern = "pattern",
    Systemone = "systemone",
    LlmJudge = "llm_judge",
    External = "external",
});
names!(Protection {
    Secrets = "secrets",
    PersonalData = "personal_data",
    Moderation = "moderation",
    OutputDlp = "output_dlp",
    PromptInjection = "prompt_injection",
    Custom = "custom",
});
names!(Category {
    Secret = "secret",
    PersonalData = "personal_data",
    Moderation = "moderation",
    PromptInjection = "prompt_injection",
    Custom = "custom",
});
// The personal-data kinds a rule of category `personal_data` looks for
// (`super::personal::KINDS` says what each matches). A rule names its kinds
// explicitly, so adding a kind never changes what an existing rule looks for.
names!(Kind {
    Email = "email",
    Phone = "phone",
    Card = "card",
    Iban = "iban",
    UsSsn = "us_ssn",
    Ip = "ip",
});
// Ordered weakest to strictest.
names!(InputAction {
    Off = "off",
    Monitor = "monitor",
    Redact = "redact",
    Block = "block",
});
names!(RedactScope {
    UserText = "user_text",
    LatestUserTurn = "latest_user_turn",
    All = "all",
});
// Ordered weakest to strictest.
names!(OutputMode {
    Off = "off",
    Monitor = "monitor",
    Stop = "stop",
    Block = "block",
});
// Ordered weakest to strictest.
names!(OnError {
    FailOpen = "fail_open",
    FailClosed = "fail_closed",
});
names!(Workload {
    Generation = "generation",
    Embeddings = "embeddings",
    Rerank = "rerank",
    Systemone = "systemone",
    AudioSpeech = "audio_speech",
    Images = "images",
    AudioTranscriptions = "audio_transcriptions",
    Realtime = "realtime",
});
// Ordered weakest to strictest.
names!(Uninspectable {
    Allow = "allow",
    Deny = "deny",
});
// What a model detector reads of a generation request (#843): its new
// content (after the last assistant turn, the default) or every user and
// tool text. `all` is the stricter value: a client writes its own history,
// so only `all` judges text a client placed before an assistant turn.
names!(DetectorScope {
    NewContent = "new_content",
    All = "all",
});

/// Where a detector sends the text it inspects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Egress {
    /// Nothing leaves the gateway.
    Local,
    /// A model the gateway serves.
    Model,
    /// An external service.
    Service,
}
impl Egress {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Model => "model",
            Self::Service => "service",
        }
    }
}
impl DetectorKind {
    pub fn egress(self) -> Egress {
        match self {
            Self::Pattern => Egress::Local,
            Self::Systemone | Self::LlmJudge => Egress::Model,
            Self::External => Egress::Service,
        }
    }
    /// A detector model the gateway serves decides (a model rule).
    pub fn model(self) -> bool {
        self.egress() == Egress::Model
    }
    /// The protocol a model rule's detector model must serve (`None`: not a
    /// model detector): System One's own, or chat for the judge, which asks
    /// with a forced tool call (every chat adapter takes tools; the catalog
    /// records no finer capability).
    pub fn model_protocol(self) -> Option<&'static str> {
        match self {
            Self::Systemone => Some("systemone"),
            Self::LlmJudge => Some("chat_completions"),
            Self::Pattern | Self::External => None,
        }
    }
    /// The output modes this detector runs: a tightening to another is
    /// refused at write, and one stored before does not apply.
    pub fn output_modes(self) -> &'static [OutputMode] {
        match self {
            Self::Pattern => available::OUTPUT_MODES,
            Self::Systemone | Self::LlmJudge => available::MODEL_WRITE_OUTPUT_MODES,
            Self::External => &[],
        }
    }
    /// The input actions this detector takes: a tightening to another is
    /// refused at write, and one stored before does not apply.
    pub fn input_actions(self) -> &'static [InputAction] {
        match self {
            Self::Pattern => available::INPUT_ACTIONS,
            Self::Systemone => available::systemone::INPUT_ACTIONS,
            Self::LlmJudge => available::judge::INPUT_ACTIONS,
            Self::External => &[],
        }
    }
    /// The default threshold (thousandths) of a scoring detector (`None` for
    /// detectors without a built-in scoring default).
    pub fn default_threshold(self) -> Option<Threshold> {
        match self {
            Self::Systemone => Some(super::systemone::DEFAULT_THRESHOLD),
            Self::LlmJudge => Some(super::judge::DEFAULT_THRESHOLD),
            Self::Pattern | Self::External => None,
        }
    }
}

/// What this release can enforce. The pattern detector, in every layer, for
/// secrets, personal data (#841) and custom patterns: monitor, redact
/// (generation only) and block on input, `OUTPUT_MODES` on output. The
/// model detectors of `MODEL_WRITES`, in platform layers only, each with
/// its own module's input actions and `MODEL_WRITE_OUTPUT_MODES` on output.
/// Generation and embeddings are read; images, transcription and realtime are
/// never read, so a rule naming them decides on content it cannot inspect
/// (`uninspectable`: refuse it, or let it through recorded as skipped). A
/// rule that needs more is refused on write (`guardrail_detector_unavailable`),
/// never stored and ignored.
pub mod available {
    use super::*;
    pub const DETECTORS: &[DetectorKind] = &[DetectorKind::Pattern];
    /// The model detectors a platform layer's write may name (#843, #844):
    /// their rules are the platform's, and a workspace may only tighten one.
    pub const MODEL_WRITES: &[DetectorKind] = &[DetectorKind::Systemone, DetectorKind::LlmJudge];
    /// The output modes a model rule is written with, and tightened to: what
    /// a stored one runs (`write::runnable`). A model judges the whole output
    /// once, after it is generated, so it never runs `stop`.
    pub const MODEL_WRITE_OUTPUT_MODES: &[OutputMode] =
        &[OutputMode::Off, OutputMode::Monitor, OutputMode::Block];
    pub const PROTECTIONS: &[Protection] = &[
        Protection::Secrets,
        Protection::PersonalData,
        Protection::Custom,
    ];
    pub const CATEGORIES: &[Category] =
        &[Category::Secret, Category::PersonalData, Category::Custom];
    pub const INPUT_ACTIONS: &[InputAction] = &[
        InputAction::Off,
        InputAction::Monitor,
        InputAction::Redact,
        InputAction::Block,
    ];
    /// Output rules run on generation output only: monitor after the
    /// response (#842); stop and block hold it back until it is read (#845).
    pub const OUTPUT_MODES: &[OutputMode] = &[
        OutputMode::Off,
        OutputMode::Monitor,
        OutputMode::Stop,
        OutputMode::Block,
    ];
    pub const WORKLOADS: &[Workload] = &[
        Workload::Generation,
        Workload::Embeddings,
        Workload::Images,
        Workload::AudioTranscriptions,
        Workload::Realtime,
    ];
    pub const UNINSPECTABLE: &[Uninspectable] = &[Uninspectable::Allow, Uninspectable::Deny];
    /// What a System One rule may look for and do on input (#843): its fixed
    /// questions' categories (`guardrails::systemone::question`), monitor or
    /// block. Its output modes are `MODEL_WRITE_OUTPUT_MODES`. It needs its
    /// detector model (`reference`).
    pub mod systemone {
        use super::super::*;
        pub const PROTECTIONS: &[Protection] = &[
            Protection::Moderation,
            Protection::PromptInjection,
            Protection::PersonalData,
        ];
        pub const CATEGORIES: &[Category] = &[
            Category::Moderation,
            Category::PromptInjection,
            Category::PersonalData,
        ];
        pub const INPUT_ACTIONS: &[InputAction] =
            &[InputAction::Off, InputAction::Monitor, InputAction::Block];
        /// The category a System One protection is about.
        pub fn category(protection: Protection) -> Option<Category> {
            Some(match protection {
                Protection::Moderation => Category::Moderation,
                Protection::PromptInjection => Category::PromptInjection,
                Protection::PersonalData => Category::PersonalData,
                _ => return None,
            })
        }
    }
    /// What an LLM-judge rule may be, with the built-in rubrics
    /// (`guardrails::judge::rubric`).
    pub mod judge {
        use super::super::*;
        pub const PROTECTIONS: &[Protection] = &[
            Protection::Moderation,
            Protection::PromptInjection,
            Protection::PersonalData,
        ];
        pub const CATEGORIES: &[Category] = &[
            Category::Moderation,
            Category::PromptInjection,
            Category::PersonalData,
        ];
        pub const INPUT_ACTIONS: &[InputAction] =
            &[InputAction::Off, InputAction::Monitor, InputAction::Block];
        /// The category a judge protection is about.
        pub fn category(protection: Protection) -> Option<Category> {
            super::systemone::category(protection)
        }
    }
}

/// A threshold in thousandths (0..=1000), for detectors that score.
pub type Threshold = u16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detector {
    pub kind: DetectorKind,
    pub categories: BTreeSet<Category>,
    /// Custom patterns (category `custom` only): configuration, never matched text.
    pub patterns: Vec<String>,
    /// Personal-data kinds (category `personal_data` only, at least one).
    pub kinds: BTreeSet<Kind>,
    /// A model rule's detector model (its public name); a later phase's
    /// detector service.
    pub reference: Option<String>,
    /// What a model rule reads (`None`: its new content, or not a model rule).
    pub scope: Option<DetectorScope>,
    /// An LLM-judge rule's own rubric (category `custom` only, 0105):
    /// configuration, like custom patterns.
    pub rubric: Option<String>,
}
impl Detector {
    /// A detector as a write describes it: no model or rubric (the write
    /// path names neither yet).
    pub fn written(
        kind: DetectorKind,
        categories: BTreeSet<Category>,
        patterns: Vec<String>,
        kinds: BTreeSet<Kind>,
    ) -> Self {
        Self {
            kind,
            categories,
            patterns,
            kinds,
            reference: None,
            scope: None,
            rubric: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub name: String,
    pub protection: Protection,
    pub detector: Detector,
    pub input_action: InputAction,
    pub redact_scope: RedactScope,
    pub output_mode: OutputMode,
    pub threshold: Option<Threshold>,
    pub on_error: OnError,
    pub timeout_ms: Option<u32>,
    pub workloads: BTreeSet<Workload>,
    pub uninspectable: Uninspectable,
}

/// A local entry that makes a platform rule stricter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tightening {
    pub input_action: Option<InputAction>,
    pub output_mode: Option<OutputMode>,
    pub on_error: Option<OnError>,
    pub threshold: Option<Threshold>,
    /// Only `deny`: `allow` is never stricter than a platform rule's value.
    pub uninspectable: Option<Uninspectable>,
    /// Only `all`, of a model rule: `new_content` is never stricter.
    pub scope: Option<DetectorScope>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    Rule(Box<Rule>),
    Tightens(Uuid, Tightening),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredRule {
    pub id: Uuid,
    pub entry: Entry,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSet {
    pub id: Uuid,
    pub layer: Layer,
    pub revision: i64,
    /// Platform layers only.
    pub local_only: Option<bool>,
    pub rules: Vec<StoredRule>,
}

/// Why a write is refused. Each maps to one management error; none carries a
/// pattern or any other content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A malformed body (plain 400).
    Invalid,
    /// 400 `guardrail_detector_unavailable`: needs a later phase.
    DetectorUnavailable,
    /// 403 `guardrail_egress_not_allowed`.
    EgressNotAllowed,
    /// 403 `guardrail_loosen_not_allowed`, naming the platform rule.
    LoosenNotAllowed(Uuid),
    /// 400 `guardrail_pattern_invalid`: does not compile within the limits.
    PatternInvalid,
    /// 400 `guardrail_pattern_unbounded`: a `stop` rule's custom pattern can
    /// match more than its window holds (`guardrails::stop::fits`).
    PatternUnbounded,
    /// 400 `guardrail_redact_generation_only`: redaction rewrites the text a
    /// generation request sends; other workloads cannot be redacted.
    RedactGenerationOnly,
    /// 400 `guardrail_detector_unavailable`, naming the field a model rule
    /// cannot have (#843).
    DetectorField(DetectorField),
    /// 400 `guardrail_detector_unavailable`, naming a stored rule this API
    /// cannot write back, which the PUT would drop.
    Unwritable(Uuid),
}

/// The field of a model rule's write that is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DetectorField {
    /// `detector.model`: missing, unknown, disabled or without the detector's
    /// protocol.
    Model,
    /// `detector.categories`: one the detector has no question for.
    Categories,
    /// `detector.kind`: a model detector in a workspace's own layer.
    Kind,
    /// `input.action`: an action the rule's detector does not take.
    InputAction,
    /// `output.mode`: an output mode the rule's detector does not run.
    OutputMode,
    /// `detector.scope` or `scope`: on a rule that is not a model rule.
    Scope,
    /// `detector.rubric`: on a rule that is not an LLM-judge rule of
    /// category `custom` alone, or not a valid rubric (one line of 1 to
    /// 2,000 characters, `judge::valid_rubric`).
    Rubric,
}

/// The rule with a tightening entry applied: the stricter value of each field.
pub fn tighten(base: &Rule, t: &Tightening) -> Rule {
    let mut r = base.clone();
    // Redact rewrites generation requests only: a tightening to redact of a
    // rule that has since come to cover another workload no longer applies
    // (the rule runs as the platform set it, never as one this release
    // cannot run), and the dashboard marks the entry.
    let redacts_elsewhere = t.input_action == Some(InputAction::Redact)
        && base.workloads.iter().any(|w| *w != Workload::Generation);
    // Likewise a tightening to an action the rule's detector does not take
    // (redact of a model rule): the rule runs as the platform set it.
    let foreign = t
        .input_action
        .is_some_and(|a| !base.detector.kind.input_actions().contains(&a));
    if let Some(a) = t.input_action.filter(|_| !redacts_elsewhere && !foreign) {
        r.input_action = r.input_action.max(a);
    }
    if let Some(m) = t
        .output_mode
        .filter(|m| base.detector.kind.output_modes().contains(m))
    {
        r.output_mode = r.output_mode.max(m);
    }
    if let Some(o) = t.on_error {
        r.on_error = r.on_error.max(o);
    }
    if let (Some(a), Some(b)) = (
        t.threshold,
        r.threshold.or_else(|| r.detector.kind.default_threshold()),
    ) {
        r.threshold = Some(a.min(b));
    }
    if let Some(u) = t.uninspectable {
        r.uninspectable = r.uninspectable.max(u);
    }
    if let Some(scope) = t.scope.filter(|_| r.detector.kind.model()) {
        r.detector.scope = Some(
            r.detector
                .scope
                .unwrap_or(DetectorScope::NewContent)
                .max(scope),
        );
    }
    r
}
// --- Composition -------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InactiveReason {
    /// The platform's `local_only` forbids this rule's detector.
    EgressNotAllowed,
    /// A tightening entry whose platform rule no longer exists.
    TightenedRuleMissing,
    /// A stored rule this release cannot run (written by a later release):
    /// it is never shown active and never skipped silently; it fails like a
    /// detector, under its own `on_error`.
    NotRunnable,
}
impl InactiveReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EgressNotAllowed => "egress_not_allowed",
            Self::TightenedRuleMissing => "tightened_rule_missing",
            Self::NotRunnable => "not_runnable",
        }
    }
}

/// One entry of the effective policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveRule {
    pub id: Uuid,
    pub rule_set_id: Uuid,
    pub layer: Layer,
    pub revision: i64,
    /// The rule as it runs (tightened), or `None` for a dangling tightening entry.
    pub rule: Option<Rule>,
    /// A dangling tightening entry's target.
    pub tightens: Option<Uuid>,
    /// Local entries that tighten this rule.
    pub tightened_by: Vec<Uuid>,
    pub inactive_reason: Option<InactiveReason>,
}
impl EffectiveRule {
    /// Whether this entry runs.
    pub fn active(&self) -> bool {
        self.rule.is_some() && self.inactive_reason.is_none()
    }
}

/// The effective policy of a workspace: its platform layer, then its local
/// layer. Inactive entries are kept, with their reason.
pub fn compose(platform: Option<&RuleSet>, local: Option<&RuleSet>) -> Vec<EffectiveRule> {
    let egress_closed = platform.and_then(|p| p.local_only) == Some(true);
    let mut tightenings: BTreeMap<Uuid, Vec<(Uuid, &Tightening)>> = BTreeMap::new();
    let platform_ids: HashSet<Uuid> = platform
        .map(|p| p.rules.iter().map(|r| r.id).collect())
        .unwrap_or_default();
    let mut out = Vec::new();
    let mut dangling = Vec::new();
    if let Some(l) = local {
        for r in &l.rules {
            if let Entry::Tightens(target, t) = &r.entry {
                if platform_ids.contains(target) {
                    tightenings.entry(*target).or_default().push((r.id, t));
                } else {
                    dangling.push(EffectiveRule {
                        id: r.id,
                        rule_set_id: l.id,
                        layer: l.layer,
                        revision: l.revision,
                        rule: None,
                        tightens: Some(*target),
                        tightened_by: Vec::new(),
                        inactive_reason: Some(InactiveReason::TightenedRuleMissing),
                    });
                }
            }
        }
    }
    let mut push = |set: &RuleSet, id: Uuid, rule: &Rule, by: Vec<(Uuid, &Tightening)>| {
        let rule = by.iter().fold(rule.clone(), |r, (_, t)| tighten(&r, t));
        let inactive = if egress_closed && rule.detector.kind.egress() != Egress::Local {
            Some(InactiveReason::EgressNotAllowed)
        } else if super::write::runnable(&rule).is_err() {
            Some(InactiveReason::NotRunnable)
        } else {
            None
        };
        out.push(EffectiveRule {
            id,
            rule_set_id: set.id,
            layer: set.layer,
            revision: set.revision,
            rule: Some(rule),
            tightens: None,
            tightened_by: by.iter().map(|(id, _)| *id).collect(),
            inactive_reason: inactive,
        });
    };
    for set in [platform, local].into_iter().flatten() {
        for r in &set.rules {
            if let Entry::Rule(rule) = &r.entry {
                let by = tightenings.remove(&r.id).unwrap_or_default();
                push(set, r.id, rule, by);
            }
        }
    }
    out.extend(dangling);
    out
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod tests;
