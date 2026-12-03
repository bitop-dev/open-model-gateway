//! Public data types for `/v1/batches` governance admission.
use std::collections::BTreeMap;

use uuid::Uuid;

use crate::inference::types::{ApiProtocol, Deployment};

/// The price list a batch reservation is valued with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PriceTier {
    Standard,
    Batch,
}

impl PriceTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Batch => "batch",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "standard" => Some(Self::Standard),
            "batch" => Some(Self::Batch),
            _ => None,
        }
    }
}

/// The lines of one batch that route to one deployment.
#[derive(Clone)]
pub struct LineGroup {
    pub deployment: Deployment,
    /// Public model name the lines use.
    pub model: String,
    /// The batch endpoint's protocol (chat, responses, messages, embeddings).
    pub protocol: ApiProtocol,
    /// Output maximum → number of lines (0 for embeddings).
    pub outputs: BTreeMap<u32, u32>,
    /// Omitted generation bounds record the planning price, which must still
    /// be latest at initial admission. Admitted work then pins that version.
    /// Explicit-bound/embedding-only groups retain admission-price behavior.
    pub price_id: Option<Uuid>,
}

impl LineGroup {
    pub fn lines(&self) -> u64 {
        self.outputs.values().map(|n| u64::from(*n)).sum()
    }
}

/// What [`super::admit_batch`] reserved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchHold {
    pub held_microusd: i64,
    pub tier: PriceTier,
}
