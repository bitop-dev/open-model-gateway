//! The server load signal's request (docs/batches.md#server-load-signal): the
//! approved metrics URL of a route, fetched with the approval's pinned client
//! (no redirects, proxy or retries), bounded in time and size, and, when the
//! route names one, with its credential (#58).
//!
//! The credential is a secret reference resolved through the provider
//! allowlist (`GATEWAY_SECRET_ENV_ALLOWLIST`), as for a local provider
//! connection's `credential_ref`. Only references are stored; the value is
//! resolved for each request, sent only to the approved metrics URL of the
//! route that names it, and never returned, logged or recorded.
use std::time::Duration;

use base64::Engine as _;
use serde::{Deserialize, Serialize, ser::SerializeMap};

use super::MetricsGate;
use crate::providers::{
    local::endpoints::ApprovedEndpoints,
    secrets::{EnvSecrets, SecretResolver},
};

/// Upper bound of a metrics response.
const METRICS_MAX_BYTES: usize = 1024 * 1024;

/// One reading of a vLLM-compatible `/metrics` (`None`: not exported).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reading {
    /// `vllm:num_requests_waiting`, summed over engines.
    pub waiting: Option<u64>,
    /// `vllm:num_requests_running`, summed over engines.
    pub running: Option<u64>,
    /// `vllm:kv_cache_usage_perc` (or the older `vllm:gpu_cache_usage_perc`),
    /// a 0–1 fraction, as the maximum over engines in permille.
    pub kv_cache_permille: Option<u32>,
}

/// Parse Prometheus text exposition for the gauges above. Other series,
/// comments and malformed lines are ignored; values must be finite and ≥ 0.
pub fn parse_metrics(text: &str) -> Reading {
    let mut r = Reading::default();
    let (mut waiting, mut running) = (None::<f64>, None::<f64>);
    let mut kv = None::<f64>;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let name_end = line.find(['{', ' ', '\t']).unwrap_or(line.len());
        let name = &line[..name_end];
        let rest = &line[name_end..];
        let rest = if rest.starts_with('{') {
            // Skip the label set, honoring quoted values and escapes.
            let (mut quoted, mut escaped, mut close) = (false, false, None);
            for (i, c) in rest.char_indices().skip(1) {
                match c {
                    _ if escaped => escaped = false,
                    '\\' if quoted => escaped = true,
                    '"' => quoted = !quoted,
                    '}' if !quoted => {
                        close = Some(i);
                        break;
                    }
                    _ => {}
                }
            }
            match close {
                Some(i) => &rest[i + 1..],
                None => continue,
            }
        } else {
            rest
        };
        let Some(value) = rest.split_whitespace().next() else {
            continue;
        };
        let Ok(value) = value.parse::<f64>() else {
            continue;
        };
        if !value.is_finite() || value < 0.0 {
            continue;
        }
        match name {
            "vllm:num_requests_waiting" => *waiting.get_or_insert(0.0) += value,
            "vllm:num_requests_running" => *running.get_or_insert(0.0) += value,
            "vllm:kv_cache_usage_perc" | "vllm:gpu_cache_usage_perc" => {
                kv = Some(kv.map_or(value, |k: f64| k.max(value)));
            }
            _ => {}
        }
    }
    let count = |v: f64| v.round().min(u64::MAX as f64) as u64;
    r.waiting = waiting.map(count);
    r.running = running.map(count);
    r.kv_cache_permille = kv.map(|k| (k.min(1.0) * 1000.0).round() as u32);
    r
}

impl MetricsGate {
    /// Whether the server is busy. A threshold whose metric is missing makes
    /// the reading unusable (`Err`): the gate fails closed.
    pub fn busy(&self, r: &Reading) -> Result<bool, &'static str> {
        let above = |limit: Option<i32>, value: Option<u64>| match limit {
            None => Ok(false),
            Some(n) => value.map(|v| v > n.max(0) as u64).ok_or("missing_metric"),
        };
        let kv = match self.max_kv_cache_percent {
            None => false,
            Some(p) => r.kv_cache_permille.ok_or("missing_metric")? > (p.max(0) as u32) * 10,
        };
        Ok(above(self.max_waiting, r.waiting)? || above(self.max_running, r.running)? || kv)
    }
}

/// How the metrics request authenticates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricsAuthKind {
    /// In a write only: remove the stored credential.
    None,
    /// `Authorization: Bearer <token_ref's value>`.
    Bearer,
    /// `Authorization: Basic base64(username:<password_ref's value>)`.
    Basic,
}

/// A metrics credential: references and the basic username only, never a
/// secret value. In a write, an absent `auth` keeps the stored credential
/// (see [`MetricsGate::keep_credential`]). Serialized, it shows its kind and
/// username only: a reference is never returned.
#[derive(Clone, PartialEq, Eq, Hash, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsAuth {
    pub kind: MetricsAuthKind,
    #[serde(default)]
    pub token_ref: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password_ref: Option<String>,
}
/// Shows what a read shows: the kind and username, never a reference.
impl std::fmt::Debug for MetricsAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetricsAuth")
            .field("kind", &self.kind)
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}
impl Serialize for MetricsAuth {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("kind", &self.kind)?;
        if self.kind == MetricsAuthKind::Basic {
            map.serialize_entry("username", &self.username)?;
        }
        map.end()
    }
}

/// `auth` when present: a credential, or `null` for none (removal, as
/// `{"kind":"none"}`), so that only an absent `auth` keeps the stored one.
pub(super) fn present<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<MetricsAuth>, D::Error> {
    Ok(Some(
        Option::<MetricsAuth>::deserialize(deserializer)?.unwrap_or(MetricsAuth {
            kind: MetricsAuthKind::None,
            token_ref: None,
            username: None,
            password_ref: None,
        }),
    ))
}

/// A reference the provider allowlist names: `env:NAME`, an upper-case
/// variable name, as a provider connection's `credential_ref`.
fn reference_allowed(reference: Option<&str>, secrets: &EnvSecrets) -> bool {
    reference.is_some_and(|r| crate::email::password_ref_syntax(r) && secrets.allows(r))
}

/// A basic username: 1–128 characters, no colon (RFC 7617 user-id) and no
/// control character.
fn username_valid(username: Option<&str>) -> bool {
    username.is_some_and(|u| {
        !u.is_empty()
            && crate::text::chars_at_most(u, 128)
            && !u.chars().any(|c| c == ':' || c.is_control())
    })
}

const INVALID: &str = "The metrics credential must be a bearer token reference or a basic username and password reference, each an env: reference on GATEWAY_SECRET_ENV_ALLOWLIST.";

impl MetricsAuth {
    /// Validate a stored (or to be stored) credential: `none` is never
    /// stored. Returns a fixed message that names no reference.
    pub fn validate(&self, secrets: &EnvSecrets) -> Result<(), &'static str> {
        let ok = match self.kind {
            MetricsAuthKind::None => false,
            MetricsAuthKind::Bearer => {
                self.username.is_none()
                    && self.password_ref.is_none()
                    && reference_allowed(self.token_ref.as_deref(), secrets)
            }
            MetricsAuthKind::Basic => {
                self.token_ref.is_none()
                    && username_valid(self.username.as_deref())
                    && reference_allowed(self.password_ref.as_deref(), secrets)
            }
        };
        ok.then_some(()).ok_or(INVALID)
    }
    /// The stored reference (the token or the password).
    pub(super) fn reference(&self) -> Option<&str> {
        match self.kind {
            MetricsAuthKind::Bearer => self.token_ref.as_deref(),
            MetricsAuthKind::Basic => self.password_ref.as_deref(),
            MetricsAuthKind::None => None,
        }
    }
    /// The stored form of a credential read back: kind, username, reference.
    pub(super) fn stored(
        kind: Option<&str>,
        username: Option<String>,
        reference: Option<String>,
    ) -> Option<Self> {
        let kind = match kind? {
            "bearer" => MetricsAuthKind::Bearer,
            "basic" => MetricsAuthKind::Basic,
            _ => return None,
        };
        Some(Self {
            kind,
            token_ref: (kind == MetricsAuthKind::Bearer)
                .then(|| reference.clone())
                .flatten(),
            username,
            password_ref: (kind == MetricsAuthKind::Basic)
                .then_some(reference)
                .flatten(),
        })
    }
    /// The `Authorization` value, resolved now. Nothing is sent when it
    /// cannot be resolved. The value is marked sensitive.
    fn header(&self, secrets: &dyn SecretResolver) -> Option<reqwest::header::HeaderValue> {
        let secret = secrets.resolve(self.reference()?).ok()?;
        let value = zeroize::Zeroizing::new(match self.kind {
            MetricsAuthKind::Bearer => format!("Bearer {}", secret.expose()),
            MetricsAuthKind::Basic => {
                let pair = zeroize::Zeroizing::new(format!(
                    "{}:{}",
                    self.username.as_deref()?,
                    secret.expose()
                ));
                format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode(pair.as_bytes())
                )
            }
            MetricsAuthKind::None => return None,
        });
        let mut header = reqwest::header::HeaderValue::from_str(&value).ok()?;
        header.set_sensitive(true);
        Some(header)
    }
}

impl MetricsAuth {
    /// The shape a read returns (a kind, a basic username, no reference):
    /// in a write, it names the stored credential it was read from.
    fn is_view(&self) -> bool {
        self.kind != MetricsAuthKind::None
            && self.token_ref.is_none()
            && self.password_ref.is_none()
    }
}

const URL_CHANGED: &str =
    "The metrics URL changed: set the metrics credential again, or set it to none.";

impl MetricsGate {
    /// Settle a write's credential against the stored gate: `none` (or
    /// `null`) removes it, a credential replaces it, and an absent one, or
    /// the shape a read returned for the stored one (its kind and basic
    /// username, so a read can be written back), keeps the stored
    /// credential only while the URL is unchanged: a stored credential is
    /// never carried to another URL without being named again. A view that
    /// does not match the stored credential is left to validation, which
    /// refuses it for its missing reference.
    pub fn keep_credential(&mut self, stored: Option<&MetricsGate>) -> Result<(), &'static str> {
        let old = stored.filter(|old| old.auth.is_some());
        match &self.auth {
            Some(a) if a.kind == MetricsAuthKind::None => {
                if a.token_ref.is_some() || a.username.is_some() || a.password_ref.is_some() {
                    return Err(INVALID);
                }
                self.auth = None;
            }
            Some(view) if view.is_view() => {
                let Some(old) = old.filter(|old| {
                    old.auth
                        .as_ref()
                        .is_some_and(|a| a.kind == view.kind && a.username == view.username)
                }) else {
                    return Ok(());
                };
                if old.url != self.url {
                    return Err(URL_CHANGED);
                }
                self.auth.clone_from(&old.auth);
            }
            Some(_) => {}
            None => {
                if let Some(old) = old {
                    if old.url != self.url {
                        return Err(URL_CHANGED);
                    }
                    self.auth.clone_from(&old.auth);
                }
            }
        }
        Ok(())
    }
}

/// Fetch one reading of `gate`: bounded time and size, the approval's pinned
/// client, and the gate's credential when it names one. A credential that
/// cannot be resolved fails before anything is sent (`credential_unavailable`);
/// a 401 or 403 is `unauthorized`.
pub(super) async fn fetch_reading(
    approvals: Option<&ApprovedEndpoints>,
    secrets: &dyn SecretResolver,
    gate: &MetricsGate,
    timeout: Duration,
) -> Result<Reading, &'static str> {
    let (client, url) = approvals
        .ok_or("not_approved")?
        .metrics_endpoint(&gate.url)
        .map_err(|_| "not_approved")?;
    let mut request = client
        .get(url)
        .header(reqwest::header::ACCEPT, "text/plain");
    if let Some(auth) = &gate.auth {
        let header = auth.header(secrets).ok_or("credential_unavailable")?;
        request = request.header(reqwest::header::AUTHORIZATION, header);
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let mut response = tokio::time::timeout_at(deadline, request.send())
        .await
        .map_err(|_| "timeout")?
        .map_err(ApprovedEndpoints::count_lost_then("unreachable"))?;
    let status = response.status();
    if matches!(status.as_u16(), 401 | 403) {
        return Err("unauthorized");
    }
    if !status.is_success() {
        return Err("http_status");
    }
    let mut body = Vec::new();
    loop {
        match tokio::time::timeout_at(deadline, response.chunk()).await {
            Err(_) => return Err("timeout"),
            Ok(Err(_)) => return Err("unreachable"),
            Ok(Ok(None)) => break,
            Ok(Ok(Some(chunk))) => {
                if body.len() + chunk.len() > METRICS_MAX_BYTES {
                    return Err("too_large");
                }
                body.extend_from_slice(&chunk);
            }
        }
    }
    let text = std::str::from_utf8(&body).map_err(|_| "invalid_body")?;
    Ok(parse_metrics(text))
}

#[cfg(test)]
#[path = "scrape_tests.rs"]
mod tests;
