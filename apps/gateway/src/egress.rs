//! Outbound address policy (#33, #167): which addresses the gateway may
//! connect to, enforced at DNS resolution for every HTTP client.
//!
//! - Always refused: unspecified, link-local (which includes cloud metadata
//!   at 169.254.169.254), the IPv6 metadata address `fd00:ec2::254`,
//!   multicast, broadcast, reserved and translation ranges.
//! - Loopback: only with `GATEWAY_ENV=development`.
//! - Private (RFC 1918, `100.64.0.0/10` CGNAT and Tailscale, IPv6 unique
//!   local): only inside `GATEWAY_EGRESS_PRIVATE_ALLOW`.
//! - Everything else (public unicast): allowed.
//!
//! The resolver drops refused addresses before the client connects, so the
//! address that was checked is the one connected to (DNS rebinding can't swap
//! it). A URL whose host is an IP literal never reaches a resolver; such URLs
//! come from configuration and are checked with [`check_url`] when loaded.
//! Approved local upstreams keep their own stricter, pinned approval
//! (`providers/local/endpoints.rs`).
//!
//! Refusal logging has a per-[`Purpose`] policy ([`Purpose::logging_policy`],
//! #321): most purposes name the refused host and resolved address on every
//! attempt, which is what operators expect for provider, OIDC, storage,
//! catalog, SMTP, audit (webhook/syslog) and alert-webhook egress.
//! Telemetry/OTLP export destinations, and the OTLP audit exporter's
//! destination (a distinct [`Purpose::AuditOtlp`], never the webhook/syslog
//! [`Purpose::Audit`]), are resolved on every export attempt - as often as
//! the metrics push interval - so those two purposes instead log a fixed,
//! host-free warning only when connectivity actually changes (into or out
//! of refusal), matching the exporters' own transition-only, fixed-enum
//! diagnostics. This also applies to the dual-stack partial-drop DEBUG
//! diagnostic (mixed allowed/refused DNS answers): on every attempt for
//! these two purposes, never the dropped address. The
//! `gateway_egress_denied_total{purpose}` counter and the address
//! enforcement itself are unchanged for every purpose.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

#[path = "egress_http.rs"]
mod client;
pub use client::HttpClient;
pub(crate) use client::{add_root_certificates, client_builder, pinned_client_builder};
#[path = "egress_ca.rs"]
mod ca;
pub(crate) use ca::CaBundle;
#[path = "egress_upstream.rs"]
mod upstream;
pub(crate) use upstream::UpstreamClient;
#[cfg(test)]
pub(crate) use upstream::count_here;

/// Env var listing the private networks the gateway may reach.
pub const PRIVATE_ALLOW_ENV: &str = "GATEWAY_EGRESS_PRIVATE_ALLOW";

/// What an outbound connection is for: a metric label and a log field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Provider,
    Oidc,
    Storage,
    Catalog,
    Smtp,
    Audit,
    /// The audit export destination only when it is an OTLP collector:
    /// a distinct purpose from [`Self::Audit`] (which stays
    /// the webhook/syslog destination's purpose) so the OTLP collector's
    /// resolver, built once and reused for every delivery, can apply the
    /// same transition-only, host-free logging the telemetry exporters use
    /// without quieting the webhook/syslog diagnostics operators rely on.
    AuditOtlp,
    Telemetry,
    AlertWebhook,
}
impl Purpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Provider => "provider",
            Self::Oidc => "oidc",
            Self::Storage => "storage",
            Self::Catalog => "catalog",
            Self::Smtp => "smtp",
            Self::Audit => "audit",
            Self::AuditOtlp => "audit_otlp",
            Self::Telemetry => "telemetry",
            Self::AlertWebhook => "alert_webhook",
        }
    }

    /// Whether this purpose's egress refusals are logged (host and resolved
    /// address) on every attempt, or only when its connectivity state
    /// changes (a periodic exporter would otherwise repeat the refusal and
    /// name the collector host on every attempt). Telemetry/OTLP export and
    /// the OTLP audit exporter (both build
    /// their one, reused-per-client resolver through
    /// `otlp::export_http_client`/`audit_export::https_client` with their
    /// own purpose) use the quieter policy; every other purpose, including
    /// the audit webhook/syslog destination's own [`Self::Audit`], is
    /// unchanged.
    fn logging_policy(self) -> LoggingPolicy {
        match self {
            Self::Telemetry | Self::AuditOtlp => LoggingPolicy::TransitionOnly,
            Self::Provider
            | Self::Oidc
            | Self::Storage
            | Self::Catalog
            | Self::Smtp
            | Self::Audit
            | Self::AlertWebhook => LoggingPolicy::Always,
        }
    }
}

/// See [`Purpose::logging_policy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoggingPolicy {
    /// Name the refused host and resolved address on every refusal.
    Always,
    /// Log a fixed, host-free warning only on a connectivity transition
    /// (into or out of refusal); repeated refusals of the same state are
    /// silent (beyond the `gateway_egress_denied_total` counter, which
    /// still counts every one).
    TransitionOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Refused,
    Loopback,
    Private,
    Public,
}

fn classify(ip: IpAddr) -> Class {
    match ip {
        IpAddr::V4(ip) => classify_v4(ip),
        IpAddr::V6(ip) => {
            if ip.is_loopback() {
                return Class::Loopback;
            }
            // Mapped and deprecated IPv4-compatible encodings are the IPv4 address.
            if let Some(v4) = ip.to_ipv4() {
                return classify_v4(v4);
            }
            // Translation ranges carry an IPv4 destination: judge that one, so
            // IPv6-only clusters (DNS64/NAT64) still reach IPv4-only upstreams
            // and nothing private or metadata hides behind them.
            if let Some(v4) = translated_v4(ip) {
                return classify_v4(v4);
            }
            // The shared special-use table (#203): AWS metadata lives at
            // fd00:ec2::254, but egress refuses its whole /32 as defense in
            // depth (`Category::AwsMetadataRange` and `Category::Metadata`
            // both land in the catch-all `Class::Refused` arm below).
            class_for(crate::special_use::classify_v6(ip))
        }
    }
}

/// `Category` has no notion of a private allowlist or a development flag:
/// this is egress's own mapping from "what kind of range" to "what the
/// policy does with it" (`Policy::allows`, gated separately).
fn class_for(category: crate::special_use::Category) -> Class {
    use crate::special_use::Disposition;
    match category.disposition() {
        Disposition::Public => Class::Public,
        // RFC1918 and carrier-grade NAT (IPv4), unique-local (IPv6): the same
        // gate, `GATEWAY_EGRESS_PRIVATE_ALLOW`.
        Disposition::Private | Disposition::Cgnat => Class::Private,
        Disposition::Loopback => Class::Loopback,
        // Never allowed, regardless of policy; decided once for both this
        // policy and local-upstream approvals by `Category::disposition`.
        Disposition::Refused => Class::Refused,
    }
}

/// The IPv4 destination behind an IPv6 translation range: NAT64
/// (`64:ff9b::/96`), 6to4 (`2002::/16`) or Teredo (`2001::/32`, the client's
/// address, inverted). Mapped and compatible forms are `Ipv6Addr::to_ipv4`.
pub(crate) fn translated_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = ip.segments();
    let low = (u32::from(s[6]) << 16) | u32::from(s[7]);
    if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
        return Some(Ipv4Addr::from(low));
    }
    if s[0] == 0x2002 {
        return Some(Ipv4Addr::from((u32::from(s[1]) << 16) | u32::from(s[2])));
    }
    (s[0] == 0x2001 && s[1] == 0).then(|| Ipv4Addr::from(!low))
}

fn classify_v4(ip: Ipv4Addr) -> Class {
    class_for(crate::special_use::classify_v4(ip))
}

/// Comma-separated CIDR networks (or single addresses).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Networks(Vec<(IpAddr, u8)>);

/// One `addr/len` (or bare address) network: a parseable IP, `len` within
/// bounds (32 for IPv4, 128 for IPv6, defaulting to the host prefix when
/// omitted), no set host bits, and no IPv4-mapped IPv6 form (write it as
/// plain IPv4 instead). Shared by [`Networks::parse`] and
/// `admin_tokens`'s own allowlist validator, so both apply exactly the
/// same rules PostgreSQL's `cidr` type would otherwise be the only thing
/// enforcing.
pub(crate) fn parse_network(name: &str, item: &str) -> anyhow::Result<(IpAddr, u8)> {
    let (addr, prefix) = item
        .split_once('/')
        .map_or((item, None), |(a, p)| (a, Some(p)));
    let addr: IpAddr = addr
        .parse()
        .map_err(|_| anyhow::anyhow!("{name}: invalid address {item:?}"))?;
    if let IpAddr::V6(v6) = addr {
        anyhow::ensure!(
            v6.to_ipv4_mapped().is_none(),
            "{name}: write IPv4-mapped {item:?} as an IPv4 network"
        );
    }
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        None => max,
        Some(p) => p
            .parse::<u8>()
            .ok()
            .filter(|p| *p <= max)
            .ok_or_else(|| anyhow::anyhow!("{name}: invalid prefix in {item:?}"))?,
    };
    anyhow::ensure!(
        masked(addr, prefix) == addr,
        "{name}: {item:?} has host bits set"
    );
    Ok((addr, prefix))
}

impl Networks {
    pub fn parse(name: &str, value: &str) -> anyhow::Result<Self> {
        let mut networks = Vec::new();
        for item in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            networks.push(parse_network(name, item)?);
        }
        Ok(Self(networks))
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        self.0
            .iter()
            .any(|&(net, prefix)| net.is_ipv4() == ip.is_ipv4() && masked(ip, prefix) == net)
    }
}

/// IPv4-mapped and IPv4-compatible forms are the IPv4 address (as in
/// `classify`); `::` and `::1` stay IPv6.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) if !v6.is_loopback() && !v6.is_unspecified() => {
            v6.to_ipv4().map_or(ip, IpAddr::V4)
        }
        other => other,
    }
}

fn masked(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V4((u32::from(v4) & mask).into())
        }
        IpAddr::V6(v6) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

/// The installation's outbound policy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    development: bool,
    private_allow: Networks,
    loopback_only: bool,
    /// Set only for the operational-logs exporter's own resolver/client, so
    /// a refusal of its own destination never re-enters the queue it feeds
    /// (no feedback). Ordinary egress metrics and the stderr warning below
    /// are unaffected; only the typed `OpsEvent` is suppressed. Default
    /// `false` so every other purpose emits normally.
    suppress_ops_events: bool,
}

impl Policy {
    pub fn new(development: bool, private_allow: Networks) -> Self {
        Self {
            development,
            private_allow,
            loopback_only: false,
            suppress_ops_events: false,
        }
    }

    /// Tighten development HTTP to actual loopback connections, even when
    /// a hostname approved as `localhost` resolves to a different address.
    pub(crate) fn only_loopback(mut self) -> Self {
        self.loopback_only = true;
        self
    }

    /// Only the logs exporter's own transport uses this: see the field doc.
    pub(crate) fn without_ops_events(mut self) -> Self {
        self.suppress_ops_events = true;
        self
    }

    /// `GATEWAY_ENV=development` and `GATEWAY_EGRESS_PRIVATE_ALLOW`.
    pub fn from_env() -> anyhow::Result<Self> {
        let development = std::env::var("GATEWAY_ENV").as_deref() == Ok("development");
        let private_allow = match std::env::var(PRIVATE_ALLOW_ENV) {
            Ok(value) => Networks::parse(PRIVATE_ALLOW_ENV, &value)?,
            Err(std::env::VarError::NotPresent) => Networks::default(),
            Err(_) => anyhow::bail!("{PRIVATE_ALLOW_ENV} is not valid Unicode"),
        };
        Ok(Self::new(development, private_allow))
    }

    /// This policy, with loopback also allowed when `loopback` (OIDC: a
    /// development issuer on loopback was already approved by its URL rules).
    pub fn permit_loopback(&self, loopback: bool) -> Self {
        Self {
            development: self.development || loopback,
            private_allow: self.private_allow.clone(),
            loopback_only: self.loopback_only,
            suppress_ops_events: self.suppress_ops_events,
        }
    }

    pub fn allows(&self, ip: IpAddr) -> bool {
        if self.loopback_only && !canonical(ip).is_loopback() {
            return false;
        }
        match classify(ip) {
            Class::Refused => false,
            Class::Loopback => self.development,
            Class::Private => self.private_allow.contains(ip),
            Class::Public => true,
        }
    }

    /// Why `ip` is refused, in words an operator can act on.
    fn refusal(&self, ip: IpAddr) -> &'static str {
        if self.loopback_only && !canonical(ip).is_loopback() {
            return "not a loopback address (required for development HTTP)";
        }
        match classify(ip) {
            Class::Refused => "a reserved, link-local or metadata address, never allowed",
            Class::Loopback => "loopback, allowed only with GATEWAY_ENV=development",
            Class::Private => "a private address not in GATEWAY_EGRESS_PRIVATE_ALLOW",
            Class::Public => "allowed",
        }
    }
}

static POLICY: OnceLock<Arc<Policy>> = OnceLock::new();

/// Set the process-wide policy once, at startup (before any client is built).
pub fn init(policy: Policy) -> anyhow::Result<()> {
    POLICY
        .set(Arc::new(policy))
        .map_err(|_| anyhow::anyhow!("egress policy already initialised"))
}

/// The process-wide policy; the strictest one (no loopback, no private
/// networks) until [`init`] runs.
pub fn policy() -> Arc<Policy> {
    POLICY.get_or_init(|| Arc::new(Policy::default())).clone()
}

fn denied(purpose: Purpose, host: &str, ip: IpAddr, policy: &Policy, transition: &AtomicBool) {
    crate::metrics::METRICS.egress_denied(purpose.as_str());
    // A complete refusal only (never a partial, still-successful answer).
    // Emit for every purpose, independently of stderr transition tracking;
    // the closed event carries only the purpose, never a destination.
    // The logs exporter's own destination is excluded to avoid feedback.
    if !policy.suppress_ops_events {
        crate::ops_log::emit(crate::ops_log::OpsEvent::EgressRefused { purpose });
    }
    if purpose.logging_policy() == LoggingPolicy::TransitionOnly {
        // #321: logged only on the transition into refusal, never the host
        // or resolved address, so a periodic export attempt that keeps
        // resolving to the same refused destination does not repeat it.
        // Relaxed: the flag only gates whether this log line itself is
        // printed; no other memory access is ordered against it, so the
        // swap's own atomicity (one logger wins the transition) is enough.
        if !transition.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                purpose = purpose.as_str(),
                reason = policy.refusal(ip),
                "outbound connection refused by the egress policy (destination omitted; repeated refusals are not re-logged until it recovers)"
            );
        }
        return;
    }
    tracing::warn!(
        purpose = purpose.as_str(),
        host,
        address = %ip,
        reason = policy.refusal(ip),
        "outbound connection refused by the egress policy"
    );
}

/// The transition-only counterpart to [`denied`]: logs once, host-free, the
/// first time a [`LoggingPolicy::TransitionOnly`] purpose becomes reachable
/// again after having been refused. A no-op for `Always` purposes and for a
/// transition flag that is already clear.
fn recovered(purpose: Purpose, transition: &AtomicBool) {
    if purpose.logging_policy() == LoggingPolicy::TransitionOnly
        && transition.swap(false, Ordering::Relaxed)
    {
        tracing::warn!(
            purpose = purpose.as_str(),
            "outbound connection to this destination is allowed again by the egress policy"
        );
    }
}

/// Keep the addresses the policy allows. Refusal is counted and logged only
/// when none remain (a dual-stack host with one refused record still works,
/// and that's not an incident); partial drops are debug logs. A
/// `loopback_only` policy (development plain HTTP, #313/#325) is the
/// exception: it never narrows a mixed answer down to its loopback subset,
/// because a non-loopback record in that answer (a rebound or poisoned
/// `localhost`, say) is itself the incident, not merely a dropped option.
/// Such an answer is refused in full.
pub(crate) fn filter(
    policy: &Policy,
    purpose: Purpose,
    host: &str,
    found: Vec<SocketAddr>,
) -> anyhow::Result<Vec<SocketAddr>> {
    // One-shot resolutions start with a fresh transition flag. The purpose’s
    // logging policy determines whether a refusal includes the destination.
    filter_tracked(policy, purpose, host, found, &AtomicBool::new(false))
}

/// Same partitioning as [`filter`], with an explicit, caller-owned
/// transition flag (#321): a caller that resolves the same destination
/// repeatedly for one purpose (telemetry/OTLP export, through
/// [`Resolver::resolve`]) passes its own persistent flag so a refusal (or
/// recovery) is logged only when that purpose's connectivity actually
/// changes, never on every attempt.
fn filter_tracked(
    policy: &Policy,
    purpose: Purpose,
    host: &str,
    found: Vec<SocketAddr>,
    transition: &AtomicBool,
) -> anyhow::Result<Vec<SocketAddr>> {
    let (allowed, refused): (Vec<_>, Vec<_>) =
        found.iter().copied().partition(|a| policy.allows(a.ip()));
    if policy.loopback_only && !refused.is_empty() {
        if let Some(first) = refused.first() {
            denied(purpose, host, first.ip(), policy, transition);
        }
        anyhow::bail!(
            "{} connection to {host} refused: a mixed DNS answer included a non-loopback address (loopback-only development HTTP)",
            purpose.as_str()
        );
    }
    if !allowed.is_empty() {
        // A mixed DNS answer's dropped
        // addresses are a DEBUG diagnostic, but for a `TransitionOnly`
        // purpose (telemetry/OTLP export, the OTLP audit exporter) this is
        // the same resolve-on-every-attempt path as a full refusal, so it
        // gets the same destination-free treatment - a fixed classification
        // only, never the host or dropped address.
        for addr in &refused {
            if purpose.logging_policy() == LoggingPolicy::TransitionOnly {
                tracing::debug!(
                    purpose = purpose.as_str(),
                    reason = policy.refusal(addr.ip()),
                    "egress policy dropped one resolved address (destination omitted)"
                );
            } else {
                tracing::debug!(purpose = purpose.as_str(), host, address = %addr.ip(), reason = policy.refusal(addr.ip()), "egress policy dropped one resolved address");
            }
        }
        recovered(purpose, transition);
        return Ok(allowed);
    }
    let Some(first) = refused.first() else {
        anyhow::bail!("could not resolve {host}");
    };
    denied(purpose, host, first.ip(), policy, transition);
    anyhow::bail!(
        "{} connection to {host} refused: {} is {} (see {PRIVATE_ALLOW_ENV})",
        purpose.as_str(),
        first.ip(),
        policy.refusal(first.ip())
    )
}

/// Exercise the production post-DNS filter with deterministic answers, no DNS I/O.
#[cfg(test)]
pub(crate) fn filter_for_test(
    policy: &Policy,
    purpose: Purpose,
    host: &str,
    found: Vec<SocketAddr>,
) -> anyhow::Result<Vec<SocketAddr>> {
    filter(policy, purpose, host, found)
}

/// Resolve `host`, keep only the addresses the policy allows. An error when
/// none remain names the setting to change.
pub async fn resolve(
    policy: &Policy,
    purpose: Purpose,
    host: &str,
    port: u16,
) -> anyhow::Result<Vec<SocketAddr>> {
    let found: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| anyhow::anyhow!("could not resolve {host}"))?
        .collect();
    filter(policy, purpose, host, found)
}

/// A TCP connection to `host:port` for `purpose`, only to an address
/// [`resolve`] allows. Each address gets `per_address` to answer, so one that
/// never does (a dead IPv6 route) doesn't use up the caller's whole budget;
/// the first that answers is returned.
pub(crate) async fn connect_tcp(
    policy: &Policy,
    purpose: Purpose,
    host: &str,
    port: u16,
    per_address: std::time::Duration,
) -> anyhow::Result<tokio::net::TcpStream> {
    for address in resolve(policy, purpose, host, port).await? {
        #[expect(
            clippy::disallowed_methods,
            reason = "dials an address resolve() allowed (#606)"
        )]
        let connecting = tokio::time::timeout(per_address, tokio::net::TcpStream::connect(address));
        if let Ok(Ok(stream)) = connecting.await {
            return Ok(stream);
        }
    }
    anyhow::bail!("could not connect to {host}")
}

/// SMTP must not retry an operator-policy refusal as a network failure.
#[derive(Clone, Copy)]
pub(crate) enum ResolveError {
    Dns,
    Policy,
}
pub(crate) async fn resolve_classified(
    policy: &Policy,
    purpose: Purpose,
    host: &str,
    port: u16,
) -> Result<Vec<SocketAddr>, ResolveError> {
    resolve_classified_tracked(policy, purpose, host, port, &AtomicBool::new(false)).await
}

/// [`resolve_classified`] with an explicit transition flag (#321), used only
/// by [`Resolver::resolve`]'s persistent, per-client flag.
async fn resolve_classified_tracked(
    policy: &Policy,
    purpose: Purpose,
    host: &str,
    port: u16,
    transition: &AtomicBool,
) -> Result<Vec<SocketAddr>, ResolveError> {
    let found: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| ResolveError::Dns)?
        .collect();
    if found.is_empty() {
        return Err(ResolveError::Dns);
    }
    filter_tracked(policy, purpose, host, found, transition).map_err(|_| ResolveError::Policy)
}

/// Check a configured URL whose host may be an IP literal (those never reach
/// the resolver). Hostnames pass here and are checked at resolution.
pub fn check_url(policy: &Policy, purpose: Purpose, url: &reqwest::Url) -> anyhow::Result<()> {
    // IPv6 literals come back bracketed from `host_str`.
    let Some(ip) = url.host_str().and_then(|h| {
        h.trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .ok()
    }) else {
        return Ok(());
    };
    if policy.allows(ip) {
        return Ok(());
    }
    // A one-time startup check of a configured IP-literal URL, not a
    // periodic attempt: a fresh flag always reports this as a transition,
    // matching the previous unconditional log for every purpose that can
    // reach this (including telemetry's own startup validation).
    denied(
        purpose,
        &ip.to_string(),
        ip,
        policy,
        &AtomicBool::new(false),
    );
    anyhow::bail!(
        "{} URL refused: {ip} is {} (see {PRIVATE_ALLOW_ENV})",
        purpose.as_str(),
        policy.refusal(ip)
    )
}

/// Startup check of configured endpoints that may be IP literals (which the
/// resolver never sees): the S3 endpoint and the Bedrock endpoint allowlist.
/// Hostnames are checked when they resolve.
pub fn check_configured_endpoints(
    policy: &Policy,
    get: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<()> {
    let mut urls = Vec::new();
    if let Some(endpoint) = get(crate::filestore::s3::ENDPOINT_ENV) {
        urls.push((Purpose::Storage, endpoint));
    }
    if let Some(list) = get(crate::providers::bedrock::auth::ENDPOINT_ALLOWLIST_ENV) {
        urls.extend(
            list.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| (Purpose::Provider, s.to_owned())),
        );
    }
    for (purpose, raw) in urls {
        // Malformed values are reported by their own validation.
        if let Ok(url) = reqwest::Url::parse(&raw) {
            check_url(policy, purpose, &url)?;
        }
    }
    Ok(())
}

/// Typed sentinel retained through reqwest's source chain. Policy refusals
/// must never be retried as connection failures (nor classified by text).
#[derive(Debug)]
pub(crate) struct PolicyRefusal;
impl std::fmt::Display for PolicyRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("outbound address policy refused destination")
    }
}
impl std::error::Error for PolicyRefusal {}

/// A reqwest DNS resolver that applies the policy. `refused` is this
/// resolver's own persistent transition flag (#321): one `Resolver` lives
/// for the whole lifetime of the reqwest `Client` built from it, so a
/// telemetry/OTLP exporter's resolver sees every connection attempt it ever
/// makes and can tell a repeated refusal from a real connectivity change.
pub struct Resolver {
    purpose: Purpose,
    policy: Option<Arc<Policy>>,
    refused: Arc<AtomicBool>,
}

/// The resolver for every reqwest client: `.dns_resolver(egress::resolver(..))`.
/// Uses the process-wide policy as it is when the request resolves.
pub fn resolver(purpose: Purpose) -> Arc<Resolver> {
    Arc::new(Resolver {
        purpose,
        policy: None,
        refused: Arc::new(AtomicBool::new(false)),
    })
}

/// A resolver with an explicit policy (OIDC uses its own development flag).
pub fn resolver_with(purpose: Purpose, policy: Policy) -> Arc<Resolver> {
    Arc::new(Resolver {
        purpose,
        policy: Some(Arc::new(policy)),
        refused: Arc::new(AtomicBool::new(false)),
    })
}

impl Resolve for Resolver {
    fn resolve(&self, name: Name) -> Resolving {
        let (purpose, policy, refused) = (
            self.purpose,
            self.policy.clone().unwrap_or_else(policy),
            self.refused.clone(),
        );
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs = resolve_classified_tracked(&policy, purpose, &host, 0, &refused)
                .await
                .map_err(|error| match error {
                    ResolveError::Policy => {
                        Box::new(PolicyRefusal) as Box<dyn std::error::Error + Send + Sync>
                    }
                    ResolveError::Dns => Box::new(std::io::Error::other("DNS resolution failed")),
                })?;
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
#[path = "egress_property_tests.rs"]
mod property_tests;

#[cfg(test)]
#[path = "egress_source_scan_tests.rs"]
mod source_scan_tests;

#[cfg(test)]
#[path = "egress_client_tests.rs"]
mod client_tests;

#[cfg(test)]
#[path = "egress_idle_tests.rs"]
mod idle_tests;

#[cfg(test)]
#[path = "egress_wiring_tests.rs"]
mod wiring_tests;

#[cfg(test)]
#[path = "egress_coverage_tests.rs"]
mod coverage_tests;

#[cfg(test)]
#[path = "egress_rule_probes_tests.rs"]
mod rule_probes;

#[cfg(test)]
#[path = "egress_tests.rs"]
mod tests;
