//! Out-of-band endpoint approvals: exact canonical URL and fixed destinations.
//! No DNS lookup is performed while loading approvals or executing requests.
use crate::inference::error::InferenceError;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    time::Duration,
};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    endpoint: String,
    addresses: Vec<IpAddr>,
}
struct Endpoint {
    client: crate::egress::HttpClient,
    base: String,
}
/// One approval's host and pinned addresses, after every check in
/// [`ApprovedEndpoints::parse_detailed`]. The fields are private and this
/// module has no constructor function, so no other module can make one:
/// `crate::egress::pinned_client_builder` pins only approved destinations
/// (#509).
pub(crate) struct ApprovedDestinations {
    host: String,
    addresses: Vec<SocketAddr>,
}
impl ApprovedDestinations {
    pub(crate) fn host(&self) -> &str {
        &self.host
    }
    pub(crate) fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }
}
/// Why approvals failed to load.
enum Rejected {
    /// Malformed, duplicated, out of bounds, a setting mismatch (loopback
    /// outside development, plain HTTP to a public address) or an address
    /// that is not the host's literal.
    Invalid,
    /// Every approval address in a range the gateway never connects to.
    Refused(Vec<Refused>),
}
/// One approval address in a range the gateway never connects to. Only the
/// URL's host (`canonical` already rejects userinfo, query and fragment),
/// the operator-configured address and a category label: never a credential.
struct Refused {
    host: String,
    address: IpAddr,
    category: &'static str,
}
impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "host {} pins {} (category: {})",
            self.host, self.address, self.category
        )
    }
}
/// Pinned local-upstream approvals, loaded from operator configuration.
/// Raw approval JSON is not a public production constructor:
///
/// ```compile_fail
/// use open_model_gateway::providers::local::endpoints::ApprovedEndpoints;
/// let _ = ApprovedEndpoints::parse("[]", "development");
/// ```
pub struct ApprovedEndpoints {
    endpoints: BTreeMap<String, Endpoint>,
}
impl ApprovedEndpoints {
    /// A `map_err` function for a send through an approval's client: counts
    /// a connection lost before the response head under the approvals'
    /// client label (`client="local"`, the class whose pool idle timeout
    /// every approval's client has), then returns `value`. Code outside
    /// this file gets the counting, never an `UpstreamClient` value.
    pub(crate) fn count_lost_then<T>(value: T) -> impl FnOnce(reqwest::Error) -> T {
        crate::egress::UpstreamClient::Local.count_then(value)
    }
    pub fn from_env(environment: &str) -> anyhow::Result<Self> {
        let value = match std::env::var("GATEWAY_LOCAL_UPSTREAMS") {
            Ok(value) => value,
            Err(std::env::VarError::NotPresent) => "[]".into(),
            Err(_) => anyhow::bail!("Invalid local endpoint approvals"),
        };
        Self::parse_detailed(&value, environment).map_err(|rejected| match rejected {
            Rejected::Invalid => anyhow::anyhow!("Invalid local endpoint approvals"),
            Rejected::Refused(refused) => anyhow::anyhow!(
                "GATEWAY_LOCAL_UPSTREAMS: refused approval(s), each pins an address in a range the gateway never connects to: {}. \
                 Change each approval's address to a public or RFC 1918 (private) address, or remove the approval (#203; see the release notes).",
                refused
                    .iter()
                    .map(Refused::to_string)
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        })
    }
    /// Test-only constructor for fixtures that own their approval JSON.
    /// Runs the production validator without mutating process environment.
    #[cfg(feature = "integration-tests")]
    #[doc(hidden)]
    pub fn parse_for_integration_tests(
        value: &str,
        environment: &str,
    ) -> Result<Self, InferenceError> {
        Self::parse(value, environment)
    }
    /// Validates approval JSON, reporting any rejection only as a
    /// configuration error. Production loads approvals through
    /// [`Self::from_env`], which needs the detailed rejection, so this is
    /// compiled only for its test and integration-test callers.
    #[cfg(any(test, feature = "integration-tests"))]
    pub(super) fn parse(value: &str, environment: &str) -> Result<Self, InferenceError> {
        Self::parse_detailed(value, environment).map_err(|_| InferenceError::Configuration)
    }
    /// Validates approval JSON. A refusal because an address is in a range
    /// the gateway never connects to is reported with the approval's host,
    /// address and category (never anything else from the URL). Every such
    /// approval is collected so an operator can fix them in one pass; any
    /// other invalidity is only "invalid".
    fn parse_detailed(value: &str, environment: &str) -> Result<Self, Rejected> {
        let invalid = Rejected::Invalid;
        if value.len() > 65536 {
            return Err(invalid);
        }
        let approvals: Vec<Approval> =
            serde_json::from_str(value).map_err(|_| Rejected::Invalid)?;
        if approvals.len() > 64 {
            return Err(invalid);
        }
        let mut endpoints = BTreeMap::new();
        let mut refused = Vec::new();
        for approval in approvals {
            let (base, url) = canonical(&approval.endpoint).map_err(|_| Rejected::Invalid)?;
            if endpoints.contains_key(&base)
                || approval.addresses.is_empty()
                || approval.addresses.len() > 16
            {
                return Err(Rejected::Invalid);
            }
            let mut seen = BTreeSet::new();
            let host = url.host_str().ok_or(Rejected::Invalid)?;
            let literal = host.trim_matches(['[', ']']).parse::<IpAddr>().ok();
            let port = url.port_or_known_default().ok_or(Rejected::Invalid)?;
            let mut destinations = Vec::new();
            let mut approval_refused = false;
            for ip in approval.addresses {
                match refusal(ip, environment == "development", url.scheme() == "http") {
                    Some(Refusal::Range(category)) => {
                        refused.push(Refused {
                            host: host.to_owned(),
                            address: ip,
                            category: category.label(),
                        });
                        approval_refused = true;
                        continue;
                    }
                    Some(Refusal::Setting) => return Err(Rejected::Invalid),
                    None => {}
                }
                if literal.is_some_and(|host| host != ip) || !seen.insert(ip) {
                    return Err(Rejected::Invalid);
                }
                destinations.push(SocketAddr::new(ip, port));
            }
            if approval_refused {
                continue;
            }
            let approved = ApprovedDestinations {
                host: host.to_owned(),
                addresses: destinations,
            };
            let client = crate::egress::pinned_client_builder(&approved)
                .connect_timeout(Duration::from_secs(10))
                .pool_idle_timeout(crate::egress::UpstreamClient::Local.pool_idle_timeout())
                .count_connections(crate::egress::UpstreamClient::Local)
                .build()
                .map_err(|_| Rejected::Invalid)?;
            endpoints.insert(base.clone(), Endpoint { client, base });
        }
        if !refused.is_empty() {
            return Err(Rejected::Refused(refused));
        }
        Ok(Self { endpoints })
    }
    /// Management-time validation. Does not read credentials or contact upstreams.
    /// The caller must also check EnvSecrets::allows for any environment reference.
    pub fn validate_connection(
        &self,
        endpoint: &str,
        credential_ref: &str,
        region: Option<&str>,
    ) -> Result<(), InferenceError> {
        if region.is_some_and(|r| !r.is_empty())
            || (credential_ref != "none"
                && !credential_ref.strip_prefix("env:").is_some_and(|name| {
                    !name.is_empty()
                        && name.len() <= 200
                        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                }))
        {
            return Err(InferenceError::Configuration);
        }
        self.approved(endpoint)?;
        Ok(())
    }
    pub(super) fn approved(
        &self,
        endpoint: &str,
    ) -> Result<(&crate::egress::HttpClient, &str), InferenceError> {
        let (base, _) = canonical(endpoint)?;
        let entry = self
            .endpoints
            .get(&base)
            .ok_or(InferenceError::Configuration)?;
        Ok((&entry.client, &entry.base))
    }
    /// A server load signal (Prometheus text, batch scheduling): only
    /// `{approved base without the final /v1}/metrics` of an approved local
    /// endpoint, fetched with that approval's pinned client (no redirects,
    /// proxy or retries). The approval's scheme rule (plain HTTP only to a
    /// private address, or loopback in development) holds for a route's
    /// metrics credential as for a connection's (`jobs::schedule::scrape`).
    /// Returns the client and the exact URL.
    pub fn metrics_endpoint(
        &self,
        url: &str,
    ) -> Result<(&crate::egress::HttpClient, String), InferenceError> {
        let invalid = InferenceError::Configuration;
        if url.len() > 2048 {
            return Err(invalid);
        }
        let parsed = reqwest::Url::parse(url).map_err(|_| invalid)?;
        let prefix = parsed.path().strip_suffix("/metrics").ok_or(invalid)?;
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || parsed.path().contains('%')
            || url != parsed.as_str()
        {
            return Err(invalid);
        }
        let mut base = parsed.clone();
        base.set_path(&format!("{prefix}/v1"));
        let (base, _) = canonical(base.as_str())?;
        let entry = self.endpoints.get(&base).ok_or(invalid)?;
        Ok((&entry.client, parsed.as_str().to_owned()))
    }
    #[cfg(test)]
    pub(crate) fn for_test(endpoint: &str) -> Self {
        Self::parse(
            &serde_json::json!([{"endpoint":endpoint,"addresses":["127.0.0.1"]}]).to_string(),
            "development",
        )
        .unwrap()
    }
    /// [`Self::for_test`] for several endpoints, each pinned to loopback.
    #[cfg(test)]
    pub(crate) fn for_test_all(endpoints: &[String]) -> Self {
        let approvals: Vec<_> = endpoints
            .iter()
            .map(|e| serde_json::json!({"endpoint": e, "addresses": ["127.0.0.1"]}))
            .collect();
        Self::parse(
            &serde_json::Value::from(approvals).to_string(),
            "development",
        )
        .unwrap()
    }
}
fn canonical(endpoint: &str) -> Result<(String, reqwest::Url), InferenceError> {
    let invalid = InferenceError::Configuration;
    if endpoint.len() > 2048 {
        return Err(invalid);
    }
    let url = reqwest::Url::parse(endpoint).map_err(|_| invalid)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.path().trim_end_matches('/').ends_with("/v1")
        || url.path().contains('%')
        || endpoint.trim_end_matches('/') != url.as_str().trim_end_matches('/')
    {
        return Err(invalid);
    }
    Ok((url.as_str().trim_end_matches('/').to_owned(), url))
}
/// Why an approval address is refused.
enum Refusal {
    /// The address is in a range the gateway never connects to (decided by
    /// the shared special-use table, plus carrier-grade NAT).
    Range(crate::special_use::Category),
    /// A setting forbids it: loopback outside development, or plain HTTP to a
    /// public address.
    Setting,
}
/// This file's own mapping from the shared special-use disposition (#203) to
/// an accept/refuse decision, the same for IPv4 and IPv6. Everything the
/// shared table refuses outright (`Disposition::Refused`, decided once for
/// this file and `egress.rs`) is refused here too, in every environment and
/// over both schemes; carrier-grade NAT (`Disposition::Cgnat`) is refused
/// unconditionally (egress alone lets a private
/// allowlist reach it); loopback only in development; private addresses over
/// either scheme; public addresses over HTTPS only.
fn judge(category: crate::special_use::Category, development: bool, http: bool) -> Option<Refusal> {
    use crate::special_use::Disposition;
    match category.disposition() {
        Disposition::Loopback => (!development).then_some(Refusal::Setting),
        Disposition::Private => None,
        Disposition::Public => http.then_some(Refusal::Setting),
        Disposition::Refused | Disposition::Cgnat => Some(Refusal::Range(category)),
    }
}
fn refusal(ip: IpAddr, development: bool, http: bool) -> Option<Refusal> {
    use crate::special_use::{classify_v4, classify_v6};
    match ip {
        IpAddr::V4(ip) => judge(classify_v4(ip), development, http),
        IpAddr::V6(ip) => {
            if ip.is_loopback() {
                return (!development).then_some(Refusal::Setting);
            }
            // Include deprecated IPv4-compatible encodings, not only mapped ones.
            if let Some(v4) = ip.to_ipv4() {
                return judge(classify_v4(v4), development, http);
            }
            // Deny translation/special-use ranges that can obscure a forbidden
            // IPv4 destination (including NAT64); ordinary global v6 is 2000::/3.
            let global = !http && (ip.segments()[0] & 0xe000) == 0x2000;
            // 6to4 (2002::/16) and Teredo (2001::/32) are inside 2000::/3 but
            // carry an IPv4 destination: judge it as a plain IPv4 address, so
            // metadata, link-local and loopback (outside development) cannot
            // hide behind them (#196). NAT64 is not in 2000::/3 and stays refused.
            if global
                && let Some(v4) = crate::egress::translated_v4(ip)
                && let Some(refusal) = judge(classify_v4(v4), development, http)
            {
                return Some(refusal);
            }
            judge(classify_v6(ip), development, http)
        }
    }
}
/// The accept/refuse decision, as the tests state it; loading uses
/// [`refusal`] directly to name the reason.
#[cfg(test)]
fn allowed(ip: IpAddr, development: bool, http: bool) -> bool {
    refusal(ip, development, http).is_none()
}
#[cfg(test)]
#[path = "endpoints_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "endpoints_refused_range_tests.rs"]
mod refused_range_tests;
