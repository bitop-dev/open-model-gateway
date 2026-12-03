//! Audit export to a SIEM through a signed HTTPS webhook (#106), syslog over
//! TLS (#107) or OTLP/HTTP JSON logs (#108).
//!
//! - **Operator-controlled destination.** `GATEWAY_AUDIT_WEBHOOK_URL` and
//!   `GATEWAY_AUDIT_WEBHOOK_SECRET_ENV` (the name of the variable holding the
//!   signing secret) come from the environment; Platform Admins can see the
//!   status and send a test, never change or switch off the export.
//! - **What is exported.** The platform audit view's events (no workspace, or
//!   a team or project), queued by a trigger in the transaction that wrote
//!   them (migration 0044). Personal-workspace events never are.
//! - **Delivery.** One leased exporter posts the queue in order, up to
//!   [`BATCH`] events per request, and deletes them only after a 2xx, in a
//!   transaction fenced by its lease term. Failures back off exponentially
//!   (at most [`MAX_BACKOFF`]) and are retried forever. At-least-once: a
//!   receiver dedups on each event's `id`.
//! - **Signature.** `X-OMG-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256 of
//!   "<t>.<body>">`; `X-OMG-Delivery` is a fresh id per request.
//! - **Gap detection (#174).** Each event carries `seq`, numbered by the
//!   exporter before its first attempt (gap-free, never reused; a database
//!   trigger refuses rewinding or reassigning), and an idle export sends a
//!   signed heartbeat with `next_seq` every [`HEARTBEAT`]. A receiver alerts on
//!   a gap or on silence.
//! - **Syslog over TLS (#107).** `GATEWAY_AUDIT_SYSLOG_URL=syslog+tls://host[:port]`
//!   instead of the webhook (one destination at a time): one RFC 5424 message
//!   per event, RFC 5425 octet-counted, over TLS verified against the public
//!   roots or `GATEWAY_AUDIT_SYSLOG_CA_FILE`, optionally with a client
//!   certificate. Same queue, lease, numbering and backoff. One connection per
//!   batch; it counts as delivered once every frame is written, close_notify
//!   sent and the receiver closed the connection without a reset. Syslog has
//!   no application-level acknowledgement: a receiver that fails after reading
//!   can lose events, which shows as a `seq` gap.
//! - **OTLP logs (#108).** `GATEWAY_AUDIT_OTLP_URL` (the collector's full
//!   logs endpoint) instead: one OTLP/HTTP JSON request per batch, one
//!   LogRecord per event whose body is the webhook's event object, with
//!   optional headers from the variable `GATEWAY_AUDIT_OTLP_HEADERS_ENV`
//!   names. A separate destination from any operational telemetry: `OTEL_*`
//!   is never read. Records the collector refuses in a 2xx `partialSuccess`
//!   are not retried (the OTLP rule): they are counted, recorded as
//!   `otlp_rejected`, and show as a `seq` gap.

use std::{cell::Cell, net::Ipv6Addr, sync::Arc, time::Duration};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use crate::{
    otlp::{check_secret_env_name, export_http_client, parse_otlp_headers, request_category},
    store::Store,
};

mod otlp_body;
use otlp_body::otlp_body;

pub const URL_ENV: &str = "GATEWAY_AUDIT_WEBHOOK_URL";
pub const SECRET_ENV_ENV: &str = "GATEWAY_AUDIT_WEBHOOK_SECRET_ENV";
pub const SYSLOG_URL_ENV: &str = "GATEWAY_AUDIT_SYSLOG_URL";
pub const SYSLOG_CA_FILE_ENV: &str = "GATEWAY_AUDIT_SYSLOG_CA_FILE";
pub const SYSLOG_CLIENT_CERT_FILE_ENV: &str = "GATEWAY_AUDIT_SYSLOG_CLIENT_CERT_FILE";
pub const SYSLOG_CLIENT_KEY_FILE_ENV: &str = "GATEWAY_AUDIT_SYSLOG_CLIENT_KEY_FILE";
pub const OTLP_URL_ENV: &str = "GATEWAY_AUDIT_OTLP_URL";
pub const OTLP_HEADERS_ENV_ENV: &str = "GATEWAY_AUDIT_OTLP_HEADERS_ENV";
/// The OTLP response is read up to this size; a larger one rejects nothing.
const OTLP_ACK_LIMIT: usize = 64 * 1024;
/// The OTLP instrumentation scope.
const OTLP_SCOPE: &str = "omg.audit";
/// OTLP SeverityNumber INFO.
const OTLP_SEVERITY_INFO: u8 = 9;
/// The syslog-over-TLS port (RFC 5425).
pub const SYSLOG_PORT: u16 = 6514;
const SYSLOG_SCHEME: &str = "syslog+tls://";
const APP_NAME: &str = "open-model-gateway";
/// Facility 13 (log audit) times 8, plus severity 5 (notice).
const PRI: u8 = 109;
const MSGID_MAX: usize = 32;
/// PEM files are read whole at startup, up to this size.
const PEM_FILE_LIMIT: u64 = 1024 * 1024;
/// The versioned event format.
pub const SCHEMA: &str = "omg.audit.v1";
/// Events per request.
pub const BATCH: i64 = 100;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Per-address TCP connect limit for syslog (inside [`REQUEST_TIMEOUT`]).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub const MAX_BACKOFF: Duration = Duration::from_secs(300);
const MIN_SECRET_BYTES: usize = 32;

/// A configured destination. The secret, the TLS files and key material are
/// never logged or returned.
pub struct Exporter {
    transport: Transport,
}

enum Transport {
    Webhook(Webhook),
    Syslog(Syslog),
    Otlp(Otlp),
}

struct Webhook {
    url: reqwest::Url,
    secret: zeroize::Zeroizing<Vec<u8>>,
    client: crate::egress::HttpClient,
}

struct Syslog {
    /// Without brackets for IPv6; resolved through the egress policy per run.
    host: String,
    port: u16,
    server_name: ServerName<'static>,
    tls: Arc<rustls::ClientConfig>,
    policy: crate::egress::Policy,
}

struct Otlp {
    url: reqwest::Url,
    /// From the operator's variable; every value is marked sensitive.
    headers: reqwest::header::HeaderMap,
    client: crate::egress::HttpClient,
}

/// What the receiver did with a delivered payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Delivery {
    /// Records an OTLP collector refused for good (`partialSuccess`); they
    /// are not retried.
    rejected: u64,
}

/// What one send carries; each transport encodes it in its own format.
enum Payload {
    Events {
        installation: Uuid,
        events: Vec<Value>,
    },
    Heartbeat {
        installation: Uuid,
        next_seq: i64,
    },
    Test {
        installation: Uuid,
    },
}

impl std::fmt::Debug for Exporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Exporter")
            .field("transport", &self.transport())
            .field("host", &self.host())
            .finish_non_exhaustive()
    }
}

/// This replica's export configuration. Only an explicit `off` turns export
/// off for the installation; a replica without any setting (a rolling deploy,
/// a debug pod) leaves it as it is and doesn't deliver.
pub enum Setting {
    Unset,
    Off,
    On(Exporter),
}

impl Setting {
    pub fn from_env() -> anyhow::Result<Self> {
        let development = std::env::var("GATEWAY_ENV").as_deref() == Ok("development");
        Self::from_lookup(|name| std::env::var(name).ok(), development)
    }

    pub fn from_lookup(
        get: impl Fn(&str) -> Option<String>,
        development: bool,
    ) -> anyhow::Result<Self> {
        let set = |name: &str| get(name).filter(|v| !v.trim().is_empty());
        let url = set(URL_ENV);
        let secret_name = set(SECRET_ENV_ENV);
        let syslog_file = [
            SYSLOG_CA_FILE_ENV,
            SYSLOG_CLIENT_CERT_FILE_ENV,
            SYSLOG_CLIENT_KEY_FILE_ENV,
        ]
        .into_iter()
        .find(|name| set(name).is_some());
        let headers_name = set(OTLP_HEADERS_ENV_ENV);
        // One destination at a time; only an explicit `off` turns export off.
        // `OTEL_*` is operational telemetry, never the audit destination.
        let urls = [
            (URL_ENV, url),
            (SYSLOG_URL_ENV, set(SYSLOG_URL_ENV)),
            (OTLP_URL_ENV, set(OTLP_URL_ENV)),
        ];
        let urls: Vec<(&str, String)> = urls
            .into_iter()
            .filter_map(|(name, value)| Some((name, value?.trim().to_owned())))
            .collect();
        let (off, on): (Vec<_>, Vec<_>) = urls.iter().partition(|(_, value)| value == "off");
        // `off` still checks for leftover settings below (they'd do nothing).
        let destination = match (off.first(), on.as_slice()) {
            (Some(_), []) => None,
            (Some((off, _)), [(on, _), ..]) => {
                anyhow::bail!("{off} is off and {on} a destination; set only one")
            }
            (None, [_, _, ..]) => anyhow::bail!(
                "set only one of {URL_ENV}, {SYSLOG_URL_ENV} and {OTLP_URL_ENV}: audit export has one destination"
            ),
            (None, []) => None,
            (None, [(name, value)]) => Some((*name, value.as_str())),
        };
        // Settings that belong to another transport (or to none) are errors.
        let transport = destination.map(|(name, _)| name);
        if transport != Some(URL_ENV) {
            anyhow::ensure!(
                secret_name.is_none(),
                "{SECRET_ENV_ENV} is set without {URL_ENV}{}",
                if transport.is_some() {
                    " (only the webhook uses it)"
                } else {
                    ""
                }
            );
        }
        if transport != Some(SYSLOG_URL_ENV)
            && let Some(name) = syslog_file
        {
            anyhow::bail!("{name} is set without {SYSLOG_URL_ENV}");
        }
        if transport != Some(OTLP_URL_ENV) {
            anyhow::ensure!(
                headers_name.is_none(),
                "{OTLP_HEADERS_ENV_ENV} is set without {OTLP_URL_ENV}"
            );
        }
        let url = match destination {
            None if !off.is_empty() => return Ok(Self::Off),
            None => return Ok(Self::Unset),
            Some((SYSLOG_URL_ENV, syslog)) => return Self::syslog_from(syslog, &set, development),
            Some((OTLP_URL_ENV, otlp)) => {
                let headers = match headers_name {
                    None => None,
                    Some(name) => {
                        check_secret_env_name(OTLP_HEADERS_ENV_ENV, &name, &get)?;
                        Some(zeroize::Zeroizing::new(get(&name).ok_or_else(|| {
                            anyhow::anyhow!(
                                "{OTLP_HEADERS_ENV_ENV} names a variable that isn't set"
                            )
                        })?))
                    }
                };
                return Ok(Self::On(Exporter::otlp(
                    otlp,
                    headers.as_deref().map(String::as_str),
                    development,
                )?));
            }
            Some((_, webhook)) => webhook.to_owned(),
        };
        let name =
            secret_name.ok_or_else(|| anyhow::anyhow!("{URL_ENV} needs {SECRET_ENV_ENV}"))?;
        check_secret_env_name(SECRET_ENV_ENV, &name, &get)?;
        let secret = get(&name)
            .ok_or_else(|| anyhow::anyhow!("{SECRET_ENV_ENV} names a variable that isn't set"))?;
        Ok(
            match Exporter::new(&url, secret.into_bytes(), development)? {
                Some(exporter) => Self::On(exporter),
                None => Self::Unset,
            },
        )
    }

    /// The syslog destination with its CA and client identity, read and
    /// parsed now so a bad file stops startup.
    fn syslog_from(
        url: &str,
        set: &impl Fn(&str) -> Option<String>,
        development: bool,
    ) -> anyhow::Result<Self> {
        let read = |name: &str| {
            set(name)
                .map(|path| read_pem_file(name, path.trim()))
                .transpose()
        };
        let ca = read(SYSLOG_CA_FILE_ENV)?;
        let (cert, key) = (
            read(SYSLOG_CLIENT_CERT_FILE_ENV)?,
            read(SYSLOG_CLIENT_KEY_FILE_ENV)?,
        );
        let identity = match (&cert, &key) {
            (Some(cert), Some(key)) => Some((cert.as_slice(), key.as_slice())),
            (None, None) => None,
            _ => anyhow::bail!(
                "{SYSLOG_CLIENT_CERT_FILE_ENV} and {SYSLOG_CLIENT_KEY_FILE_ENV} must be set together"
            ),
        };
        Ok(Self::On(Exporter::syslog(
            url,
            ca.as_ref().map(|ca| ca.as_slice()),
            identity,
            development,
        )?))
    }

    pub fn exporter(self) -> Option<Exporter> {
        match self {
            Self::On(exporter) => Some(exporter),
            _ => None,
        }
    }
}

impl Exporter {
    /// HTTPS only; plain HTTP only to loopback in development (and tests).
    pub fn new(url: &str, secret: Vec<u8>, development: bool) -> anyhow::Result<Option<Self>> {
        let secret = zeroize::Zeroizing::new(secret);
        anyhow::ensure!(
            secret.len() >= MIN_SECRET_BYTES,
            "the audit webhook secret must be at least {MIN_SECRET_BYTES} bytes"
        );
        let (url, client) = https_client(URL_ENV, url, crate::egress::Purpose::Audit, development)?;
        Ok(Some(Self {
            transport: Transport::Webhook(Webhook {
                url,
                secret,
                client,
            }),
        }))
    }

    /// OTLP/HTTP JSON logs (#108) to the collector's full logs endpoint, with
    /// the URL checks and client of the webhook. `headers` is the
    /// `Key=Value,...` text of the operator's variable; errors never repeat it.
    pub fn otlp(url: &str, headers: Option<&str>, development: bool) -> anyhow::Result<Self> {
        // A distinct purpose from the
        // webhook/syslog `Purpose::Audit`, so this client's resolver (built
        // once below and reused for every delivery) can apply the same
        // transition-only, host-free logging the telemetry exporters use,
        // without quieting webhook/syslog diagnostics.
        let (url, client) = https_client(
            OTLP_URL_ENV,
            url.trim(),
            crate::egress::Purpose::AuditOtlp,
            development,
        )?;
        let headers = match headers {
            None => reqwest::header::HeaderMap::new(),
            Some(text) => parse_otlp_headers(OTLP_HEADERS_ENV_ENV, text)?,
        };
        Ok(Self {
            transport: Transport::Otlp(Otlp {
                url,
                headers,
                client,
            }),
        })
    }

    /// Syslog over TLS (#107) to `syslog+tls://host[:port]`. The server is
    /// verified for `host` against the public roots, or only `ca_pem` when
    /// given; `identity` is an optional PEM client certificate chain and key.
    /// Errors name the setting, never the file contents.
    pub fn syslog(
        url: &str,
        ca_pem: Option<&[u8]>,
        identity: Option<(&[u8], &[u8])>,
        development: bool,
    ) -> anyhow::Result<Self> {
        let (host, port) = parse_syslog_url(url.trim())?;
        // An address literal is checked now, like the webhook URL, so a
        // refused destination stops startup instead of retrying forever.
        let policy = crate::egress::policy().permit_loopback(development);
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
            anyhow::ensure!(
                policy.allows(ip),
                "{SYSLOG_URL_ENV} points to an address the outbound address policy refuses"
            );
        }
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| anyhow::anyhow!("{SYSLOG_URL_ENV} has an invalid host"))?;
        let roots = match ca_pem {
            None => rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            },
            Some(pem) => {
                let mut roots = rustls::RootCertStore::empty();
                for cert in CertificateDer::pem_slice_iter(pem) {
                    let cert = cert.map_err(|_| {
                        anyhow::anyhow!("{SYSLOG_CA_FILE_ENV} is not a valid PEM file")
                    })?;
                    roots.add(cert).map_err(|_| {
                        anyhow::anyhow!(
                            "{SYSLOG_CA_FILE_ENV} holds a certificate that can't be parsed"
                        )
                    })?;
                }
                anyhow::ensure!(
                    !roots.is_empty(),
                    "{SYSLOG_CA_FILE_ENV} holds no PEM certificate"
                );
                roots
            }
        };
        let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| anyhow::anyhow!("cannot build the audit syslog TLS configuration"))?
        .with_root_certificates(roots);
        let config = match identity {
            None => builder.with_no_client_auth(),
            Some((cert, key)) => {
                let chain = CertificateDer::pem_slice_iter(cert)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| {
                        anyhow::anyhow!("{SYSLOG_CLIENT_CERT_FILE_ENV} is not a valid PEM file")
                    })?;
                anyhow::ensure!(
                    !chain.is_empty(),
                    "{SYSLOG_CLIENT_CERT_FILE_ENV} holds no PEM certificate"
                );
                let key = PrivateKeyDer::from_pem_slice(key).map_err(|_| {
                    anyhow::anyhow!("{SYSLOG_CLIENT_KEY_FILE_ENV} holds no PEM private key")
                })?;
                builder.with_client_auth_cert(chain, key).map_err(|_| {
                    anyhow::anyhow!(
                        "{SYSLOG_CLIENT_CERT_FILE_ENV} and {SYSLOG_CLIENT_KEY_FILE_ENV} are not a usable certificate and key"
                    )
                })?
            }
        };
        Ok(Self {
            transport: Transport::Syslog(Syslog {
                host,
                port,
                server_name,
                tls: Arc::new(config),
                policy,
            }),
        })
    }

    /// The destination host, for status (never the path or query).
    pub fn host(&self) -> &str {
        match &self.transport {
            Transport::Webhook(webhook) => webhook.url.host_str().unwrap_or_default(),
            Transport::Syslog(syslog) => &syslog.host,
            Transport::Otlp(otlp) => otlp.url.host_str().unwrap_or_default(),
        }
    }

    /// `webhook`, `syslog` or `otlp`, for status.
    pub fn transport(&self) -> &'static str {
        match &self.transport {
            Transport::Webhook(_) => "webhook",
            Transport::Syslog(_) => "syslog",
            Transport::Otlp(_) => "otlp",
        }
    }

    /// Deliver one payload. `Err(category)` unless the receiver took it: a
    /// webhook or OTLP 2xx, or a syslog stream written and closed cleanly.
    /// A collector's 2xx can still refuse some records ([`Delivery`]).
    async fn send(&self, payload: Payload) -> Result<Delivery, &'static str> {
        match &self.transport {
            Transport::Webhook(webhook) => {
                webhook.send(&payload).await.map(|()| Delivery::default())
            }
            Transport::Syslog(syslog) => syslog
                .send(&frames(payload))
                .await
                .map(|()| Delivery::default()),
            Transport::Otlp(otlp) => otlp.send(&payload).await,
        }
    }
}

/// The URL checks and client shared by the webhook and the OTLP collector:
/// HTTPS only (plain HTTP only to loopback in development), no credentials
/// or fragment, the outbound address policy, no proxy, redirects or retries.
/// `purpose` distinguishes the webhook/syslog destination (`Purpose::Audit`)
/// from the OTLP collector (`Purpose::AuditOtlp`) so their
/// egress refusal logging policies can differ.
fn https_client(
    setting: &str,
    url: &str,
    purpose: crate::egress::Purpose,
    development: bool,
) -> anyhow::Result<(reqwest::Url, crate::egress::HttpClient)> {
    let url = reqwest::Url::parse(url).map_err(|_| anyhow::anyhow!("{setting} is not a URL"))?;
    let loopback = url.host_str().is_some_and(|h| {
        h == "localhost"
            || h.trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    anyhow::ensure!(
        url.scheme() == "https" || (development && loopback && url.scheme() == "http"),
        "{setting} must be https:// (http only to loopback in development)"
    );
    anyhow::ensure!(
        url.username().is_empty() && url.password().is_none() && url.fragment().is_none(),
        "{setting} must not contain credentials or a fragment"
    );
    let client = export_http_client(
        &url,
        purpose,
        development,
        Duration::from_secs(5),
        REQUEST_TIMEOUT,
        true,
    )?;
    Ok((url, client))
}

/// Read a PEM file at startup. Errors name the setting, never the contents.
fn read_pem_file(name: &str, path: &str) -> anyhow::Result<zeroize::Zeroizing<Vec<u8>>> {
    use std::io::Read;
    let unreadable = || anyhow::anyhow!("{name} names a file that can't be read");
    let file = std::fs::File::open(path).map_err(|_| unreadable())?;
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    file.take(PEM_FILE_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unreadable())?;
    anyhow::ensure!(
        u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= PEM_FILE_LIMIT,
        "{name} names a file larger than 1 MiB"
    );
    Ok(bytes)
}

/// `syslog+tls://host[:port]`, nothing else: no path, query, credentials or
/// plaintext scheme. IPv6 literals in brackets.
fn parse_syslog_url(url: &str) -> anyhow::Result<(String, u16)> {
    let invalid =
        || anyhow::anyhow!("{SYSLOG_URL_ENV} must be syslog+tls://host[:port] (TLS only)");
    let rest = url
        .get(..SYSLOG_SCHEME.len())
        .filter(|scheme| scheme.eq_ignore_ascii_case(SYSLOG_SCHEME))
        .and_then(|_| url.get(SYSLOG_SCHEME.len()..))
        .ok_or_else(invalid)?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (host, port) = match rest.strip_prefix('[') {
        Some(bracketed) => {
            let (host, after) = bracketed.split_once(']').ok_or_else(invalid)?;
            host.parse::<Ipv6Addr>().map_err(|_| invalid())?;
            match after {
                "" => (host, None),
                _ => (host, Some(after.strip_prefix(':').ok_or_else(invalid)?)),
            }
        }
        None => match rest.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (rest, None),
        },
    };
    let port = match port {
        None => SYSLOG_PORT,
        Some(port) => port
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| port.parse::<u16>().ok())
            .flatten()
            .filter(|port| *port != 0)
            .ok_or_else(invalid)?,
    };
    anyhow::ensure!(crate::email::valid_host(host), invalid());
    Ok((host.to_ascii_lowercase(), port))
}

impl Webhook {
    /// Sends a signed JSON body for an event batch, heartbeat or test.
    async fn send(&self, payload: &Payload) -> Result<(), &'static str> {
        let sent_at = gateway_datetime_compat::UtcInstant::now();
        let body = match payload {
            Payload::Events {
                installation,
                events,
            } => json!({
                "schema": SCHEMA,
                "installation_id": installation,
                "sent_at": sent_at,
                "events": events,
            }),
            Payload::Heartbeat {
                installation,
                next_seq,
            } => json!({
                "schema": SCHEMA,
                "installation_id": installation,
                "sent_at": sent_at,
                "heartbeat": true,
                "next_seq": next_seq,
                "events": [],
            }),
            Payload::Test { installation } => json!({
                "schema": SCHEMA,
                "installation_id": installation,
                "sent_at": sent_at,
                "test": true,
                "events": [],
            }),
        };
        let body = serde_json::to_vec(&body).map_err(|_| "body")?;
        match self.post(body).await? {
            200..=299 => Ok(()),
            status => Err(status_category(status)),
        }
    }

    /// POST one signed body. `Ok(status)` for any HTTP answer; `Err(category)`
    /// when there was none.
    async fn post(&self, body: Vec<u8>) -> Result<u16, &'static str> {
        let t = gateway_datetime_compat::UtcInstant::now().timestamp();
        let response = self
            .client
            .post(self.url.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(
                reqwest::header::USER_AGENT,
                concat!("open-model-gateway/", env!("CARGO_PKG_VERSION")),
            )
            .header("x-omg-delivery", Uuid::new_v4().to_string())
            .header("x-omg-signature", sign(&self.secret, t, &body))
            .body(body)
            .send()
            .await
            .map_err(|e| request_category(&e))?;
        Ok(response.status().as_u16())
    }
}

impl Otlp {
    /// One OTLP/HTTP JSON request. A 2xx is delivered; its body may say the
    /// collector refused some records for good (`partialSuccess`).
    async fn send(&self, payload: &Payload) -> Result<Delivery, &'static str> {
        let (body, records) = otlp_body(payload, gateway_datetime_compat::UtcInstant::now());
        let body = serde_json::to_vec(&body).map_err(|_| "body")?;
        let response = self
            .client
            .post(self.url.clone())
            .header(
                reqwest::header::USER_AGENT,
                concat!("open-model-gateway/", env!("CARGO_PKG_VERSION")),
            )
            .headers(self.headers.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| request_category(&e))?;
        match response.status().as_u16() {
            200..=299 => {}
            status => return Err(status_category(status)),
        }
        let rejected = rejected_records(&read_bounded(response, OTLP_ACK_LIMIT).await);
        Ok(Delivery {
            rejected: rejected.min(u64::try_from(records).unwrap_or(u64::MAX)),
        })
    }
}

/// At most `limit` bytes of a response body; empty when it is larger (so it
/// doesn't parse) or can't be read.
async fn read_bounded(mut response: reqwest::Response, limit: usize) -> Vec<u8> {
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) if body.len() + chunk.len() <= limit => {
                body.extend_from_slice(&chunk);
            }
            Ok(None) => return body,
            Ok(Some(_)) | Err(_) => return Vec::new(),
        }
    }
}

/// `partialSuccess.rejectedLogRecords` of an OTLP response (an int64: a
/// string or a number in JSON). Missing, zero, negative or unparsable is 0.
fn rejected_records(body: &[u8]) -> u64 {
    let Ok(ack) = serde_json::from_slice::<Value>(body) else {
        return 0;
    };
    let rejected = &ack["partialSuccess"]["rejectedLogRecords"];
    rejected
        .as_u64()
        .or_else(|| rejected.as_str()?.parse().ok())
        .unwrap_or(0)
}

impl Syslog {
    /// One connection for the whole batch, all within [`REQUEST_TIMEOUT`].
    async fn send(&self, frames: &[u8]) -> Result<(), &'static str> {
        tokio::time::timeout(REQUEST_TIMEOUT, self.session(frames))
            .await
            .unwrap_or(Err("timeout"))
    }

    async fn session(&self, frames: &[u8]) -> Result<(), &'static str> {
        // The egress policy picks the addresses (#33), each with its own short
        // connect limit; TLS still verifies `host`.
        let tcp = crate::egress::connect_tcp(
            &self.policy,
            crate::egress::Purpose::Audit,
            &self.host,
            self.port,
            CONNECT_TIMEOUT,
        )
        .await
        .map_err(|_| "connection")?;
        let mut tls = tokio_rustls::TlsConnector::from(self.tls.clone())
            .connect(self.server_name.clone(), tcp)
            .await
            .map_err(|_| "tls")?;
        tls.write_all(frames).await.map_err(io_category)?;
        tls.flush().await.map_err(io_category)?;
        // close_notify, then the end of our side of the stream.
        tls.shutdown().await.map_err(io_category)?;
        // RFC 5425 4.4: the receiver answers close_notify with its own or
        // closes. Waiting for that turns a receiver that failed mid-batch (a
        // reset) or refused our client certificate (an alert, TLS 1.3) into a
        // failure. Anything it sends is discarded.
        let mut sink = [0u8; 512];
        loop {
            match tls.read(&mut sink).await {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(error) => return Err(io_category(error)),
            }
        }
    }
}

/// A rustls error (an alert, a bad record) is `tls`; anything else on the
/// socket is `connection`.
fn io_category(error: std::io::Error) -> &'static str {
    if error
        .get_ref()
        .is_some_and(|inner| inner.is::<rustls::Error>())
    {
        "tls"
    } else {
        "connection"
    }
}

/// The RFC 5425 frames for a payload: one RFC 5424 message per event.
fn frames(payload: Payload) -> Vec<u8> {
    let at = gateway_datetime_compat::UtcInstant::now();
    match payload {
        Payload::Events {
            installation,
            events,
        } => events
            .into_iter()
            .flat_map(|event| {
                let id = msgid(event["action"].as_str().unwrap_or_default());
                frame(
                    at,
                    installation,
                    &id,
                    &json!({"schema": SCHEMA, "installation_id": installation, "event": event}),
                )
            })
            .collect(),
        Payload::Heartbeat {
            installation,
            next_seq,
        } => frame(
            at,
            installation,
            "heartbeat",
            &json!({"schema": SCHEMA, "installation_id": installation, "heartbeat": true, "next_seq": next_seq}),
        ),
        Payload::Test { installation } => frame(
            at,
            installation,
            "test",
            &json!({"schema": SCHEMA, "installation_id": installation, "test": true}),
        ),
    }
}

/// `<len> <109>1 <time> <installation> open-model-gateway - <MSGID> - <JSON>`:
/// RFC 5425 octet counting around an RFC 5424 message without structured
/// data or BOM.
fn frame(
    at: gateway_datetime_compat::UtcInstant,
    installation: Uuid,
    msgid: &str,
    json: &Value,
) -> Vec<u8> {
    let message = format!(
        "<{PRI}>1 {} {installation} {APP_NAME} - {msgid} - {json}",
        gateway_datetime_compat::format::syslog_millis(at)
    );
    format!("{} {message}", message.len()).into_bytes()
}

/// RFC 5424 MSGID: the action, at most 32 characters, printable ASCII (33 to
/// 126) only.
fn msgid(action: &str) -> String {
    let id: String = action
        .chars()
        .take(MSGID_MAX)
        .map(|c| if ('!'..='~').contains(&c) { c } else { '_' })
        .collect();
    if id.is_empty() { "-".to_owned() } else { id }
}

/// HMAC-SHA256 (RFC 2104) over SHA-256, so no new dependency is needed.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let pad = |byte: u8| block.map(|b| b ^ byte);
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

/// The `X-OMG-Signature` value: `t=<unix>,v1=<hex HMAC of "<t>.<body>">`.
pub fn sign(secret: &[u8], t: i64, body: &[u8]) -> String {
    let mut message = format!("{t}.").into_bytes();
    message.extend_from_slice(body);
    format!("t={t},v1={}", hex::encode(hmac_sha256(secret, &message)))
}

/// Apply this replica's setting at startup. `On` turns export on (and
/// records the destination host); `Off` turns it off; `Unset` changes
/// nothing. Each real transition is itself an audit event: `disabled` is
/// queued while export is still on and `enabled` once it is, so the SIEM sees
/// where a gap begins and ends. Turning it on starts the queue from now.
pub async fn sync_state(store: &Store, setting: &Setting) -> Result<(), sqlx::Error> {
    // The `audit_export.enabled`/`disabled` markers are written by triggers on
    // `audit_export_state` (0048), for any role that changes it.
    let mut tx = crate::db::begin(&store.pool).await?;
    match setting {
        Setting::Unset => {}
        Setting::On(exporter) => {
            let turned_on = sqlx::query("UPDATE audit_export_state SET enabled=true,enabled_at=now(),destination_host=$1 WHERE NOT enabled")
                .bind(exporter.host())
                .execute(&mut *tx)
                .await?
                .rows_affected()
                > 0;
            if !turned_on {
                sqlx::query("UPDATE audit_export_state SET destination_host=$1")
                    .bind(exporter.host())
                    .execute(&mut *tx)
                    .await?;
            }
        }
        Setting::Off => {
            let on: bool = sqlx::query_scalar("SELECT enabled FROM audit_export_state FOR UPDATE")
                .fetch_one(&mut *tx)
                .await?;
            if on {
                sqlx::query("UPDATE audit_export_state SET enabled=false,enabled_at=NULL,destination_host=NULL")
                    .execute(&mut *tx)
                    .await?;
            }
        }
    }
    tx.commit().await
}

/// What one delivery run did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing queued, or backing off.
    Idle,
    /// Accepted by the receiver (this many events).
    Delivered(usize),
    /// Not accepted; retried after the backoff.
    Failed(&'static str),
    /// Nothing to deliver for [`HEARTBEAT`]: a heartbeat was accepted.
    Heartbeat,
}

/// An idle export sends a heartbeat this long after its last accepted request.
pub const HEARTBEAT: Duration = Duration::from_secs(60);
/// Queue rows numbered per run.
const NUMBER_BATCH: i64 = 1000;

/// Number queued events in order, before their first delivery attempt (#174).
/// The counter row is locked only here, by the exporter; enqueueing never
/// touches it. The rows are locked before numbering (a concurrent delete
/// can't make the count and the numbers differ), and numbering starts above
/// any number already in the queue, so a number planted with the runtime
/// credential becomes a visible gap, never a collision that stalls export.
async fn number_queue(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>) -> Result<(), sqlx::Error> {
    let next: i64 = sqlx::query_scalar("SELECT greatest(s.next_seq,(SELECT coalesce(max(seq),0)+1 FROM audit_export_queue)) FROM audit_export_state s FOR UPDATE OF s")
        .fetch_one(&mut **tx)
        .await?;
    let ids: Vec<Uuid> = sqlx::query_scalar("SELECT event_id FROM audit_export_queue WHERE seq IS NULL ORDER BY event_created_at,event_id LIMIT $1 FOR UPDATE")
        .bind(NUMBER_BATCH)
        .fetch_all(&mut **tx)
        .await?;
    if ids.is_empty() {
        return Ok(());
    }
    sqlx::query("UPDATE audit_export_queue q SET seq=$1+o.k-1 FROM unnest($2::uuid[]) WITH ORDINALITY AS o(event_id,k) WHERE q.event_id=o.event_id")
        .bind(next)
        .bind(&ids)
        .execute(&mut **tx)
        .await?;
    sqlx::query("UPDATE audit_export_state SET next_seq=$1")
        .bind(next + i64::try_from(ids.len()).unwrap_or(i64::MAX))
        .execute(&mut **tx)
        .await?;
    Ok(())
}

// The additive `omg.audit.v1` field `admin_token_id` contains the token's
// UUID for an admin-token event and null for a browser-session event.
// Token digests and plaintext stay out of the export (docs/operations.md).
const EVENT: &str = "jsonb_build_object('id',a.id,'occurred_at',a.created_at,'action',a.action,'resource',jsonb_build_object('type',a.resource_type,'id',a.resource_id),'actor',CASE WHEN a.actor_user_id IS NULL THEN NULL ELSE jsonb_build_object('id',a.actor_user_id,'label',(SELECT coalesce(nullif(btrim(u.display_name),''),u.email,'Retained identity') FROM users u WHERE u.id=a.actor_user_id)) END,'workspace',CASE WHEN w.id IS NULL THEN NULL ELSE jsonb_build_object('id',w.id,'name',w.name,'kind',w.kind) END,'admin_token_id',a.admin_token_id,'metadata',a.metadata)";

fn backoff(attempts: i32) -> f64 {
    2f64.powi(attempts.clamp(0, 16))
        .min(MAX_BACKOFF.as_secs_f64())
}

/// Deliver the oldest queued events once (the lease holder's loop calls it).
#[cfg_attr(
    not(test),
    expect(clippy::too_many_lines, clippy::cognitive_complexity, reason = "#499")
)]
pub async fn deliver_once(
    store: &Store,
    exporter: &Exporter,
    fence: Option<&crate::leases::Fence>,
) -> Result<Outcome, sqlx::Error> {
    // 1. Number new events, then read the batch (in sequence order) unless
    //    backing off.
    let mut tx = crate::db::begin(&store.pool).await?;
    crate::leases::fence(&mut tx, fence).await?;
    number_queue(&mut tx).await?;
    let (due, attempts, installation, quiet, next_seq): (bool, i32, Uuid, bool, i64) = sqlx::query_as("SELECT s.next_attempt_at<=now(),s.attempts,(SELECT id FROM installation),s.enabled AND (s.last_success_at IS NULL OR s.last_success_at<=now()-make_interval(secs=>$1)),s.next_seq FROM audit_export_state s")
        .bind(HEARTBEAT.as_secs_f64())
        .fetch_one(&mut *tx)
        .await?;
    if !due {
        tx.commit().await?;
        return Ok(Outcome::Idle);
    }
    let rows: Vec<(Uuid, i64, Option<Value>)> = sqlx::query_as(&format!("SELECT q.event_id,q.seq,CASE WHEN a.id IS NULL OR NOT (a.workspace_id IS NULL OR w.kind IN ('team','project')) THEN NULL ELSE {EVENT} END FROM audit_export_queue q LEFT JOIN audit_events a ON a.id=q.event_id AND a.created_at=q.event_created_at LEFT JOIN workspaces w ON w.id=a.workspace_id WHERE q.seq IS NOT NULL ORDER BY q.seq LIMIT $1"))
        .bind(BATCH)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    let heartbeat = rows.is_empty();
    if heartbeat && !quiet {
        return Ok(Outcome::Idle);
    }
    let ids: Vec<Uuid> = rows.iter().map(|(id, _, _)| *id).collect();
    let events: Vec<Value> = rows
        .into_iter()
        .filter_map(|(_, seq, event)| {
            event.map(|mut event| {
                event["seq"] = json!(seq);
                event
            })
        })
        .collect();
    let missing = ids.len() - events.len();
    if missing > 0 {
        // A partition archived before its events were exported, or a row that
        // isn't platform-visible (re-checked above): counted, logged, skipped;
        // its number stays a gap the receiver sees.
        crate::metrics::METRICS.audit_export_skipped(missing as u64);
        tracing::warn!(
            missing,
            "queued audit events no longer in the database; skipped"
        );
    }
    // 2. Deliver, outside any transaction. An idle export sends a heartbeat
    //    instead: every number below `next_seq` has been delivered or skipped.
    let sent = events.len();
    let result = if heartbeat {
        exporter
            .send(Payload::Heartbeat {
                installation,
                next_seq,
            })
            .await
    } else if events.is_empty() {
        Ok(Delivery::default())
    } else {
        exporter
            .send(Payload::Events {
                installation,
                events,
            })
            .await
    };
    // 3. Record the outcome, fenced: a holder whose term ended commits nothing.
    let mut tx = crate::db::begin(&store.pool).await?;
    crate::leases::fence(&mut tx, fence).await?;
    // Records an OTLP collector refused for good (#108) are delivered as far
    // as the queue goes (never retried), but recorded as the last error.
    let rejected = result.map_or(0, |delivery| delivery.rejected);
    let error = (rejected > 0).then_some("otlp_rejected");
    // A refused heartbeat didn't reach the receiver: a failure, backed off.
    let result = match result {
        Ok(_) if heartbeat && rejected > 0 => Err("otlp_rejected"),
        other => other,
    };
    let all_rejected = !heartbeat && rejected > 0 && rejected >= u64::try_from(sent).unwrap_or(0);
    let outcome = match result {
        Ok(_) if heartbeat => {
            sqlx::query("UPDATE audit_export_state SET attempts=0,next_attempt_at='-infinity',last_success_at=now(),last_heartbeat_at=now(),last_error=$1,last_error_at=CASE WHEN $1::text IS NULL THEN last_error_at ELSE now() END")
                .bind(error)
                .execute(&mut *tx)
                .await?;
            Outcome::Heartbeat
        }
        Ok(_) => {
            sqlx::query("DELETE FROM audit_export_queue WHERE event_id=ANY($1)")
                .bind(&ids)
                .execute(&mut *tx)
                .await?;
            let accepted = u64::try_from(sent)
                .unwrap_or(u64::MAX)
                .saturating_sub(rejected);
            // A batch the collector refused entirely isn't a success: the
            // last delivery time (and so the backlog and silence alerts) stays.
            sqlx::query("UPDATE audit_export_state SET attempts=0,next_attempt_at='-infinity',last_success_at=CASE WHEN $3 THEN last_success_at ELSE now() END,last_error=$2,last_error_at=CASE WHEN $2::text IS NULL THEN last_error_at ELSE now() END,delivered_total=delivered_total+$1")
                .bind(i64::try_from(accepted).unwrap_or(i64::MAX))
                .bind(error)
                .bind(all_rejected)
                .execute(&mut *tx)
                .await?;
            Outcome::Delivered(sent)
        }
        Err(category) => {
            sqlx::query("UPDATE audit_export_state SET attempts=attempts+1,next_attempt_at=now()+make_interval(secs=>$1),last_error=$2,last_error_at=now()")
                .bind(backoff(attempts))
                .bind(category)
                .execute(&mut *tx)
                .await?;
            Outcome::Failed(category)
        }
    };
    tx.commit().await?;
    if rejected > 0 && !heartbeat {
        crate::metrics::METRICS.audit_export_rejected(rejected);
        tracing::warn!(
            rejected,
            "the OTLP collector refused audit records; they are not retried"
        );
    }
    // Heartbeats aren't deliveries (a failed one counts as a failure).
    if outcome != Outcome::Heartbeat {
        crate::metrics::METRICS.audit_export_delivery(match outcome {
            Outcome::Delivered(_) => "delivered",
            _ => "failed",
        });
    }
    Ok(outcome)
}

fn status_category(status: u16) -> &'static str {
    match status {
        400..=499 => "http_4xx",
        500..=599 => "http_5xx",
        _ => "http_other",
    }
}

/// A test delivery: `"test": true` and no events (a signed webhook body, one
/// syslog message with MSGID `test`, or one OTLP record `omg.audit.test`).
/// Doesn't touch the queue or the status. A collector that refuses the test
/// record fails the test (`otlp_rejected`).
pub async fn send_test(store: &Store, exporter: &Exporter) -> Result<(), &'static str> {
    let installation: Uuid = sqlx::query_scalar("SELECT id FROM installation")
        .fetch_one(&store.pool)
        .await
        .map_err(|_| "database")?;
    match exporter.send(Payload::Test { installation }).await? {
        Delivery { rejected: 0 } => Ok(()),
        Delivery { .. } => Err("otlp_rejected"),
    }
}

mod backlog;

/// Status for Admin › Settings › Audit export. Never the URL or secret.
pub async fn status(store: &Store) -> Result<Value, sqlx::Error> {
    backlog::status_with_cap(store, backlog::SCAN_CAP, SCHEMA).await
}

/// The `start` delivery-failure/recovery log for one run's [`Outcome`]:
/// the OTLP collector host must not be named on every failed attempt (this
/// loop retries every 2s, backed off), the same per-attempt destination
/// leak the DNS-refusal layer avoids for telemetry export.
/// `otlp_failing` is owned by the caller's single loop
/// iteration (`start` is one sequential task, never a shared `Exporter`
/// across tasks, so a plain `Cell` - no atomics - is enough): only an OTLP
/// exporter logs a fixed, host-free warning on the transition into failure
/// and back, instead of naming the destination on every attempt. A
/// webhook/syslog destination's host is unchanged: named on every failure,
/// which is what operators rely on to triage a misconfigured destination.
fn log_delivery_outcome(outcome: &Outcome, exporter: &Exporter, otlp_failing: &Cell<bool>) {
    match *outcome {
        Outcome::Failed(category) if exporter.transport() == "otlp" => {
            log_otlp_failure(category, otlp_failing);
        }
        Outcome::Failed(category) => log_failure(category, exporter),
        // Only an actual successful attempt (a delivery or heartbeat) is a
        // recovery: `Outcome::Idle` can mean "still backing off, not
        // attempted yet" and must never clear the flag or claim recovery.
        Outcome::Delivered(_) | Outcome::Heartbeat
            if exporter.transport() == "otlp" && otlp_failing.replace(false) =>
        {
            log_otlp_recovery();
        }
        _ => {}
    }
}

/// An OTLP failure: a fixed, host-free warning, only on the transition into failure.
fn log_otlp_failure(category: &'static str, otlp_failing: &Cell<bool>) {
    if !otlp_failing.replace(true) {
        tracing::warn!(
            category,
            transport = "otlp",
            "audit export delivery to the OTLP collector failed; retrying with backoff (destination omitted; repeated failures are not re-logged until it recovers)"
        );
    }
}

/// A webhook or syslog failure: the destination host is named on every failure.
fn log_failure(category: &'static str, exporter: &Exporter) {
    tracing::warn!(
        category,
        host = exporter.host(),
        transport = exporter.transport(),
        "audit export delivery failed; retrying with backoff"
    );
}

/// An OTLP delivery after a failure.
fn log_otlp_recovery() {
    tracing::warn!(
        transport = "otlp",
        "audit export delivery to the OTLP collector is succeeding again"
    );
}

/// The exporter loop for `serve`: only the `audit_export` lease holder
/// delivers; a full batch goes again at once, otherwise every 2 seconds.
pub fn start(store: Store, exporter: std::sync::Arc<Exporter>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let otlp_failing = Cell::new(false);
        let mut backlog_tick = 0u64;
        loop {
            tick.tick().await;
            // The backlog gauges come from the delivering replica only,
            // amortized across ticks (immediate on lease acquisition).
            if store
                .leases()
                .is_none_or(|leases| leases.held(crate::leases::Lease::AuditExport).is_some())
            {
                if backlog_tick == 0 {
                    record_backlog(&store).await;
                }
                backlog_tick = (backlog_tick + 1) % backlog::POLL_TICKS;
            } else {
                backlog_tick = 0;
            }
            for _ in 0..20 {
                let fence = match store.leases() {
                    Some(leases) => match leases.held(crate::leases::Lease::AuditExport) {
                        Some(fence) => Some(fence),
                        None => break,
                    },
                    None => None,
                };
                match tokio::time::timeout(
                    REQUEST_TIMEOUT * 3,
                    deliver_once(&store, &exporter, fence.as_ref()),
                )
                .await
                {
                    Ok(Ok(outcome @ Outcome::Delivered(n)))
                        if i64::try_from(n).unwrap_or(0) == BATCH =>
                    {
                        log_delivery_outcome(&outcome, &exporter, &otlp_failing);
                        continue;
                    }
                    Ok(Ok(outcome @ Outcome::Failed(_))) => {
                        log_delivery_outcome(&outcome, &exporter, &otlp_failing);
                        break;
                    }
                    Ok(Err(error)) if crate::leases::is_fenced(&error) => break,
                    Ok(Err(_)) | Err(_) => {
                        tracing::warn!("audit export run incomplete; retrying");
                        break;
                    }
                    Ok(Ok(outcome)) => {
                        log_delivery_outcome(&outcome, &exporter, &otlp_failing);
                        break;
                    }
                }
            }
        }
    })
}

async fn record_backlog(store: &Store) {
    if let Ok((queued, oldest)) =
        backlog::query_backlog(store, backlog::SCAN_CAP, backlog::STATEMENT_TIMEOUT_MS).await
    {
        crate::metrics::METRICS.audit_export_backlog(queued, oldest.unwrap_or(0.0));
    }
}

#[cfg(test)]
pub(crate) mod pki {
    //! Test PKI for the syslog transport (#107), generated with the `openssl` CLI
    //! (P-256, valid 2026 to 2126): a CA, a receiver certificate for 127.0.0.1 and
    //! localhost and one for another name (same key), a client certificate (all
    //! signed by the CA), and an unrelated CA.
    pub(crate) const CA: &str = "-----BEGIN CERTIFICATE-----
MIIBkjCCATmgAwIBAgIUKahYf7QPSYFha6+yWuXhelwBAQUwCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLT01HIFRlc3QgQ0EwIBcNMjYwMTAxMDAwMDAwWhgPMjEyNjAx
MDEwMDAwMDBaMBYxFDASBgNVBAMMC09NRyBUZXN0IENBMFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAEG91hAc1RCG5918cbTDiFUzVoZdJgviLca8E0pqf6r5R9Dp1T
kz4ZVF2PBb2vRhQbOqtGIGGVQun2985wQGDw0KNjMGEwHwYDVR0jBBgwFoAUwVtb
Hi8i6H6JK8MwFXQqzVrspI8wDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMC
AQYwHQYDVR0OBBYEFMFbWx4vIuh+iSvDMBV0Ks1a7KSPMAoGCCqGSM49BAMCA0cA
MEQCIGAcCPbBblVzsp1NwOYvXCOq+9Dd4Wm31YmIQd53Bww8AiA+fZ/bRchz1t8Q
2uH+ATSczUV2iUeqx+wDpYWusexEDg==
-----END CERTIFICATE-----
";
    pub(crate) const OTHER_CA: &str = "-----BEGIN CERTIFICATE-----
MIIBpjCCAU2gAwIBAgIUYpUDpfHgyL62mSSc6ydAac++jfwwCgYIKoZIzj0EAwIw
IDEeMBwGA1UEAwwVT01HIFVucmVsYXRlZCBUZXN0IENBMCAXDTI2MDEwMTAwMDAw
MFoYDzIxMjYwMTAxMDAwMDAwWjAgMR4wHAYDVQQDDBVPTUcgVW5yZWxhdGVkIFRl
c3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARBEMpFFwk+kjwdvG7mUc5r
hVRKbmwqQlm9uFAeSjG6jMhzJzUKQJG47JtfYkRGHYVwzdXz5d7PF5451B8tptuG
o2MwYTAfBgNVHSMEGDAWgBSgb9BJqkH01pXp1We9UIEmvj53QTAPBgNVHRMBAf8E
BTADAQH/MA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUoG/QSapB9NaV6dVnvVCB
Jr4+d0EwCgYIKoZIzj0EAwIDRwAwRAIgXe664gHxHXPaw4UkLKt5EUY9j1eQw0c6
HKhjYeg7+SACIHwuA9H9xeQKzPdkExqAonuKAeFT7He4iJ/+UzFRG3Tf
-----END CERTIFICATE-----
";
    pub(crate) const SERVER_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIByTCCAW+gAwIBAgIURx9n10MhilUEloMJ/O4DKBWnQQkwCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLT01HIFRlc3QgQ0EwIBcNMjYwMTAxMDAwMDAwWhgPMjEyNjAx
MDEwMDAwMDBaMBwxGjAYBgNVBAMMEW9tZy10ZXN0LXJlY2VpdmVyMFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAEolRPOpACXzYb+/YEDArshWuygf8G7RmxToatT037
/5tNv5Se3hHcP2ujRwLiIzoAisPZXURyY3OojJIeWbrPtqOBkjCBjzAMBgNVHRMB
Af8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAfBgNV
HSMEGDAWgBTBW1seLyLofokrwzAVdCrNWuykjzAaBgNVHREEEzARhwR/AAABggls
b2NhbGhvc3QwHQYDVR0OBBYEFHB8pgvbZdfrLdHF7CsxAZY9ZRUOMAoGCCqGSM49
BAMCA0gAMEUCIG1g+Tngl4j9YNByir09OdQ1i+A8o5bTIsWFfQp8Bn1WAiEAxvNQ
ISAhBc4rf7HIuml6NoGmuZ/wA8y+5rAFbcR61nM=
-----END CERTIFICATE-----
";
    /// Signed by [`CA`] for `siem.example.test` only: a name mismatch on 127.0.0.1.
    pub(crate) const WRONG_NAME_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIByzCCAXGgAwIBAgIURx9n10MhilUEloMJ/O4DKBWnQQowCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLT01HIFRlc3QgQ0EwIBcNMjYwMTAxMDAwMDAwWhgPMjEyNjAx
MDEwMDAwMDBaMBwxGjAYBgNVBAMMEXNpZW0uZXhhbXBsZS50ZXN0MFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAEolRPOpACXzYb+/YEDArshWuygf8G7RmxToatT037
/5tNv5Se3hHcP2ujRwLiIzoAisPZXURyY3OojJIeWbrPtqOBlDCBkTAMBgNVHRMB
Af8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAfBgNV
HSMEGDAWgBTBW1seLyLofokrwzAVdCrNWuykjzAcBgNVHREEFTATghFzaWVtLmV4
YW1wbGUudGVzdDAdBgNVHQ4EFgQUcHymC9tl1+st0cXsKzEBlj1lFQ4wCgYIKoZI
zj0EAwIDSAAwRQIhAPRFQ2NvkN0cLpP+XgwqVAB2te6Pyf1TjVkYxjEmo5sFAiAi
rSyeJxZiykjKEO8laqUBIIrRvrssu5Ma/6h9HU/DSw==
-----END CERTIFICATE-----
";
    pub(crate) const SERVER_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgNM/I9lDtGbEloYt9
3ysQIi9VLLr5aUIHS3WiNMGDC/GhRANCAASiVE86kAJfNhv79gQMCuyFa7KB/wbt
GbFOhq1PTfv/m02/lJ7eEdw/a6NHAuIjOgCKw9ldRHJjc6iMkh5Zus+2
-----END PRIVATE KEY-----
";
    pub(crate) const CLIENT_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBqzCCAVCgAwIBAgIURx9n10MhilUEloMJ/O4DKBWnQQswCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLT01HIFRlc3QgQ0EwIBcNMjYwMTAxMDAwMDAwWhgPMjEyNjAx
MDEwMDAwMDBaMBsxGTAXBgNVBAMMEG9tZy10ZXN0LWdhdGV3YXkwWTATBgcqhkjO
PQIBBggqhkjOPQMBBwNCAAQaZK7/hkSw3WAqlb2FAsjOSmj64iKaPQRhI+zyaFt0
RDFdpYeRxeNUjnyCkqAfcm7oPDyqLNrA5LrQoU1mak4Vo3UwczAMBgNVHRMBAf8E
AjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAjAfBgNVHSME
GDAWgBTBW1seLyLofokrwzAVdCrNWuykjzAdBgNVHQ4EFgQUg0QvXAn0C7kAy4tX
Kb5qA4EVU7gwCgYIKoZIzj0EAwIDSQAwRgIhAMexI2/Y6lc+K07HHYPRlB4hj6TD
yi0x58TJ4NJ0BF69AiEA2Q7WZmmUR28o9oeAzAbaTL+MSCsy2Oh+gMiOBglncX4=
-----END CERTIFICATE-----
";
    pub(crate) const CLIENT_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgAxk2rqE1tw7NMsZd
8dO9d4Hs6FWuIakUar1baq6OH0OhRANCAAQaZK7/hkSw3WAqlb2FAsjOSmj64iKa
PQRhI+zyaFt0RDFdpYeRxeNUjnyCkqAfcm7oPDyqLNrA5LrQoU1mak4V
-----END PRIVATE KEY-----
";
}

#[cfg(test)]
#[path = "audit_export_tests.rs"]
mod tests;

#[cfg(all(test, feature = "integration-tests"))]
#[path = "audit_export_database_tests.rs"]
mod database;
