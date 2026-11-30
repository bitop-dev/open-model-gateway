//! The metrics request's credential (#58) against a mock `/metrics` that
//! requires it: the right credential reads; a wrong or missing one, or a
//! reference that cannot be resolved, fails closed with a cause that names
//! no secret; the header goes to the approved metrics URL only, never to a
//! redirect target.
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};

use super::super::{MetricsGate, Reading};
use super::{MetricsAuth, MetricsAuthKind, fetch_reading};
use crate::{
    inference::error::InferenceError,
    providers::{
        local::endpoints::ApprovedEndpoints,
        secrets::{EnvSecrets, Secret, SecretResolver},
    },
};

const TOKEN: &str = "metrics-token-7f3a";
const PASSWORD: &str = "metrics-password-91c2";
const BODY: &str = "vllm:num_requests_waiting 2\nvllm:num_requests_running 1\n";

/// References resolved from a fixed map (no process environment).
struct Fixed(HashMap<&'static str, &'static str>);
impl SecretResolver for Fixed {
    fn resolve(&self, reference: &str) -> Result<Secret, InferenceError> {
        let value = self.0.get(reference).ok_or(InferenceError::Configuration)?;
        Secret::new((*value).to_owned())
    }
}
fn secrets() -> Fixed {
    Fixed(HashMap::from([
        ("env:METRICS_TOKEN", TOKEN),
        ("env:METRICS_PASSWORD", PASSWORD),
        ("env:WRONG", "not-the-token"),
    ]))
}

/// Every request's `Authorization` header (None: no header), per path.
#[derive(Default)]
struct Seen(Mutex<Vec<(String, Option<String>)>>);
impl Seen {
    fn all(&self) -> Vec<(String, Option<String>)> {
        self.0.lock().unwrap().clone()
    }
}

fn record(seen: &Seen, path: &str, headers: &HeaderMap) -> Option<String> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .map(|v| v.to_str().unwrap().to_owned());
    seen.0.lock().unwrap().push((path.to_owned(), auth.clone()));
    auth
}

/// A `/metrics` that answers only `expected`; `/redirect/metrics` sends a
/// 302 to `target`.
async fn server(expected: String, target: Option<String>) -> (u16, Arc<Seen>) {
    let seen = Arc::new(Seen::default());
    type S = (Arc<Seen>, String, Option<String>);
    let app = Router::new()
        .route(
            "/metrics",
            get(
                |State((seen, expected, _)): State<S>, headers: HeaderMap| async move {
                    match record(&seen, "/metrics", &headers) {
                        Some(auth) if auth == expected => BODY.into_response(),
                        Some(_) => StatusCode::FORBIDDEN.into_response(),
                        None => StatusCode::UNAUTHORIZED.into_response(),
                    }
                },
            ),
        )
        .route(
            "/redirect/metrics",
            get(
                |State((seen, _, target)): State<S>, headers: HeaderMap| async move {
                    record(&seen, "/redirect/metrics", &headers);
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, target.unwrap_or_default())
                        .body(axum::body::Body::empty())
                        .unwrap()
                },
            ),
        )
        .with_state((seen.clone(), expected, target));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (port, seen)
}

fn bearer(reference: &str) -> MetricsAuth {
    MetricsAuth {
        kind: MetricsAuthKind::Bearer,
        token_ref: Some(reference.into()),
        username: None,
        password_ref: None,
    }
}
fn basic(username: &str, reference: &str) -> MetricsAuth {
    MetricsAuth {
        kind: MetricsAuthKind::Basic,
        token_ref: None,
        username: Some(username.into()),
        password_ref: Some(reference.into()),
    }
}
fn gate(url: String, auth: Option<MetricsAuth>) -> MetricsGate {
    MetricsGate {
        url,
        max_waiting: Some(0),
        max_running: None,
        max_kv_cache_percent: None,
        auth,
    }
}
async fn read(
    approvals: &ApprovedEndpoints,
    url: String,
    auth: Option<MetricsAuth>,
) -> Result<Reading, &'static str> {
    fetch_reading(
        Some(approvals),
        &secrets(),
        &gate(url, auth),
        Duration::from_secs(2),
    )
    .await
}

#[tokio::test]
async fn the_right_bearer_token_reads_and_anything_else_fails_closed() {
    let (port, seen) = server(format!("Bearer {TOKEN}"), None).await;
    let approvals = ApprovedEndpoints::for_test(&format!("http://fixture.invalid:{port}/v1"));
    let url = format!("http://fixture.invalid:{port}/metrics");
    let reading = read(&approvals, url.clone(), Some(bearer("env:METRICS_TOKEN"))).await;
    assert_eq!(reading.unwrap().waiting, Some(2));
    // A wrong token (403) and no credential (401) read as `unauthorized`.
    assert_eq!(
        read(&approvals, url.clone(), Some(bearer("env:WRONG"))).await,
        Err("unauthorized")
    );
    assert_eq!(
        read(&approvals, url.clone(), None).await,
        Err("unauthorized")
    );
    // A reference that cannot be resolved sends nothing.
    let before = seen.all().len();
    assert_eq!(
        read(&approvals, url.clone(), Some(bearer("env:MISSING"))).await,
        Err("credential_unavailable")
    );
    assert_eq!(seen.all().len(), before, "nothing is sent unresolved");
    assert_eq!(
        seen.all(),
        [
            ("/metrics".to_owned(), Some(format!("Bearer {TOKEN}"))),
            (
                "/metrics".to_owned(),
                Some("Bearer not-the-token".to_owned())
            ),
            ("/metrics".to_owned(), None),
        ]
    );
}

#[tokio::test]
async fn the_right_basic_credential_reads() {
    use base64::Engine as _;
    let pair = base64::engine::general_purpose::STANDARD.encode(format!("scraper:{PASSWORD}"));
    let (port, _) = server(format!("Basic {pair}"), None).await;
    let approvals = ApprovedEndpoints::for_test(&format!("http://fixture.invalid:{port}/v1"));
    let url = format!("http://fixture.invalid:{port}/metrics");
    let reading = read(
        &approvals,
        url.clone(),
        Some(basic("scraper", "env:METRICS_PASSWORD")),
    );
    assert_eq!(reading.await.unwrap().running, Some(1));
    for auth in [
        basic("other", "env:METRICS_PASSWORD"),
        basic("scraper", "env:WRONG"),
        // The token reference of a bearer credential is no basic password.
        bearer("env:METRICS_PASSWORD"),
    ] {
        assert_eq!(
            read(&approvals, url.clone(), Some(auth)).await,
            Err("unauthorized")
        );
    }
    assert_eq!(
        read(&approvals, url, Some(basic("scraper", "env:MISSING"))).await,
        Err("credential_unavailable")
    );
}

/// The pinned client follows no redirect: a 302 from the approved metrics
/// URL is a failed reading, and its target (another origin, approved or
/// not) never receives the request or the header.
#[tokio::test]
async fn the_credential_never_follows_a_redirect() {
    let (target, target_seen) = server(format!("Bearer {TOKEN}"), None).await;
    for location in [
        format!("http://127.0.0.1:{target}/metrics"),
        format!("http://fixture.invalid:{target}/metrics"),
    ] {
        let (port, seen) = server(String::new(), Some(location)).await;
        // The prefix `/redirect` is part of the approved base.
        let approvals = ApprovedEndpoints::for_test_all(&[
            format!("http://fixture.invalid:{port}/redirect/v1"),
            format!("http://fixture.invalid:{target}/v1"),
        ]);
        let reading = read(
            &approvals,
            format!("http://fixture.invalid:{port}/redirect/metrics"),
            Some(bearer("env:METRICS_TOKEN")),
        )
        .await;
        assert_eq!(reading, Err("http_status"));
        assert_eq!(seen.all().len(), 1);
    }
    assert!(
        target_seen.all().is_empty(),
        "a redirect target was reached"
    );
}

/// The header goes only to the gate's own approved metrics URL: a URL off
/// the approved origins is refused before any request is built.
#[tokio::test]
async fn an_unapproved_url_gets_nothing() {
    let (port, seen) = server(format!("Bearer {TOKEN}"), None).await;
    let approvals = ApprovedEndpoints::for_test("http://fixture.invalid:1/v1");
    for url in [
        format!("http://fixture.invalid:{port}/metrics"),
        format!("http://127.0.0.1:{port}/metrics"),
    ] {
        assert_eq!(
            read(&approvals, url, Some(bearer("env:METRICS_TOKEN"))).await,
            Err("not_approved")
        );
    }
    assert_eq!(
        fetch_reading(
            None,
            &secrets(),
            &gate(
                format!("http://fixture.invalid:{port}/metrics"),
                Some(bearer("env:METRICS_TOKEN"))
            ),
            Duration::from_secs(2),
        )
        .await,
        Err("not_approved")
    );
    assert!(seen.all().is_empty());
}

/// A credential shows its kind (and a basic username) only: neither a
/// reference nor a value is serialized, and its validation messages are
/// fixed text.
#[test]
fn a_credential_never_serializes_its_reference() {
    for (auth, shown) in [
        (
            bearer("env:METRICS_TOKEN"),
            serde_json::json!({"kind": "bearer"}),
        ),
        (
            basic("scraper", "env:METRICS_PASSWORD"),
            serde_json::json!({"kind": "basic", "username": "scraper"}),
        ),
    ] {
        let text = serde_json::to_string(&gate("http://h:1/metrics".into(), Some(auth))).unwrap();
        assert!(!text.contains("METRICS_"), "{text}");
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["auth"], shown);
    }
    let allow = EnvSecrets::from_lookup(["METRICS_TOKEN".to_owned()], |_| None);
    assert_eq!(bearer("env:METRICS_TOKEN").validate(&allow), Ok(()));
    for bad in [
        bearer("env:OTHER"),
        bearer("env:metrics_token"),
        bearer("METRICS_TOKEN"),
        basic("a:b", "env:METRICS_TOKEN"),
        basic("", "env:METRICS_TOKEN"),
        basic(&"u".repeat(129), "env:METRICS_TOKEN"),
        MetricsAuth {
            username: Some("scraper".into()),
            ..bearer("env:METRICS_TOKEN")
        },
        MetricsAuth {
            token_ref: Some("env:METRICS_TOKEN".into()),
            ..basic("scraper", "env:METRICS_TOKEN")
        },
        MetricsAuth {
            kind: MetricsAuthKind::None,
            token_ref: None,
            username: None,
            password_ref: None,
        },
    ] {
        let message = bad.validate(&allow).unwrap_err();
        assert!(!message.contains("METRICS_TOKEN") && !message.contains("OTHER"));
    }
    assert_eq!(
        basic(&"u".repeat(128), "env:METRICS_TOKEN").validate(&allow),
        Ok(())
    );
}

/// An absent credential keeps the stored one only while the URL is the
/// same; `none` removes it; a named one replaces it.
#[test]
fn a_write_keeps_replaces_or_removes_the_stored_credential() {
    let stored = gate(
        "http://h:1/metrics".into(),
        Some(bearer("env:METRICS_TOKEN")),
    );
    let mut kept = gate("http://h:1/metrics".into(), None);
    kept.keep_credential(Some(&stored)).unwrap();
    assert_eq!(kept.auth, stored.auth);
    let mut moved = gate("http://h:2/metrics".into(), None);
    assert!(moved.keep_credential(Some(&stored)).is_err());
    let none = MetricsAuth {
        kind: MetricsAuthKind::None,
        token_ref: None,
        username: None,
        password_ref: None,
    };
    let mut cleared = gate("http://h:2/metrics".into(), Some(none.clone()));
    cleared.keep_credential(Some(&stored)).unwrap();
    assert_eq!(cleared.auth, None);
    let mut replaced = gate("http://h:2/metrics".into(), Some(basic("u", "env:P")));
    replaced.keep_credential(Some(&stored)).unwrap();
    assert_eq!(replaced.auth, Some(basic("u", "env:P")));
    let mut odd = gate(
        "http://h:1/metrics".into(),
        Some(MetricsAuth {
            token_ref: Some("env:METRICS_TOKEN".into()),
            ..none
        }),
    );
    assert!(odd.keep_credential(Some(&stored)).is_err());
    // Nothing stored: an absent credential stays absent.
    let mut fresh = gate("http://h:1/metrics".into(), None);
    fresh.keep_credential(None).unwrap();
    assert_eq!(fresh.auth, None);
}

/// What a read returned can be written back: the view of the stored
/// credential (its kind and basic username) keeps it on the same URL; on
/// another URL it is refused; a view that does not match the stored
/// credential (or with nothing stored) is left for validation to refuse.
#[test]
fn a_read_view_written_back_keeps_the_stored_credential() {
    let view = |auth: &MetricsAuth| -> MetricsAuth {
        serde_json::from_value(serde_json::to_value(auth).unwrap()).unwrap()
    };
    let allow = EnvSecrets::from_lookup(["METRICS_TOKEN".to_owned()], |_| None);
    for auth in [
        bearer("env:METRICS_TOKEN"),
        basic("scraper", "env:METRICS_TOKEN"),
    ] {
        let stored = gate("http://h:1/metrics".into(), Some(auth.clone()));
        let mut back = gate("http://h:1/metrics".into(), Some(view(&auth)));
        back.keep_credential(Some(&stored)).unwrap();
        assert_eq!(back.auth, Some(auth.clone()));
        let mut moved = gate("http://h:2/metrics".into(), Some(view(&auth)));
        assert!(moved.keep_credential(Some(&stored)).is_err());
        // Nothing stored: the view names no reference and is refused.
        let mut fresh = gate("http://h:1/metrics".into(), Some(view(&auth)));
        fresh.keep_credential(None).unwrap();
        assert!(fresh.auth.unwrap().validate(&allow).is_err());
    }
    // A view of another kind, or another username, is not the stored one.
    let stored = gate(
        "http://h:1/metrics".into(),
        Some(basic("scraper", "env:METRICS_TOKEN")),
    );
    for other in [
        view(&bearer("env:METRICS_TOKEN")),
        view(&basic("someone", "env:METRICS_TOKEN")),
    ] {
        let mut back = gate("http://h:1/metrics".into(), Some(other.clone()));
        back.keep_credential(Some(&stored)).unwrap();
        assert_eq!(back.auth, Some(other));
        assert!(back.auth.unwrap().validate(&allow).is_err());
    }
}

/// A debug print of a gate shows the credential's kind and username only.
#[test]
fn a_debug_print_names_no_reference() {
    let printed = format!(
        "{:?}",
        gate(
            "http://h:1/metrics".into(),
            Some(basic("scraper", "env:METRICS_PASSWORD"))
        )
    );
    assert!(
        printed.contains("Basic") && printed.contains("scraper"),
        "{printed}"
    );
    assert!(!printed.contains("METRICS_PASSWORD"), "{printed}");
}
