use super::*;
use axum::{Router, http::HeaderMap, routing::post};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU16, Ordering},
};

const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

type Requests = Arc<Mutex<Vec<(HeaderMap, Vec<u8>)>>>;

/// A receiver that records every request and answers with `status`.
struct Receiver {
    url: String,
    seen: Requests,
    status: Arc<AtomicU16>,
}
async fn receiver() -> Receiver {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let status = Arc::new(AtomicU16::new(200));
    let (log, answer) = (seen.clone(), status.clone());
    let app = Router::new().route(
        "/ingest",
        post(move |headers: HeaderMap, body: axum::body::Bytes| {
            let (log, answer) = (log.clone(), answer.clone());
            async move {
                log.lock().unwrap().push((headers, body.to_vec()));
                axum::http::StatusCode::from_u16(answer.load(Ordering::SeqCst)).unwrap()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/ingest", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Receiver { url, seen, status }
}
fn exporter(url: &str) -> Exporter {
    Exporter::new(url, SECRET.to_vec(), true).unwrap().unwrap()
}
async fn workspace(pool: &sqlx::PgPool, kind: &str) -> Uuid {
    let id = Uuid::new_v4();
    let owner = if kind == "personal" {
        let user = Uuid::new_v4();
        sqlx::query("INSERT INTO users(id,email) VALUES($1,$2)")
            .bind(user)
            .bind(format!("{user}@example.test"))
            .execute(pool)
            .await
            .unwrap();
        Some(user)
    } else {
        None
    };
    sqlx::query("INSERT INTO workspaces(id,name,kind,owner_user_id) VALUES($1,$2,$3,$4)")
        .bind(id)
        .bind(format!("{kind} space"))
        .bind(kind)
        .bind(owner)
        .execute(pool)
        .await
        .unwrap();
    id
}
async fn event(pool: &sqlx::PgPool, workspace: Option<Uuid>, action: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO audit_events(id,workspace_id,action,resource_type,metadata) VALUES($1,$2,$3,'test','{\"count\":1}')")
        .bind(id).bind(workspace).bind(action).execute(pool).await.unwrap();
    id
}
async fn queued(pool: &sqlx::PgPool) -> Vec<Uuid> {
    sqlx::query_scalar("SELECT event_id FROM audit_export_queue ORDER BY event_created_at,event_id")
        .fetch_all(pool)
        .await
        .unwrap()
}
/// Turn export on and drop its own `audit_export.enabled` marker, so a
/// test sees only the events it writes.
async fn enable(pool: &sqlx::PgPool, store: &Store, receiver: &Receiver) {
    sync_state(store, &Setting::On(exporter(&receiver.url)))
        .await
        .unwrap();
    sqlx::query("DELETE FROM audit_export_queue")
        .execute(pool)
        .await
        .unwrap();
}
fn delivered(receiver: &Receiver) -> Vec<Value> {
    receiver
        .seen
        .lock()
        .unwrap()
        .iter()
        .map(|(_, body)| serde_json::from_slice::<Value>(body).unwrap())
        .collect()
}

#[dbtest::test]
async fn only_shared_events_are_queued_and_only_while_enabled(pool: sqlx::PgPool) {
    let store = Store::new(pool.clone());
    let (team, project, personal) = (
        workspace(&pool, "team").await,
        workspace(&pool, "project").await,
        workspace(&pool, "personal").await,
    );
    event(&pool, None, "before.enabled").await;
    assert!(
        queued(&pool).await.is_empty(),
        "off by default: no backfill later either"
    );
    let receiver = receiver().await;
    sync_state(&store, &Setting::On(exporter(&receiver.url)))
        .await
        .unwrap();
    let marker: Uuid =
        sqlx::query_scalar("SELECT id FROM audit_events WHERE action='audit_export.enabled'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let global = event(&pool, None, "installation.updated").await;
    let t = event(&pool, Some(team), "workspace.updated").await;
    let p = event(&pool, Some(project), "workspace.updated").await;
    event(&pool, Some(personal), "key.created").await;
    assert_eq!(
        queued(&pool).await,
        vec![marker, global, t, p],
        "the enabled marker, then never personal-workspace events"
    );
    // A replica without any setting changes nothing.
    sync_state(&store, &Setting::Unset).await.unwrap();
    event(&pool, None, "unset.replica").await;
    assert_eq!(queued(&pool).await.len(), 5, "still exporting");
    // Only an explicit `off` stops it, after queueing its own marker.
    sync_state(&store, &Setting::Off).await.unwrap();
    event(&pool, None, "after.disabled").await;
    let actions: Vec<String> = sqlx::query_scalar("SELECT a.action FROM audit_export_queue q JOIN audit_events a ON a.id=q.event_id ORDER BY q.event_created_at,q.event_id").fetch_all(&pool).await.unwrap();
    assert_eq!(
        actions.last().map(String::as_str),
        Some("audit_export.disabled")
    );
    assert_eq!(
        actions.len(),
        6,
        "disabling stops queueing; queued events wait"
    );
    // Repeating a setting is not another transition.
    sync_state(&store, &Setting::Off).await.unwrap();
    let markers: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action LIKE 'audit_export.%'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(markers, 2);
    let state: (bool, Option<String>) =
        sqlx::query_as("SELECT enabled,destination_host FROM audit_export_state")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(state, (false, None));
}

/// A currently effective Platform Admin, able to own an admin API token
/// (migration 0051 requires it live at creation, under the owner's own
/// user-scope authority lock).
async fn admin_owner(pool: &sqlx::PgPool, email: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,email) VALUES($1,$2)")
        .bind(id)
        .bind(email)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO platform_role_grants(id,user_id,role,source) VALUES($1,$2,'admin','manual')",
    )
    .bind(Uuid::new_v4())
    .bind(id)
    .execute(pool)
    .await
    .unwrap();
    id
}

/// The loopback receiver gets the token ID for token-attributed events
/// and a null ID for browser sessions. Personal-workspace events stay
/// excluded even when attributed to a token.
#[dbtest::test]
async fn delivered_events_carry_admin_token_attribution_and_personal_events_stay_excluded(
    pool: sqlx::PgPool,
) {
    let store = Store::new(pool.clone());
    let owner = admin_owner(&pool, "export-owner@example.test").await;
    let mut tx = crate::db::begin(&pool).await.unwrap();
    crate::governance::locks::exclusive(&mut tx, [crate::governance::locks::Scope::User(owner)])
        .await
        .unwrap();
    let token = crate::admin_tokens::create_admin_token(
        &mut tx,
        owner,
        "export probe",
        &["platform:read".to_string()],
        30,
        None,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let team = workspace(&pool, "team").await;
    let personal = workspace(&pool, "personal").await;
    let receiver = receiver().await;
    enable(&pool, &store, &receiver).await;

    // Fixture events reuse existing action codes, rather than inventing
    // new runtime actions solely for this export-attribution regression.
    let attributed = Uuid::now_v7();
    sqlx::query("INSERT INTO audit_events(id,actor_user_id,workspace_id,action,resource_type,metadata,admin_token_id) VALUES($1,$2,$3,'workspace.updated','test','{}',$4)")
        .bind(attributed).bind(owner).bind(team).bind(token.id).execute(&pool).await.unwrap();
    let browser = Uuid::now_v7();
    sqlx::query("INSERT INTO audit_events(id,actor_user_id,workspace_id,action,resource_type,metadata) VALUES($1,$2,$3,'workspace.created','test','{}')")
        .bind(browser).bind(owner).bind(team).execute(&pool).await.unwrap();
    let personal_attributed = Uuid::now_v7();
    sqlx::query("INSERT INTO audit_events(id,actor_user_id,workspace_id,action,resource_type,metadata,admin_token_id) VALUES($1,$2,$3,'key.created','test','{}',$4)")
        .bind(personal_attributed).bind(owner).bind(personal).bind(token.id).execute(&pool).await.unwrap();

    deliver_once(&store, &exporter(&receiver.url), None)
        .await
        .unwrap();
    let events: Vec<Value> = delivered(&receiver)
        .into_iter()
        .flat_map(|body| body["events"].as_array().cloned().unwrap_or_default())
        .collect();
    assert_eq!(
        events.len(),
        2,
        "the personal event must never be exported, token attribution or not: {events:?}"
    );
    let by_id = |id: Uuid| {
        events
            .iter()
            .find(|e| e["id"] == id.to_string())
            .unwrap_or_else(|| panic!("{id} missing from {events:?}"))
    };
    let a = by_id(attributed);
    assert_eq!(a["admin_token_id"], token.id.to_string());
    assert_eq!(a["actor"]["id"], owner.to_string());
    let b = by_id(browser);
    assert_eq!(
        b["admin_token_id"],
        Value::Null,
        "a browser-session event carries no admin_token_id, exactly as before"
    );
    // Never a hash or the plaintext: the id is the only admin-token
    // field, and it is a plain UUID, not the 64-hex secret or the
    // 32-byte digest.
    let body = serde_json::to_string(&a).unwrap();
    assert!(
        !body.contains(&token.token),
        "plaintext must never be exported"
    );
    assert!(
        !body.contains(&hex::encode(token.digest)),
        "the digest must never be exported"
    );
    assert_eq!(
        token.id.to_string().len(),
        36,
        "admin_token_id is a UUID, not a hash"
    );
}

fn seqs(receiver: &Receiver) -> Vec<i64> {
    delivered(receiver)
        .iter()
        .flat_map(|b| {
            b["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["seq"].as_i64().unwrap())
                .collect::<Vec<_>>()
        })
        .collect()
}

/// #174: every exported event carries a gap-free, never reused sequence
/// number, fixed before its first delivery attempt, so a receiver can see
/// lost events; an idle export sends a signed heartbeat.
#[dbtest::test]
async fn sequence_numbers_reveal_lost_events_and_idle_exports_heartbeat(pool: sqlx::PgPool) {
    let store = Store::new(pool.clone());
    let receiver = receiver().await;
    let exp = exporter(&receiver.url);
    enable(&pool, &store, &receiver).await;
    for _ in 0..3 {
        event(&pool, None, "test.event").await;
    }
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Delivered(3)
    );
    assert_eq!(seqs(&receiver), [1, 2, 3]);

    // A failed attempt numbers the events; the retry sends the same numbers.
    receiver.status.store(503, Ordering::SeqCst);
    for _ in 0..2 {
        event(&pool, None, "test.event").await;
    }
    assert!(matches!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Failed(_)
    ));
    let numbered: Vec<Option<i64>> =
        sqlx::query_scalar("SELECT seq FROM audit_export_queue ORDER BY seq")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(numbered, [Some(4), Some(5)]);
    assert_eq!(
        seqs(&receiver),
        [1, 2, 3, 4, 5],
        "the failed attempt was numbered"
    );
    receiver.seen.lock().unwrap().clear();
    // Removing a queued event (what a stolen runtime credential could do)
    // leaves a gap the receiver sees.
    sqlx::query("DELETE FROM audit_export_queue WHERE seq=4")
        .execute(&pool)
        .await
        .unwrap();
    receiver.status.store(200, Ordering::SeqCst);
    sqlx::query("UPDATE audit_export_state SET next_attempt_at='-infinity'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Delivered(1)
    );
    assert_eq!(seqs(&receiver), [5], "4 is a gap");
    // Numbers are never reused or rewritten, even by the runtime role's owner path.
    assert!(
        sqlx::query("UPDATE audit_export_state SET next_seq=1")
            .execute(&pool)
            .await
            .is_err()
    );
    // Nor can a removed event's number be given to another one.
    let spare = event(&pool, None, "test.event").await;
    assert!(
        sqlx::query("UPDATE audit_export_queue SET seq=4 WHERE event_id=$1")
            .bind(spare)
            .execute(&pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query(
            "INSERT INTO audit_export_queue(event_id,event_created_at,seq) VALUES($1,now(),99)"
        )
        .bind(Uuid::now_v7())
        .execute(&pool)
        .await
        .is_err()
    );
    sqlx::query("DELETE FROM audit_export_queue WHERE event_id=$1")
        .bind(spare)
        .execute(&pool)
        .await
        .unwrap();
    event(&pool, None, "test.event").await;
    assert!(matches!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Delivered(1)
    ));
    assert_eq!(seqs(&receiver), [5, 6]);

    // Idle: nothing for a minute sends one heartbeat with the next number.
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Idle
    );
    sqlx::query("UPDATE audit_export_state SET last_success_at=now()-interval '2 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Heartbeat
    );
    let last = delivered(&receiver).pop().unwrap();
    assert_eq!(last["heartbeat"], true);
    assert_eq!(last["next_seq"], 7);
    assert_eq!(last["events"], json!([]));
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Idle
    );
    let (headers, body) = receiver.seen.lock().unwrap().last().cloned().unwrap();
    let signature = headers["x-omg-signature"].to_str().unwrap().to_owned();
    let t: i64 = signature[2..].split(',').next().unwrap().parse().unwrap();
    assert_eq!(signature, sign(SECRET, t, &body));
}

/// A direct database update disabling export is itself exported and stops
/// heartbeats. A preassigned sequence on a queued row leaves a gap without
/// stalling delivery, and a backlog is numbered in order across batches.
#[dbtest::test]
async fn tampering_with_the_export_state_shows_up_at_the_receiver(pool: sqlx::PgPool) {
    let store = Store::new(pool.clone());
    let receiver = receiver().await;
    let exp = exporter(&receiver.url);
    enable(&pool, &store, &receiver).await;
    // Planted number above the counter: the exporter numbers around it.
    let planted = event(&pool, None, "test.event").await;
    sqlx::query("UPDATE audit_export_queue SET seq=10 WHERE event_id=$1")
        .bind(planted)
        .execute(&pool)
        .await
        .unwrap();
    event(&pool, None, "test.event").await;
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Delivered(2)
    );
    assert_eq!(seqs(&receiver), [10, 11]);
    // Off and on again, directly: both markers reach the receiver.
    sqlx::query("UPDATE audit_export_state SET enabled=false")
        .execute(&pool)
        .await
        .unwrap();
    event(&pool, None, "test.unexported").await;
    sqlx::query("UPDATE audit_export_state SET last_success_at=now()-interval '2 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Delivered(1)
    );
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Idle,
        "no heartbeat while off"
    );
    sqlx::query("UPDATE audit_export_state SET enabled=true")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Delivered(1)
    );
    let actions: Vec<String> = delivered(&receiver)
        .iter()
        .flat_map(|b| {
            b["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["action"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(
        actions,
        [
            "test.event",
            "test.event",
            "audit_export.disabled",
            "audit_export.enabled"
        ]
    );
    // A backlog larger than one numbering batch keeps its order.
    receiver.seen.lock().unwrap().clear();
    sqlx::query("INSERT INTO audit_events(id,action,resource_type,created_at) SELECT gen_random_uuid(),$1,'test',now()+make_interval(secs=>g) FROM generate_series(1,1050) g").bind("test.event")
        .execute(&pool).await.unwrap();
    while let Outcome::Delivered(_) = deliver_once(&store, &exp, None).await.unwrap() {}
    let got = seqs(&receiver);
    assert_eq!(got.len(), 1050);
    assert!(got.windows(2).all(|w| w[1] == w[0] + 1), "consecutive");
}

#[dbtest::test]
async fn batches_are_delivered_in_order_signed_and_then_dequeued(pool: sqlx::PgPool) {
    let store = Store::new(pool.clone());
    let receiver = receiver().await;
    let exp = exporter(&receiver.url);
    enable(&pool, &store, &receiver).await;
    let team = workspace(&pool, "team").await;
    let mut ids = Vec::new();
    for i in 0..(BATCH + 20) {
        ids.push(
            event(
                &pool,
                if i % 2 == 0 { Some(team) } else { None },
                "test.event",
            )
            .await,
        );
    }
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Delivered(100)
    );
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Delivered(20)
    );
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Idle
    );
    assert!(queued(&pool).await.is_empty());
    let bodies = delivered(&receiver);
    let sent: Vec<Uuid> = bodies
        .iter()
        .flat_map(|b| {
            b["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["id"].as_str().unwrap().parse().unwrap())
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(sent, ids, "every event once, in order");
    assert_eq!(bodies[0]["schema"], SCHEMA);
    let first = &bodies[0]["events"][0];
    assert_eq!(first["workspace"]["kind"], "team");
    assert_eq!(first["metadata"], json!({"count":1}));
    assert_eq!(bodies[0]["events"][1]["workspace"], Value::Null);
    // The signature verifies over "<t>.<body>" with the shared secret.
    for (headers, body) in receiver.seen.lock().unwrap().iter() {
        let signature = headers["x-omg-signature"].to_str().unwrap();
        let t: i64 = signature
            .strip_prefix("t=")
            .unwrap()
            .split(',')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(signature, sign(SECRET, t, body));
        assert!(headers.contains_key("x-omg-delivery"));
    }
    let total: i64 = sqlx::query_scalar("SELECT delivered_total FROM audit_export_state")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(total, BATCH + 20);
}

#[dbtest::test]
async fn an_outage_backs_off_loses_nothing_and_recovers(pool: sqlx::PgPool) {
    let store = Store::new(pool.clone());
    let receiver = receiver().await;
    let exp = exporter(&receiver.url);
    enable(&pool, &store, &receiver).await;
    let ids = [event(&pool, None, "a").await, event(&pool, None, "b").await];
    receiver.status.store(503, Ordering::SeqCst);
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Failed("http_5xx")
    );
    assert_eq!(queued(&pool).await, ids.to_vec(), "nothing lost");
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Idle,
        "backing off"
    );
    let v = status(&store).await.unwrap();
    assert_eq!(
        (
            v["retrying"].clone(),
            v["last_error"].clone(),
            v["queued"].clone()
        ),
        (json!(true), json!("http_5xx"), json!(2))
    );
    // A refused connection is a failure too, and the backoff grows.
    let down = exporter("http://127.0.0.1:9/ingest");
    sqlx::query("UPDATE audit_export_state SET next_attempt_at=now()-interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        deliver_once(&store, &down, None).await.unwrap(),
        Outcome::Failed("connection")
    );
    let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM audit_export_state")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(attempts, 2);
    // Receiver back: the same events, once more, then a clean state.
    receiver.status.store(200, Ordering::SeqCst);
    sqlx::query("UPDATE audit_export_state SET next_attempt_at=now()-interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Delivered(2)
    );
    assert!(queued(&pool).await.is_empty());
    let v = status(&store).await.unwrap();
    assert_eq!(
        (v["retrying"].clone(), v["last_error"].clone()),
        (json!(false), Value::Null)
    );
    // Both attempts that reached the receiver carried the same event ids (dedup).
    let bodies = delivered(&receiver);
    assert_eq!(bodies.len(), 2);
    assert_eq!(bodies[0]["events"], bodies[1]["events"]);
}

#[dbtest::test]
async fn a_stale_lease_term_commits_nothing(pool: sqlx::PgPool) {
    let store = Store::new(pool.clone());
    let receiver = receiver().await;
    let exp = exporter(&receiver.url);
    enable(&pool, &store, &receiver).await;
    let id = event(&pool, None, "a").await;
    let stale = crate::leases::Fence {
        lease: crate::leases::Lease::AuditExport,
        holder: Uuid::new_v4(),
        epoch: 99,
    };
    let error = deliver_once(&store, &exp, Some(&stale)).await.unwrap_err();
    assert!(crate::leases::is_fenced(&error), "{error}");
    assert_eq!(queued(&pool).await, vec![id]);
    assert!(
        delivered(&receiver).is_empty(),
        "nothing sent without the lease"
    );
}

#[dbtest::test]
async fn a_queued_event_no_longer_in_the_database_is_skipped(pool: sqlx::PgPool) {
    let store = Store::new(pool.clone());
    let receiver = receiver().await;
    let exp = exporter(&receiver.url);
    enable(&pool, &store, &receiver).await;
    let kept = event(&pool, None, "kept").await;
    sqlx::query("INSERT INTO audit_export_queue(event_id,event_created_at) VALUES($1,now()-interval '400 days')").bind(Uuid::new_v4()).execute(&pool).await.unwrap();
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Delivered(1)
    );
    assert!(queued(&pool).await.is_empty());
    assert_eq!(delivered(&receiver)[0]["events"][0]["id"], kept.to_string());
}

// ---- #107: syslog over TLS ----

use super::pki;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::sync::atomic::AtomicUsize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A mock RFC 5425 receiver (tokio-rustls server). It records every
/// octet-counted frame and answers the sender's close_notify with its own;
/// after `drop_after` frames on one connection it resets the connection.
struct SyslogReceiver {
    port: u16,
    frames: Arc<Mutex<Vec<String>>>,
    drop_after: Arc<AtomicUsize>,
    connections: Arc<AtomicUsize>,
}
fn certs(pem: &str) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<_, _>>()
        .unwrap()
}
/// One complete `<len> <message>` frame at the start of `buf`.
fn take_frame(buf: &mut Vec<u8>) -> Option<String> {
    let space = buf.iter().position(|b| *b == b' ')?;
    let digits = std::str::from_utf8(&buf[..space]).unwrap();
    assert!(
        !digits.starts_with('0') && digits.bytes().all(|b| b.is_ascii_digit()),
        "bad octet count {digits:?}"
    );
    let len: usize = digits.parse().unwrap();
    if buf.len() < space + 1 + len {
        return None;
    }
    let message = String::from_utf8(buf[space + 1..space + 1 + len].to_vec()).unwrap();
    buf.drain(..space + 1 + len);
    Some(message)
}
async fn syslog_receiver(server_cert: &str, client_ca: Option<&str>) -> SyslogReceiver {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap();
    let builder = match client_ca {
        None => builder.with_no_client_auth(),
        Some(ca) => {
            let mut roots = rustls::RootCertStore::empty();
            for cert in certs(ca) {
                roots.add(cert).unwrap();
            }
            builder.with_client_cert_verifier(
                rustls::server::WebPkiClientVerifier::builder_with_provider(
                    Arc::new(roots),
                    provider,
                )
                .build()
                .unwrap(),
            )
        }
    };
    let config = builder
        .with_single_cert(
            certs(server_cert),
            PrivateKeyDer::from_pem_slice(pki::SERVER_KEY.as_bytes()).unwrap(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let frames = Arc::new(Mutex::new(Vec::new()));
    let drop_after = Arc::new(AtomicUsize::new(usize::MAX));
    let connections = Arc::new(AtomicUsize::new(0));
    let receiver = SyslogReceiver {
        port,
        frames: frames.clone(),
        drop_after: drop_after.clone(),
        connections: connections.clone(),
    };
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            connections.fetch_add(1, Ordering::SeqCst);
            let (acceptor, frames, drop_after) =
                (acceptor.clone(), frames.clone(), drop_after.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let (mut buf, mut chunk, mut count) = (Vec::new(), [0u8; 4096], 0);
                loop {
                    while let Some(frame) = take_frame(&mut buf) {
                        frames.lock().unwrap().push(frame);
                        count += 1;
                        if count >= drop_after.load(Ordering::SeqCst) {
                            // A reset, not a clean close: the receiver failed.
                            tls.get_ref().0.set_zero_linger().unwrap();
                            return;
                        }
                    }
                    match tls.read(&mut chunk).await {
                        Ok(0) => {
                            let _ = tls.shutdown().await;
                            return;
                        }
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        Err(_) => return,
                    }
                }
            });
        }
    });
    receiver
}
fn syslog_exporter(port: u16, ca: Option<&str>, identity: bool) -> Exporter {
    Exporter::syslog(
        &format!("syslog+tls://127.0.0.1:{port}"),
        ca.map(str::as_bytes),
        identity.then(|| (pki::CLIENT_CERT.as_bytes(), pki::CLIENT_KEY.as_bytes())),
        true,
    )
    .unwrap()
}
/// Turn export on with `exporter` and drop the `audit_export.enabled` marker.
async fn enable_with(pool: &sqlx::PgPool, store: &Store, exporter: Exporter) {
    sync_state(store, &Setting::On(exporter)).await.unwrap();
    sqlx::query("DELETE FROM audit_export_queue")
        .execute(pool)
        .await
        .unwrap();
}
async fn retry_now(pool: &sqlx::PgPool) {
    sqlx::query("UPDATE audit_export_state SET next_attempt_at='-infinity'")
        .execute(pool)
        .await
        .unwrap();
}
async fn installation(pool: &sqlx::PgPool) -> Uuid {
    sqlx::query_scalar("SELECT id FROM installation")
        .fetch_one(pool)
        .await
        .unwrap()
}
/// An RFC 5424 message as (MSGID, JSON), checking every other field.
fn rfc5424(message: &str, installation: Uuid) -> (String, Value) {
    let parts: Vec<&str> = message.splitn(8, ' ').collect();
    assert_eq!(parts.len(), 8, "{message}");
    assert_eq!(
        parts[0], "<109>1",
        "PRI 109 (facility 13, severity 5), version 1"
    );
    let time = parts[1];
    assert!(
        time.len() == 24 && time.ends_with('Z') && time.as_bytes()[19] == b'.',
        "UTC with milliseconds: {time}"
    );
    gateway_datetime_compat::http::parse_rfc3339(time).unwrap();
    assert_eq!(parts[2], installation.to_string(), "HOSTNAME");
    assert_eq!(parts[3], "open-model-gateway", "APP-NAME");
    assert_eq!(parts[4], "-", "PROCID");
    assert_eq!(parts[6], "-", "no structured data");
    assert!(parts[7].starts_with('{'), "no BOM");
    let json: Value = serde_json::from_str(parts[7]).unwrap();
    assert_eq!(json["schema"], SCHEMA);
    assert_eq!(json["installation_id"], installation.to_string());
    (parts[5].to_owned(), json)
}
fn received(receiver: &SyslogReceiver) -> Vec<String> {
    receiver.frames.lock().unwrap().clone()
}

#[dbtest::test]
async fn syslog_delivers_octet_counted_rfc_5424_messages_in_sequence_order(pool: sqlx::PgPool) {
    let store = Store::new(pool.clone());
    let receiver = syslog_receiver(pki::SERVER_CERT, None).await;
    let exp = syslog_exporter(receiver.port, Some(pki::CA), false);
    assert_eq!((exp.transport(), exp.host()), ("syslog", "127.0.0.1"));
    enable_with(
        &pool,
        &store,
        syslog_exporter(receiver.port, Some(pki::CA), false),
    )
    .await;
    let team = workspace(&pool, "team").await;
    let long = "weird action with spaces and \u{fc}nicode, well over thirty-two characters";
    let mut ids = Vec::new();
    for i in 0..(BATCH + 5) {
        let action = if i == 1 { long } else { "key.revoked" };
        ids.push(event(&pool, (i % 2 == 0).then_some(team), action).await);
    }
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Delivered(100)
    );
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Delivered(5)
    );
    assert!(queued(&pool).await.is_empty());
    assert_eq!(
        receiver.connections.load(Ordering::SeqCst),
        2,
        "one connection per batch"
    );
    let installation = installation(&pool).await;
    let messages: Vec<(String, Value)> = received(&receiver)
        .iter()
        .map(|m| rfc5424(m, installation))
        .collect();
    assert_eq!(messages.len(), ids.len(), "one message per event");
    for (i, ((msgid, json), id)) in messages.iter().zip(&ids).enumerate() {
        let event = &json["event"];
        assert_eq!(event["id"], id.to_string());
        assert_eq!(event["seq"], json!(i + 1), "in sequence order");
        assert_eq!(*msgid, super::msgid(event["action"].as_str().unwrap()));
        let mut keys: Vec<&String> = json.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, ["event", "installation_id", "schema"]);
    }
    // MSGID is the action, truncated to 32 printable ASCII characters.
    assert_eq!(messages[0].0, "key.revoked");
    assert_eq!(messages[1].0, "weird_action_with_spaces_and__ni");
    assert_eq!(
        messages[1].1["event"]["action"], long,
        "the JSON keeps the action"
    );
    // The same event object the webhook sends.
    let first = &messages[0].1["event"];
    assert_eq!(first["workspace"]["kind"], "team");
    assert_eq!(first["metadata"], json!({"count":1}));
    assert_eq!(messages[1].1["event"]["workspace"], Value::Null);
    let v = status(&store).await.unwrap();
    assert_eq!(
        (v["destination_host"].clone(), v["delivered_total"].clone()),
        (json!("127.0.0.1"), json!("105"))
    );
}

#[dbtest::test]
async fn syslog_refuses_an_untrusted_or_misnamed_certificate(pool: sqlx::PgPool) {
    let store = Store::new(pool.clone());
    let receiver = syslog_receiver(pki::SERVER_CERT, None).await;
    enable_with(
        &pool,
        &store,
        syslog_exporter(receiver.port, Some(pki::CA), false),
    )
    .await;
    let id = event(&pool, None, "key.revoked").await;
    // The public roots (no CA file) and an unrelated CA don't trust it.
    for ca in [None, Some(pki::OTHER_CA)] {
        retry_now(&pool).await;
        assert_eq!(
            deliver_once(&store, &syslog_exporter(receiver.port, ca, false), None)
                .await
                .unwrap(),
            Outcome::Failed("tls")
        );
    }
    // Trusted CA, wrong name: the certificate is for siem.example.test.
    let misnamed = syslog_receiver(pki::WRONG_NAME_CERT, None).await;
    retry_now(&pool).await;
    assert_eq!(
        deliver_once(
            &store,
            &syslog_exporter(misnamed.port, Some(pki::CA), false),
            None
        )
        .await
        .unwrap(),
        Outcome::Failed("tls")
    );
    assert_eq!(queued(&pool).await, vec![id], "nothing dequeued");
    assert!(received(&receiver).is_empty() && received(&misnamed).is_empty());
    assert_eq!(status(&store).await.unwrap()["last_error"], "tls");
}

#[dbtest::test]
async fn syslog_a_receiver_that_fails_mid_batch_gets_the_whole_batch_again(pool: sqlx::PgPool) {
    let store = Store::new(pool.clone());
    let receiver = syslog_receiver(pki::SERVER_CERT, None).await;
    let exp = syslog_exporter(receiver.port, Some(pki::CA), false);
    enable_with(
        &pool,
        &store,
        syslog_exporter(receiver.port, Some(pki::CA), false),
    )
    .await;
    let mut ids = Vec::new();
    for _ in 0..10 {
        ids.push(event(&pool, None, "key.revoked").await);
    }
    receiver.drop_after.store(3, Ordering::SeqCst);
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Failed("connection")
    );
    assert_eq!(queued(&pool).await, ids, "nothing dequeued");
    assert_eq!(received(&receiver).len(), 3);
    receiver.drop_after.store(usize::MAX, Ordering::SeqCst);
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Idle,
        "backing off"
    );
    retry_now(&pool).await;
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Delivered(10)
    );
    assert!(queued(&pool).await.is_empty());
    assert_eq!(
        receiver.connections.load(Ordering::SeqCst),
        2,
        "a new connection"
    );
    let installation = installation(&pool).await;
    let seqs: Vec<i64> = received(&receiver)
        .iter()
        .map(|m| rfc5424(m, installation).1["event"]["seq"].as_i64().unwrap())
        .collect();
    assert_eq!(
        seqs,
        [1, 2, 3, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
        "the full batch, same numbers"
    );
}

#[dbtest::test]
async fn syslog_mutual_tls_presents_the_configured_client_certificate(pool: sqlx::PgPool) {
    let store = Store::new(pool.clone());
    let receiver = syslog_receiver(pki::SERVER_CERT, Some(pki::CA)).await;
    enable_with(
        &pool,
        &store,
        syslog_exporter(receiver.port, Some(pki::CA), true),
    )
    .await;
    let id = event(&pool, None, "key.revoked").await;
    assert!(matches!(
        deliver_once(
            &store,
            &syslog_exporter(receiver.port, Some(pki::CA), false),
            None
        )
        .await
        .unwrap(),
        Outcome::Failed("tls")
    ));
    assert_eq!(
        queued(&pool).await,
        vec![id],
        "refused without a client certificate"
    );
    assert!(received(&receiver).is_empty());
    retry_now(&pool).await;
    assert_eq!(
        deliver_once(
            &store,
            &syslog_exporter(receiver.port, Some(pki::CA), true),
            None
        )
        .await
        .unwrap(),
        Outcome::Delivered(1)
    );
    assert!(queued(&pool).await.is_empty());
    assert_eq!(received(&receiver).len(), 1);
}

#[dbtest::test]
async fn syslog_heartbeat_and_test_delivery_framing(pool: sqlx::PgPool) {
    let store = Store::new(pool.clone());
    let receiver = syslog_receiver(pki::SERVER_CERT, None).await;
    let exp = syslog_exporter(receiver.port, Some(pki::CA), false);
    enable_with(
        &pool,
        &store,
        syslog_exporter(receiver.port, Some(pki::CA), false),
    )
    .await;
    let installation = installation(&pool).await;
    sqlx::query("UPDATE audit_export_state SET last_success_at=now()-interval '2 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Heartbeat
    );
    let frames = received(&receiver);
    assert_eq!(frames.len(), 1);
    assert_eq!(
        rfc5424(&frames[0], installation),
        (
            "heartbeat".to_owned(),
            json!({"schema":SCHEMA,"installation_id":installation,"heartbeat":true,"next_seq":1})
        )
    );
    send_test(&store, &exp).await.unwrap();
    let frames = received(&receiver);
    assert_eq!(
        rfc5424(&frames[1], installation),
        (
            "test".to_owned(),
            json!({"schema":SCHEMA,"installation_id":installation,"test":true})
        )
    );
    // A test that can't be delivered says why.
    assert_eq!(
        send_test(&store, &syslog_exporter(receiver.port, None, false)).await,
        Err("tls")
    );
}

#[dbtest::test]
async fn syslog_connects_only_where_the_egress_policy_allows(pool: sqlx::PgPool) {
    // #352: refuses a Purpose::Audit destination; see
    // `log_capture_test`'s doc comment.
    let _lock = crate::log_capture_test::exclusive();
    let store = Store::new(pool.clone());
    let receiver = syslog_receiver(pki::SERVER_CERT, None).await;
    // Address literals the policy refuses stop startup.
    for refused in [
        "syslog+tls://10.0.0.1",
        "syslog+tls://127.0.0.1:6514",
        "syslog+tls://[::1]",
    ] {
        let error = Exporter::syslog(refused, None, None, false)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("outbound address policy"),
            "{refused}: {error}"
        );
    }
    // A name that resolves to loopback, outside development: refused when
    // connecting, never connected, nothing dequeued.
    let strict = Exporter::syslog(
        &format!("syslog+tls://localhost:{}", receiver.port),
        Some(pki::CA.as_bytes()),
        None,
        false,
    )
    .unwrap();
    enable_with(
        &pool,
        &store,
        Exporter::syslog(
            &format!("syslog+tls://localhost:{}", receiver.port),
            Some(pki::CA.as_bytes()),
            None,
            false,
        )
        .unwrap(),
    )
    .await;
    let id = event(&pool, None, "key.revoked").await;
    assert_eq!(
        deliver_once(&store, &strict, None).await.unwrap(),
        Outcome::Failed("connection")
    );
    assert_eq!(receiver.connections.load(Ordering::SeqCst), 0);
    assert_eq!(queued(&pool).await, vec![id]);
}

// ---- #108: OTLP/HTTP JSON logs ----

/// A mock OTLP/HTTP collector: records every request to `/v1/logs` and
/// answers with `status` and the JSON `reply`.
struct Collector {
    url: String,
    seen: Requests,
    status: Arc<AtomicU16>,
    reply: Arc<Mutex<String>>,
}
async fn collector() -> Collector {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let status = Arc::new(AtomicU16::new(200));
    let reply = Arc::new(Mutex::new(String::new()));
    let (log, answer, text) = (seen.clone(), status.clone(), reply.clone());
    let app = Router::new().route(
        "/v1/logs",
        post(move |headers: HeaderMap, body: axum::body::Bytes| {
            let (log, answer, text) = (log.clone(), answer.clone(), text.clone());
            async move {
                log.lock().unwrap().push((headers, body.to_vec()));
                (
                    axum::http::StatusCode::from_u16(answer.load(Ordering::SeqCst)).unwrap(),
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    text.lock().unwrap().clone(),
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1/logs", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Collector {
        url,
        seen,
        status,
        reply,
    }
}
fn otlp_exporter(url: &str, headers: Option<&str>) -> Exporter {
    Exporter::otlp(url, headers, true).unwrap()
}
fn requests(collector: &Collector) -> Vec<Value> {
    collector
        .seen
        .lock()
        .unwrap()
        .iter()
        .map(|(_, body)| serde_json::from_slice::<Value>(body).unwrap())
        .collect()
}
/// Every log record of every request, in order.
fn log_records(collector: &Collector) -> Vec<Value> {
    requests(collector)
        .iter()
        .flat_map(|body| {
            body["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
                .as_array()
                .unwrap()
                .clone()
        })
        .collect()
}
/// A record's attributes as a key → value object map.
fn attributes(record: &Value) -> serde_json::Map<String, Value> {
    record["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| (a["key"].as_str().unwrap().to_owned(), a["value"].clone()))
        .collect()
}
/// The record's body: a string holding a JSON object.
fn record_body(record: &Value) -> Value {
    let mut keys: Vec<&String> = record["body"].as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(keys, ["stringValue"]);
    serde_json::from_str(record["body"]["stringValue"].as_str().unwrap()).unwrap()
}
fn record_seqs(collector: &Collector) -> Vec<String> {
    log_records(collector)
        .iter()
        .map(|r| {
            attributes(r)["omg.audit.seq"]["intValue"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}
fn now_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}
fn nanos(value: &Value) -> u128 {
    value
        .as_str()
        .expect("a 64-bit integer is a decimal string")
        .parse()
        .unwrap()
}

#[dbtest::test]
async fn otlp_maps_each_event_to_one_log_record_with_the_webhook_event_as_body(pool: sqlx::PgPool) {
    let store = Store::new(pool.clone());
    let collector = collector().await;
    let exp = otlp_exporter(&collector.url, None);
    assert_eq!((exp.transport(), exp.host()), ("otlp", "127.0.0.1"));
    enable_with(&pool, &store, otlp_exporter(&collector.url, None)).await;
    let (team, personal) = (
        workspace(&pool, "team").await,
        workspace(&pool, "personal").await,
    );
    let first = event(&pool, Some(team), "key.revoked").await;
    event(&pool, Some(personal), "key.created").await;
    let second = event(&pool, None, "test.event").await;
    let before = now_nanos();
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Delivered(2)
    );
    let after = now_nanos();
    assert!(queued(&pool).await.is_empty());

    let seen = collector.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "one request per batch");
    let headers = &seen[0].0;
    assert_eq!(headers["content-type"], "application/json");
    assert!(!headers.contains_key("x-omg-signature"));
    let body = requests(&collector).remove(0);
    let installation = installation(&pool).await;
    assert_eq!(body.as_object().unwrap().len(), 1);
    let resource_logs = body["resourceLogs"].as_array().unwrap();
    assert_eq!(resource_logs.len(), 1);
    assert_eq!(
        resource_logs[0]["resource"],
        json!({"attributes":[
            {"key":"service.name","value":{"stringValue":"open-model-gateway"}},
            {"key":"omg.installation_id","value":{"stringValue":installation.to_string()}}]})
    );
    let scope_logs = resource_logs[0]["scopeLogs"].as_array().unwrap();
    assert_eq!(scope_logs.len(), 1);
    assert_eq!(
        scope_logs[0]["scope"],
        json!({"name":"omg.audit","version":"omg.audit.v1"})
    );
    let records = log_records(&collector);
    assert_eq!(
        records.len(),
        2,
        "one record per event; never the personal-workspace event"
    );
    for (i, (record, id)) in records.iter().zip([first, second]).enumerate() {
        let seq = i64::try_from(i).unwrap() + 1;
        // The body is the event object exactly as the webhook sends it.
        let mut expected: Value = sqlx::query_scalar(&format!("SELECT {EVENT} FROM audit_events a LEFT JOIN workspaces w ON w.id=a.workspace_id WHERE a.id=$1"))
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
        expected["seq"] = json!(seq);
        assert_eq!(record_body(record), expected);
        // occurred_at in nanoseconds, as a decimal string.
        let micros: i64 = sqlx::query_scalar(
            "SELECT (extract(epoch FROM created_at)*1000000)::bigint FROM audit_events WHERE id=$1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            record["timeUnixNano"],
            json!((i128::from(micros) * 1000).to_string())
        );
        let observed = nanos(&record["observedTimeUnixNano"]);
        assert!((before..=after).contains(&observed), "the send time");
        assert_eq!(record["severityNumber"], 9);
        assert_eq!(record["severityText"], "INFO");
        let attributes = attributes(record);
        assert_eq!(
            attributes,
            json!({
                "event.name":{"stringValue":expected["action"]},
                "omg.audit.id":{"stringValue":id.to_string()},
                "omg.audit.seq":{"intValue":seq.to_string()},
            })
            .as_object()
            .unwrap()
            .clone()
        );
        let mut keys: Vec<&String> = record.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "attributes",
                "body",
                "observedTimeUnixNano",
                "severityNumber",
                "severityText",
                "timeUnixNano"
            ]
        );
    }
    assert_eq!(record_body(&records[0])["workspace"]["kind"], "team");
    assert_eq!(record_body(&records[0])["metadata"], json!({"count":1}));
    assert_eq!(
        attributes(&records[0])["event.name"],
        json!({"stringValue":"key.revoked"})
    );
    let v = status(&store).await.unwrap();
    assert_eq!(
        (
            v["destination_host"].clone(),
            v["delivered_total"].clone(),
            v["last_error"].clone()
        ),
        (json!("127.0.0.1"), json!("2"), Value::Null)
    );
}

#[dbtest::test]
async fn otlp_sends_the_configured_headers(pool: sqlx::PgPool) {
    let store = Store::new(pool.clone());
    let collector = collector().await;
    let headers = Some("Authorization=Bearer collector-token,X-Scope-OrgID=audit");
    let exp = otlp_exporter(&collector.url, headers);
    enable_with(&pool, &store, otlp_exporter(&collector.url, headers)).await;
    event(&pool, None, "test.event").await;
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Delivered(1)
    );
    send_test(&store, &exp).await.unwrap();
    let seen = collector.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    for (headers, _) in &seen {
        assert_eq!(headers["authorization"], "Bearer collector-token");
        assert_eq!(headers["x-scope-orgid"], "audit");
        assert_eq!(headers["content-type"], "application/json");
        assert_eq!(headers.get_all("content-type").iter().count(), 1);
    }
}

/// A 2xx is success whatever its body, unless `partialSuccess` says the
/// collector refused records: those are dequeued (OTLP says not to retry
/// them), counted and shown, and receivers see the gap through `seq`.
#[dbtest::test]
async fn otlp_a_partial_rejection_is_dequeued_recorded_counted_and_not_retried(pool: sqlx::PgPool) {
    let store = Store::new(pool.clone());
    let collector = collector().await;
    let exp = otlp_exporter(&collector.url, None);
    enable_with(&pool, &store, otlp_exporter(&collector.url, None)).await;
    let rejected_before = crate::metrics::METRICS.audit_export_rejected_count();
    // Acknowledgements that reject nothing.
    let oversized = format!(
        "{{\"partialSuccess\":{{\"rejectedLogRecords\":\"1\"}},\"pad\":\"{}\"}}",
        "x".repeat(70 * 1024)
    );
    for reply in [
        "",
        "{}",
        "not json",
        r#"{"partialSuccess":{}}"#,
        r#"{"partialSuccess":{"rejectedLogRecords":"0"}}"#,
        oversized.as_str(),
    ] {
        *collector.reply.lock().unwrap() = reply.to_owned();
        event(&pool, None, "test.event").await;
        assert_eq!(
            deliver_once(&store, &exp, None).await.unwrap(),
            Outcome::Delivered(1),
            "{:.40}",
            reply
        );
        assert_eq!(
            status(&store).await.unwrap()["last_error"],
            Value::Null,
            "{:.40}",
            reply
        );
    }
    assert_eq!(
        crate::metrics::METRICS.audit_export_rejected_count(),
        rejected_before
    );
    // Two of three refused.
    *collector.reply.lock().unwrap() =
        r#"{"partialSuccess":{"rejectedLogRecords":"2","errorMessage":"invalid"}}"#.into();
    for _ in 0..3 {
        event(&pool, None, "test.event").await;
    }
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Delivered(3)
    );
    assert!(queued(&pool).await.is_empty(), "dequeued");
    let v = status(&store).await.unwrap();
    assert_eq!(
        (
            v["last_error"].clone(),
            v["retrying"].clone(),
            v["last_error_at"].is_string(),
            v["delivered_total"].clone()
        ),
        (json!("otlp_rejected"), json!(false), true, json!("7")),
        "six accepted before, one of three now"
    );
    let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM audit_export_state")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(attempts, 0);
    assert_eq!(
        crate::metrics::METRICS.audit_export_rejected_count(),
        rejected_before + 2
    );
    // Not retried: nothing more is sent.
    let sent = collector.seen.lock().unwrap().len();
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Idle
    );
    assert_eq!(collector.seen.lock().unwrap().len(), sent);
    assert_eq!(record_seqs(&collector).len(), 9, "every record sent once");

    // Everything refused: not a success, so the last delivery time (and
    // the silence and backlog alerts) stays where it was.
    let last = |v: &Value| v["last_success_at"].clone();
    let before = last(&status(&store).await.unwrap());
    sqlx::query("UPDATE audit_export_state SET last_success_at=now()-interval '10 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    let ten_minutes_ago = last(&status(&store).await.unwrap());
    assert_ne!(before, ten_minutes_ago);
    *collector.reply.lock().unwrap() = r#"{"partialSuccess":{"rejectedLogRecords":"1"}}"#.into();
    event(&pool, None, "test.event").await;
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Delivered(1)
    );
    assert_eq!(last(&status(&store).await.unwrap()), ten_minutes_ago);
    // A refused heartbeat is a failure, backed off; not a heartbeat sent.
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Failed("otlp_rejected")
    );
    let v = status(&store).await.unwrap();
    assert_eq!(
        (v["retrying"].clone(), v["last_heartbeat_at"].clone()),
        (json!(true), Value::Null)
    );
    // The next clean delivery clears the error.
    *collector.reply.lock().unwrap() = "{}".into();
    retry_now(&pool).await;
    event(&pool, None, "test.event").await;
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Delivered(1)
    );
    let v = status(&store).await.unwrap();
    assert_eq!(
        (v["last_error"].clone(), v["retrying"].clone()),
        (Value::Null, json!(false))
    );
    assert_ne!(last(&v), ten_minutes_ago);
}

#[dbtest::test]
async fn otlp_an_unavailable_collector_keeps_the_batch_and_the_retry_has_the_same_seq(
    pool: sqlx::PgPool,
) {
    let store = Store::new(pool.clone());
    let collector = collector().await;
    let exp = otlp_exporter(&collector.url, None);
    enable_with(&pool, &store, otlp_exporter(&collector.url, None)).await;
    let ids = [
        event(&pool, None, "test.event").await,
        event(&pool, None, "test.event").await,
    ];
    collector.status.store(503, Ordering::SeqCst);
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Failed("http_5xx")
    );
    assert_eq!(queued(&pool).await, ids.to_vec(), "nothing lost");
    assert_eq!(status(&store).await.unwrap()["retrying"], true);
    collector.status.store(400, Ordering::SeqCst);
    retry_now(&pool).await;
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Failed("http_4xx")
    );
    retry_now(&pool).await;
    assert_eq!(
        deliver_once(
            &store,
            &otlp_exporter("http://127.0.0.1:9/v1/logs", None),
            None
        )
        .await
        .unwrap(),
        Outcome::Failed("connection")
    );
    collector.status.store(200, Ordering::SeqCst);
    retry_now(&pool).await;
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Delivered(2)
    );
    assert!(queued(&pool).await.is_empty());
    assert_eq!(
        record_seqs(&collector),
        ["1", "2", "1", "2", "1", "2"],
        "every attempt, the same numbers"
    );
    let ids: Vec<String> = log_records(&collector)
        .iter()
        .map(|r| {
            attributes(r)["omg.audit.id"]["stringValue"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(ids[..2], ids[4..], "the same events again");
    assert_eq!(status(&store).await.unwrap()["last_error"], Value::Null);
}

#[dbtest::test]
async fn otlp_heartbeat_and_test_records(pool: sqlx::PgPool) {
    let store = Store::new(pool.clone());
    let collector = collector().await;
    let exp = otlp_exporter(&collector.url, None);
    enable_with(&pool, &store, otlp_exporter(&collector.url, None)).await;
    let installation = installation(&pool).await;
    sqlx::query("UPDATE audit_export_state SET last_success_at=now()-interval '2 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    let before = now_nanos();
    assert_eq!(
        deliver_once(&store, &exp, None).await.unwrap(),
        Outcome::Heartbeat
    );
    send_test(&store, &exp).await.unwrap();
    let after = now_nanos();
    let bodies = requests(&collector);
    assert_eq!(bodies.len(), 2);
    for body in &bodies {
        assert_eq!(
            body["resourceLogs"][0]["resource"]["attributes"][1],
            json!({"key":"omg.installation_id","value":{"stringValue":installation.to_string()}})
        );
        assert_eq!(
            body["resourceLogs"][0]["scopeLogs"][0]["scope"],
            json!({"name":"omg.audit","version":"omg.audit.v1"})
        );
    }
    let records = log_records(&collector);
    assert_eq!(records.len(), 2, "one record each");
    for record in &records {
        assert!((before..=after).contains(&nanos(&record["timeUnixNano"])));
        assert!((before..=after).contains(&nanos(&record["observedTimeUnixNano"])));
        assert_eq!(
            (
                record["severityNumber"].clone(),
                record["severityText"].clone()
            ),
            (json!(9), json!("INFO"))
        );
    }
    assert_eq!(
        attributes(&records[0]),
        json!({
            "event.name":{"stringValue":"omg.audit.heartbeat"},
            "omg.audit.next_seq":{"intValue":"1"},
        })
        .as_object()
        .unwrap()
        .clone()
    );
    assert_eq!(
        records[0]["body"]["stringValue"],
        r#"{"schema":"omg.audit.v1","heartbeat":true,"next_seq":1}"#
    );
    assert_eq!(
        attributes(&records[1]),
        json!({"event.name":{"stringValue":"omg.audit.test"}})
            .as_object()
            .unwrap()
            .clone()
    );
    assert_eq!(
        record_body(&records[1]),
        json!({"schema":"omg.audit.v1","test":true})
    );
    // A test the collector refuses says so.
    *collector.reply.lock().unwrap() = r#"{"partialSuccess":{"rejectedLogRecords":1}}"#.into();
    assert_eq!(send_test(&store, &exp).await, Err("otlp_rejected"));
    collector.status.store(503, Ordering::SeqCst);
    assert_eq!(send_test(&store, &exp).await, Err("http_5xx"));
}
