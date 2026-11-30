//! The SDK conformance inventory (#562, `docs/sdk-inventory`): every public
//! `/v1` route has an entry, every row names a test that exists, and the
//! rows of each executable inventory hold when the official client SDKs send
//! them to a priced loopback gateway in front of an echoing mock upstream.
//!
//! The mock upstream answers every request with the JSON it received as the
//! assistant's text, so a runner (`tests/sdk-inventory.mjs`,
//! `tests/sdk_inventory.py`) sees what reached the provider through the
//! SDK's own response parsing: an accepted field is proven forwarded or
//! withheld, and a refused one never reaches it (the upstream call count
//! equals the accepted cases).
use crate::{
    bootstrap,
    config::Environment,
    http,
    inference::{Engine, EngineLimits, error::InferenceError},
    providers::{
        ProviderRegistry,
        openai::OpenAiAdapter,
        secrets::{Secret, SecretResolver},
    },
    store::Store,
};
use axum::{Router, body::Bytes, http::Uri, response::IntoResponse};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn inventory_dir() -> PathBuf {
    root().join("docs/sdk-inventory")
}
fn read_json(path: &Path) -> Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}
/// `docs/sdk-inventory/endpoints.json`: `"METHOD /path"` → the inventory
/// file that covers it, or `"pending"`.
fn endpoints() -> BTreeMap<String, String> {
    let index = read_json(&inventory_dir().join("endpoints.json"));
    index["endpoints"]
        .as_object()
        .expect("endpoints.json: an `endpoints` object")
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                v.as_str().expect("a file name or \"pending\"").to_owned(),
            )
        })
        .collect()
}
/// Every method of every `/v1` route in `route_policy.rs`.
fn v1_routes() -> BTreeSet<String> {
    crate::route_policy::ROUTES
        .iter()
        .filter(|r| r.path.starts_with("/v1/"))
        .flat_map(|r| r.methods.split(' ').map(move |m| format!("{m} {}", r.path)))
        .collect()
}

#[test]
fn every_v1_route_has_an_inventory_entry() {
    let routes = v1_routes();
    let index = endpoints();
    let listed: BTreeSet<String> = index.keys().cloned().collect();
    let missing: Vec<_> = routes.difference(&listed).collect();
    let extra: Vec<_> = listed.difference(&routes).collect();
    assert!(
        missing.is_empty(),
        "routes with no SDK inventory entry (add them to docs/sdk-inventory/endpoints.json): {missing:?}"
    );
    assert!(
        extra.is_empty(),
        "SDK inventory entries for routes route_policy.rs does not declare: {extra:?}"
    );
    for (endpoint, file) in &index {
        if file == "pending" {
            continue;
        }
        let doc = read_json(&inventory_dir().join(file));
        let declared: Vec<&str> = doc["endpoints"]
            .as_array()
            .unwrap_or_else(|| panic!("{file}: an `endpoints` array"))
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            declared.contains(&endpoint.as_str()),
            "{file} does not declare {endpoint}"
        );
    }
}

/// A row's `test` names a Rust test that exists: `path/to/file.rs::name`,
/// where the file is in the repository and defines `fn name(`.
fn test_exists(reference: &str) -> bool {
    let Some((file, name)) = reference.rsplit_once("::") else {
        return false;
    };
    Path::new(file).extension().is_some_and(|e| e == "rs")
        && !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && std::fs::read_to_string(root().join(file))
            .is_ok_and(|source| source.contains(&format!("fn {name}(")))
}

#[test]
fn every_inventory_row_is_proven_or_not_applicable() {
    let files: BTreeSet<String> = endpoints()
        .into_values()
        .filter(|f| f != "pending")
        .collect();
    assert!(!files.is_empty());
    for file in files {
        let doc = read_json(&inventory_dir().join(&file));
        let default_test = doc["test"].as_str();
        let rows = doc["rows"]
            .as_array()
            .unwrap_or_else(|| panic!("{file}: a `rows` array"));
        let mut fields = BTreeSet::new();
        for row in rows {
            let field = row["field"]
                .as_str()
                .unwrap_or_else(|| panic!("{file}: a row without `field`"));
            let keys = ["field", "cases", "test", "proof", "not_applicable"];
            assert!(
                row.as_object()
                    .is_some_and(|r| r.keys().all(|k| keys.contains(&k.as_str()))),
                "{file}: `{field}`: a row has only {keys:?}"
            );
            assert!(fields.insert(field), "{file}: `{field}` listed twice");
            if let Some(reason) = row.get("not_applicable") {
                assert!(
                    reason.as_str().is_some_and(|r| !r.trim().is_empty())
                        && row.get("cases").is_none(),
                    "{file}: `{field}`: not applicable needs a reason and no cases"
                );
                continue;
            }
            let test = row["test"].as_str().or(default_test).unwrap_or_else(|| {
                panic!("{file}: `{field}` names no test and the file has no default")
            });
            assert!(test_exists(test), "{file}: `{field}`: no test `{test}`");
            if let Some(cases) = row.get("cases") {
                let cases = cases.as_array().expect("cases: an array");
                assert!(!cases.is_empty(), "{file}: `{field}`: no cases");
                for case in cases {
                    let known = ["expect", "set", "upstream", "error"];
                    assert!(
                        case.as_object()
                            .is_some_and(|c| c.keys().all(|k| known.contains(&k.as_str())))
                            && case["set"].is_object(),
                        "{file}: `{field}`: a case is {{expect, set, upstream | error}}"
                    );
                    match case["expect"].as_str() {
                        // What reached the provider is part of every acceptance:
                        // a field forwarded, rewritten or withheld (`$absent`).
                        Some("accepted") => assert!(
                            case.get("error").is_none()
                                && case["upstream"].as_object().is_some_and(|u| !u.is_empty()),
                            "{file}: `{field}`: an accepted case states what the upstream receives"
                        ),
                        // The OpenAI error shape the SDK raises, whole.
                        Some("refused") => {
                            let error = &case["error"];
                            assert!(
                                case.get("upstream").is_none()
                                    && error["status"].is_u64()
                                    && error["type"].is_string()
                                    && error["code"].is_string()
                                    && (error["param"].is_null() || error["param"].is_string())
                                    && error.as_object().is_some_and(|e| e.len() == 4),
                                "{file}: `{field}`: a refused case states status, type, code and param"
                            );
                        }
                        other => panic!("{file}: `{field}`: expect {other:?}"),
                    }
                }
            } else {
                assert!(
                    row["proof"].as_str().is_some_and(|p| !p.trim().is_empty()),
                    "{file}: `{field}`: a row proven elsewhere says what that test shows (`proof`)"
                );
            }
        }
    }
}

struct Resolver;
impl SecretResolver for Resolver {
    fn resolve(&self, _: &str) -> Result<Secret, InferenceError> {
        Secret::new("fixture-only".into())
    }
}
struct Server {
    base: String,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Server {
    async fn start(app: Router) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { base, task }
    }
}

/// The OpenAI upstream's answer whose text is the request it received.
fn echo(path: &str, request: &Value) -> (bool, String) {
    let text = request.to_string();
    let stream = request["stream"] == true;
    let body = match (path, stream) {
        ("/v1/chat/completions", false) => json!({
            "id":"upstream","object":"chat.completion","created":0,"model":"private",
            "choices":[{"index":0,"message":{"role":"assistant","content":text},"finish_reason":"stop"}],
            "usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}})
        .to_string(),
        ("/v1/chat/completions", true) => [
            json!({"id":"upstream","object":"chat.completion.chunk","created":0,"model":"private","choices":[{"index":0,"delta":{"role":"assistant","content":text},"finish_reason":null}]}),
            json!({"id":"upstream","object":"chat.completion.chunk","created":0,"model":"private","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}),
            json!({"id":"upstream","object":"chat.completion.chunk","created":0,"model":"private","choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}),
        ]
        .iter()
        .map(|c| format!("data: {c}\n\n"))
        .chain(["data: [DONE]\n\n".to_owned()])
        .collect(),
        ("/v1/responses", stream) => {
            let message = json!({"id":"m","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":text,"annotations":[]}]});
            let response = json!({"id":"upstream","object":"response","created_at":0,"model":"private","status":"completed","output":[message],"usage":{"input_tokens":3,"output_tokens":2,"total_tokens":5}});
            if !stream {
                response.to_string()
            } else {
                [
                    json!({"type":"response.created","response":{"id":"upstream","object":"response","created_at":0,"model":"private","status":"in_progress","output":[]}}),
                    json!({"type":"response.output_item.added","output_index":0,"item":{"id":"m","type":"message","role":"assistant","status":"in_progress","content":[]}}),
                    json!({"type":"response.content_part.added","output_index":0,"item_id":"m","content_index":0,"part":{"type":"output_text","text":"","annotations":[]}}),
                    json!({"type":"response.output_text.delta","output_index":0,"item_id":"m","content_index":0,"delta":text}),
                    json!({"type":"response.output_text.done","output_index":0,"item_id":"m","content_index":0,"text":text}),
                    json!({"type":"response.content_part.done","output_index":0,"item_id":"m","content_index":0,"part":{"type":"output_text","text":text,"annotations":[]}}),
                    json!({"type":"response.output_item.done","output_index":0,"item":message}),
                    json!({"type":"response.completed","response":response}),
                ]
                .iter()
                .map(|e| format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap()))
                .collect()
            }
        }
        _ => panic!("unexpected upstream path {path}"),
    };
    (stream, body)
}

/// One runner over one inventory file: its JSON report.
async fn run(runner: &[String], gateway: &str, key: &str, file: &str) -> Value {
    let (program, args) = runner.split_first().unwrap();
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        tokio::process::Command::new(program)
            .args(args)
            .env("SDK_TEST_BASE_URL", gateway)
            .env("SDK_TEST_API_KEY", key)
            .env("SDK_INVENTORY_FILE", inventory_dir().join(file))
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("SDK inventory deadline")
    .unwrap_or_else(|e| panic!("{program}: {e}"));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        panic!(
            "{program} {file}: no report (status {}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )
    });
    assert!(
        output.status.success() && report["failures"].as_array().is_some_and(Vec::is_empty),
        "{program} {file}:\n{}\n{}",
        report["failures"]
            .as_array()
            .into_iter()
            .flatten()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n"),
        String::from_utf8_lossy(&output.stderr)
    );
    report
}

/// The runners for the official SDKs present: the Node SDK always (`npm
/// ci`), the Python SDK when `OMG_SDK_PYTHON` names an interpreter that has
/// it (`tests/requirements-openai-python.txt`; CI's `sdk-compat-python`
/// job sets it).
fn runners() -> Vec<(&'static str, Vec<String>)> {
    let mut runners = vec![(
        "openai-node",
        vec![
            "node".to_owned(),
            root().join("tests/sdk-inventory.mjs").display().to_string(),
        ],
    )];
    if let Ok(python) = std::env::var("OMG_SDK_PYTHON") {
        runners.push((
            "openai-python",
            vec![
                python,
                root().join("tests/sdk_inventory.py").display().to_string(),
            ],
        ));
    } else {
        eprintln!("OMG_SDK_PYTHON unset: the OpenAI Python SDK half is not run here");
    }
    runners
}

async fn prove_inventory(pool: sqlx::PgPool, file: &str) {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let upstream = Server::start(Router::new().fallback(move |uri: Uri, bytes: Bytes| {
        let counted = counted.clone();
        async move {
            counted.fetch_add(1, Ordering::SeqCst);
            let request: Value = serde_json::from_slice(&bytes).unwrap();
            let (stream, body) = echo(uri.path(), &request);
            let media = if stream {
                "text/event-stream"
            } else {
                "application/json"
            };
            ([("content-type", media)], body).into_response()
        }
    }))
    .await;
    let store = Store::new(pool.clone());
    let keys = bootstrap::seed(&store, Environment::Development)
        .await
        .unwrap()
        .unwrap();
    let endpoint = format!("{}/v1", upstream.base);
    sqlx::query("UPDATE provider_connections SET provider='openai',enabled=true,credential_ref='env:FIXTURE_ONLY'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE deployments SET enabled=true,upstream_model='private',image_input=true")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE models SET supported_protocols=ARRAY['chat_completions','responses']")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO deployment_prices(id,deployment_id,input_microusd_per_million,output_microusd_per_million,input_token_limit,output_token_limit,pricing_version) SELECT gen_random_uuid(),id,1000000,1000000,100000,100,1 FROM deployments").execute(&pool).await.unwrap();
    let mut registry = ProviderRegistry::default();
    registry
        .register(Arc::new(OpenAiAdapter::for_test(
            Arc::new(Resolver),
            endpoint,
        )))
        .unwrap();
    let engine = Engine::new(Arc::new(store.clone()), registry, EngineLimits::default()).unwrap();
    let gateway = Server::start(http::router_with_engine(store, None, engine)).await;
    for (sdk, runner) in runners() {
        let before = calls.load(Ordering::SeqCst);
        let report = run(&runner, &gateway.base, &keys.personal_key.token, file).await;
        assert_eq!(report["sdk"], sdk);
        let accepted = report["accepted"].as_u64().unwrap();
        assert!(accepted > 0 && report["refused"].as_u64().unwrap() > 0);
        assert_eq!(
            (calls.load(Ordering::SeqCst) - before) as u64,
            accepted,
            "{sdk} {file}: a refused case reached the upstream, or an accepted one did not"
        );
    }
}

#[dbtest::test]
async fn openai_sdks_chat_completions(pool: sqlx::PgPool) {
    prove_inventory(pool, "chat-completions.json").await;
}
#[dbtest::test]
async fn openai_sdks_responses(pool: sqlx::PgPool) {
    prove_inventory(pool, "responses.json").await;
}
