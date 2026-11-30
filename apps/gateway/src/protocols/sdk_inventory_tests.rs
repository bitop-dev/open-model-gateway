//! The SDK conformance inventory (#562, `docs/sdk-inventory`): every public
//! `/v1` route has an entry, every row names a test that exists, and the
//! rows of each executable inventory hold when the official client SDKs send
//! them to a priced loopback gateway in front of a recording mock upstream.
//!
//! The mock upstream answers like an OpenAI server (a Chat or Responses reply
//! whose text is the request it received, embeddings of the right count) and
//! keeps the last body it was sent, which a runner (`tests/sdk-inventory.mjs`,
//! `tests/sdk_inventory.py`) reads back after each case at
//! `/__inventory/received`: an accepted field is proven forwarded, rewritten
//! or withheld, and a refused one never reaches the provider (each case
//! states whether it reaches it, and the runner checks the count).
use crate::{
    bootstrap,
    config::Environment,
    http,
    inference::{Engine, EngineLimits, error::InferenceError},
    providers::{
        ProviderAdapter, ProviderRegistry,
        anthropic::AnthropicAdapter,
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
    sync::{Arc, Mutex},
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
        let anthropic = anthropic_kind(&doc);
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
                    let known = ["expect", "set", "upstream", "response", "error"];
                    assert!(
                        case.as_object()
                            .is_some_and(|c| c.keys().all(|k| known.contains(&k.as_str())))
                            && case["set"].is_object(),
                        "{file}: `{field}`: a case is {{expect, set, upstream | response | error}}"
                    );
                    let stated = |k: &str| case[k].as_object().is_some_and(|u| !u.is_empty());
                    match case["expect"].as_str() {
                        // Every acceptance states what it did: what reached the
                        // provider (a field forwarded, rewritten or withheld,
                        // `$absent`), or for a route that reaches none (files,
                        // models) what the SDK parsed from the gateway's answer.
                        Some("accepted") => assert!(
                            case.get("error").is_none()
                                && (stated("upstream") || stated("response")),
                            "{file}: `{field}`: an accepted case states what the upstream receives or what the SDK returns"
                        ),
                        // The Anthropic error the SDK raises: its status,
                        // `error.type` and message (the gateway's Messages
                        // refusals are fixed strings that name the field).
                        Some("refused") if anthropic => {
                            let error = &case["error"];
                            assert!(
                                case.get("upstream").is_none()
                                    && case.get("response").is_none()
                                    && error["status"].is_u64()
                                    && error["type"].is_string()
                                    && error["message"].is_string()
                                    && error.as_object().is_some_and(|e| e.len() == 3),
                                "{file}: `{field}`: a refused case states status, type and message"
                            );
                        }
                        // The OpenAI error shape the SDK raises, whole.
                        Some("refused") => {
                            let error = &case["error"];
                            assert!(
                                case.get("upstream").is_none()
                                    && case.get("response").is_none()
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

/// Anthropic-shaped files (`messages`, `count_tokens`) run on a native
/// Anthropic route and state Anthropic's error shape.
fn anthropic_kind(doc: &Value) -> bool {
    matches!(doc["kind"].as_str(), Some("messages" | "count_tokens"))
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

/// The OpenAI upstream's answer (a reply whose text is the request it
/// received), or `None` for a path no OpenAI route is.
fn echo(path: &str, request: &Value) -> Option<(bool, String)> {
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
        ("/v1/messages", false) => json!({
            "id":"msg_upstream","type":"message","role":"assistant","model":"private",
            "content":[{"type":"text","text":text}],"stop_reason":"end_turn","stop_sequence":null,
            "usage":anthropic_usage(2)})
        .to_string(),
        ("/v1/messages", true) => [
            json!({"type":"message_start","message":{"id":"msg_upstream","type":"message","role":"assistant","model":"private","content":[],"stop_reason":null,"stop_sequence":null,"usage":anthropic_usage(0)}}),
            json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}),
            json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":text}}),
            json!({"type":"content_block_stop","index":0}),
            json!({"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":2}}),
            json!({"type":"message_stop"}),
        ]
        .iter()
        .map(|e| format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap()))
        .collect(),
        ("/v1/messages/count_tokens", _) => json!({"input_tokens": 7}).to_string(),
        ("/v1/embeddings", _) => {
            let count = request["input"].as_array().map_or(1, Vec::len);
            json!({"object":"list","model":"private",
                "data":(0..count).map(|i| json!({"object":"embedding","index":i,"embedding":[0.25,-0.5,1.0]})).collect::<Vec<_>>(),
                "usage":{"prompt_tokens":3,"total_tokens":3}})
            .to_string()
        }
        _ => return None,
    };
    Some((stream, body))
}

/// Anthropic usage with its cache fields: a route priced with cache rates
/// settles only on known cache usage (here none).
fn anthropic_usage(output: u64) -> Value {
    json!({"input_tokens":3,"output_tokens":output,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,
        "cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":0}})
}

/// One runner over one inventory file: its JSON report.
async fn run(runner: &[String], gateway: &str, upstream: &str, key: &str, file: &str) -> Value {
    let (program, args) = runner.split_first().unwrap();
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        tokio::process::Command::new(program)
            .args(args)
            .env("SDK_TEST_BASE_URL", gateway)
            .env("SDK_TEST_UPSTREAM_URL", upstream)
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
/// it (`tests/requirements-openai-python.txt` and
/// `tests/requirements-anthropic-python.txt`; CI's `sdk-compat-python` job
/// sets it). Anthropic-shaped files have their own runners.
fn runners(anthropic: bool) -> Vec<(&'static str, Vec<String>)> {
    let (node, python, script, module) = if anthropic {
        (
            "anthropic-node",
            "anthropic-python",
            "tests/sdk-inventory-anthropic.mjs",
            "tests/sdk_inventory_anthropic.py",
        )
    } else {
        (
            "openai-node",
            "openai-python",
            "tests/sdk-inventory.mjs",
            "tests/sdk_inventory.py",
        )
    };
    let mut runners = vec![(
        node,
        vec!["node".to_owned(), root().join(script).display().to_string()],
    )];
    if let Ok(python_bin) = std::env::var("OMG_SDK_PYTHON") {
        runners.push((
            python,
            vec![python_bin, root().join(module).display().to_string()],
        ));
    } else {
        eprintln!("OMG_SDK_PYTHON unset: the {python} SDK half is not run here");
    }
    runners
}

/// What the mock upstream has received: how many requests, and the last
/// body.
#[derive(Default)]
struct Received {
    count: usize,
    last: Value,
}

async fn prove_inventory(pool: sqlx::PgPool, files: &[&str]) {
    let anthropic = anthropic_kind(&read_json(&inventory_dir().join(files[0])));
    assert!(
        files
            .iter()
            .all(|f| anthropic_kind(&read_json(&inventory_dir().join(f))) == anthropic),
        "a group's files run on one route"
    );
    let received = Arc::new(Mutex::new(Received::default()));
    let (recorder, reader) = (received.clone(), received.clone());
    let upstream = Server::start(
        Router::new()
            .route(
                "/__inventory/received",
                axum::routing::get(move || {
                    let r = reader.lock().unwrap();
                    std::future::ready(axum::Json(json!({"count": r.count, "last": r.last})))
                }),
            )
            .fallback(move |uri: Uri, bytes: Bytes| {
                let recorder = recorder.clone();
                async move {
                    // Counted before anything else: a request of any shape
                    // to any path reached the provider.
                    let request: Value = serde_json::from_slice(&bytes)
                        .unwrap_or_else(|_| json!({"$unparsed": bytes.len()}));
                    {
                        let mut r = recorder.lock().unwrap();
                        r.count += 1;
                        r.last = request.clone();
                    }
                    let Some((stream, body)) = echo(uri.path(), &request) else {
                        return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
                    };
                    let media = if stream {
                        "text/event-stream"
                    } else {
                        "application/json"
                    };
                    ([("content-type", media)], body).into_response()
                }
            }),
    )
    .await;
    let store = Store::new(pool.clone());
    let keys = bootstrap::seed(&store, Environment::Development)
        .await
        .unwrap()
        .unwrap();
    let endpoint = format!("{}/v1", upstream.base);
    // One connection, `openai` (or `anthropic` for an Anthropic-shaped
    // group, below); `company/smart` generates and `company/embed` embeds,
    // both priced by the route's branch (on `openai`, an omitted output
    // maximum is sent as 100). The Files API on an encrypted in-memory store,
    // with batch and user-file purposes allowed, and room for every batch the
    // runners create.
    sqlx::raw_sql(
        "UPDATE provider_connections SET provider='openai',enabled=true,credential_ref='env:FIXTURE_ONLY';
         UPDATE deployments SET enabled=true,upstream_model='private',image_input=true;
         UPDATE models SET supported_protocols=ARRAY['chat_completions','responses'];
         INSERT INTO models(id,public_name,supported_protocols) VALUES(gen_random_uuid(),'company/embed',ARRAY['embeddings']);
         INSERT INTO deployments(id,model_id,provider_connection_id,upstream_model,enabled)
          SELECT gen_random_uuid(),m.id,d.provider_connection_id,'private-embed',true FROM models m
          CROSS JOIN (SELECT provider_connection_id FROM deployments LIMIT 1) d WHERE m.public_name='company/embed';
         INSERT INTO workspace_model_grants(workspace_id,model_id,source)
          SELECT w.id,m.id,'direct' FROM workspaces w CROSS JOIN models m WHERE m.public_name='company/embed';
         UPDATE installation_settings SET file_batch_enabled=true,file_user_files_enabled=true;
         UPDATE workspace_type_policies SET concurrent_jobs=100;",
    )
    .execute(&pool)
    .await
    .unwrap();
    let adapter: Arc<dyn ProviderAdapter> = if anthropic {
        // The same seeded routes as one native Anthropic route, priced with
        // cache rates (`anthropic_price`).
        sqlx::raw_sql(
            "UPDATE provider_connections SET provider='anthropic';
             UPDATE models SET supported_protocols=ARRAY['chat_completions','responses','messages'] WHERE public_name<>'company/embed';",
        )
        .execute(&pool)
        .await
        .unwrap();
        anthropic_price(&pool).await;
        Arc::new(AnthropicAdapter::for_test(Arc::new(Resolver), endpoint))
    } else {
        sqlx::query("INSERT INTO deployment_prices(id,deployment_id,input_microusd_per_million,output_microusd_per_million,input_token_limit,output_token_limit,pricing_version) SELECT gen_random_uuid(),id,1000000,1000000,100000,100,1 FROM deployments")
            .execute(&pool)
            .await
            .unwrap();
        Arc::new(OpenAiAdapter::for_test(Arc::new(Resolver), endpoint))
    };
    let mut registry = ProviderRegistry::default();
    registry.register(adapter).unwrap();
    // A count file sends more counts in a minute than a key's default bounds
    // (`inference::count`); the fixture raises only those two bounds.
    let limits = EngineLimits {
        counts_per_key_per_minute: 10_000,
        counts_per_connection_per_minute: 10_000,
        ..EngineLimits::default()
    };
    let engine = Engine::new(Arc::new(store.clone()), registry, limits).unwrap();
    let runtime = crate::filestore::FileStoreRuntime::memory();
    let gateway = Server::start(
        http::router_with_engine(store, None, engine).layer(axum::Extension(runtime)),
    )
    .await;
    for &file in files {
        for (sdk, runner) in runners(anthropic) {
            let before = received.lock().unwrap().count;
            let report = run(
                &runner,
                &gateway.base,
                &upstream.base,
                &keys.personal_key.token,
                file,
            )
            .await;
            assert_eq!(report["sdk"], sdk);
            assert!(
                report["accepted"].as_u64().unwrap() > 0,
                "{sdk} {file}: nothing accepted"
            );
            assert_eq!(
                (received.lock().unwrap().count - before) as u64,
                report["dispatched"].as_u64().unwrap(),
                "{sdk} {file}: the upstream saw requests the runner did not account for"
            );
        }
    }
}

/// The executable inventory files, by the test that runs them.
const GROUPS: &[(&str, &[&str])] = &[
    ("openai_sdks_chat_completions", &["chat-completions.json"]),
    ("openai_sdks_responses", &["responses.json"]),
    ("openai_sdks_embeddings", &["embeddings.json"]),
    ("openai_sdks_models", &["models-list.json"]),
    (
        "openai_sdks_files",
        &[
            "files-create.json",
            "files-list.json",
            "files-retrieve.json",
            "files-content.json",
            "files-delete.json",
        ],
    ),
    (
        "openai_sdks_batches",
        &[
            "batches-create.json",
            "batches-list.json",
            "batches-retrieve.json",
            "batches-cancel.json",
        ],
    ),
    ("anthropic_sdks_messages", &["messages.json"]),
    (
        "anthropic_sdks_count_tokens",
        &["messages-count-tokens.json"],
    ),
];
fn group(test: &str) -> &'static [&'static str] {
    GROUPS.iter().find(|(t, _)| *t == test).unwrap().1
}

/// Every inventory file that is not `kind: "none"` is run by exactly one
/// group, whose test is the file's default `test`.
#[test]
fn every_executable_inventory_file_is_run() {
    let mut run = BTreeMap::new();
    for (test, files) in GROUPS {
        for file in *files {
            assert!(
                run.insert(*file, *test).is_none(),
                "{file} is in two groups"
            );
        }
    }
    let files: BTreeSet<String> = endpoints()
        .into_values()
        .filter(|f| f != "pending")
        .collect();
    for file in &files {
        let doc = read_json(&inventory_dir().join(file));
        let kind = doc["kind"].as_str().unwrap_or_default();
        assert!(
            [
                "chat",
                "responses",
                "page",
                "content",
                "object",
                "messages",
                "count_tokens",
                "none"
            ]
            .contains(&kind),
            "{file}: kind {kind:?}"
        );
        if kind == "none" {
            assert!(
                doc.get("surfaces").is_none() && !run.contains_key(file.as_str()),
                "{file}"
            );
            continue;
        }
        let test = run
            .get(file.as_str())
            .unwrap_or_else(|| panic!("{file}: no group runs it"));
        assert_eq!(
            doc["test"].as_str(),
            Some(format!("apps/gateway/src/protocols/sdk_inventory_tests.rs::{test}").as_str()),
            "{file}: its default test is the group that runs it"
        );
        for (sdk, surface) in doc["surfaces"].as_object().expect("surfaces") {
            assert!(
                surface["call"].is_string()
                    && surface.get("path").is_none_or(|p| p
                        .as_array()
                        .is_some_and(|p| p.iter().all(Value::is_string))),
                "{file}: {sdk}: a call and its path parameters"
            );
        }
        for fixture in doc["fixtures"].as_array().into_iter().flatten() {
            assert!(
                fixture["bind"].as_str().is_some_and(|b| b.starts_with('$'))
                    && fixture["call"].is_string()
                    && fixture["args"].is_object()
                    && fixture["take"].is_string(),
                "{file}: a fixture is {{bind: \"$name\", call, args, take}}"
            );
        }
    }
    for file in run.keys() {
        assert!(
            files.contains(*file),
            "a group names {file}, which endpoints.json does not"
        );
    }
}

#[dbtest::test]
async fn openai_sdks_chat_completions(pool: sqlx::PgPool) {
    prove_inventory(pool, group("openai_sdks_chat_completions")).await;
}
#[dbtest::test]
async fn openai_sdks_responses(pool: sqlx::PgPool) {
    prove_inventory(pool, group("openai_sdks_responses")).await;
}
#[dbtest::test]
async fn openai_sdks_embeddings(pool: sqlx::PgPool) {
    prove_inventory(pool.clone(), group("openai_sdks_embeddings")).await;
    // The `user` row's label: a Logs session id, on the attempt only.
    let labelled: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM inference_executions WHERE public_model='company/embed' AND client_session_id='alice'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        labelled,
        runners(false).len() as i64,
        "embeddings `user` is the attempt's session id, once per runner"
    );
}
#[dbtest::test]
async fn openai_sdks_models(pool: sqlx::PgPool) {
    prove_inventory(pool, group("openai_sdks_models")).await;
}
#[dbtest::test]
async fn openai_sdks_files(pool: sqlx::PgPool) {
    prove_inventory(pool.clone(), group("openai_sdks_files")).await;
    // The `expires_after` rows' expiries, exactly, from each file's creation
    // (a batch file's default retention is none of them).
    let expiring: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM stored_files WHERE extract(epoch FROM expires_at-created_at) IN (3600,86400,2592000)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        expiring,
        3 * runners(false).len() as i64,
        "every accepted expiry applied"
    );
}
#[dbtest::test]
async fn openai_sdks_batches(pool: sqlx::PgPool) {
    prove_inventory(pool, group("openai_sdks_batches")).await;
}
#[dbtest::test]
async fn anthropic_sdks_messages(pool: sqlx::PgPool) {
    prove_inventory(pool, group("anthropic_sdks_messages")).await;
}
#[dbtest::test]
async fn anthropic_sdks_count_tokens(pool: sqlx::PgPool) {
    prove_inventory(pool, group("anthropic_sdks_count_tokens")).await;
}

/// A price for every seeded route with cache rates (native Anthropic takes a
/// cache hint only on such a price) and an output limit with room for an
/// extended-thinking budget.
async fn anthropic_price(pool: &sqlx::PgPool) {
    let rate = crate::billing::CacheRate::Priced {
        microusd_per_million: 1_000_000,
    };
    let cache = crate::billing::CachePricing {
        read: rate,
        write: rate,
        write_5m: rate,
        write_1h: rate,
    };
    sqlx::query("INSERT INTO deployment_prices(id,deployment_id,input_microusd_per_million,output_microusd_per_million,input_token_limit,output_token_limit,pricing_version,cache_pricing) SELECT gen_random_uuid(),id,1000000,1000000,100000,4096,2,$1 FROM deployments")
        .bind(serde_json::to_value(cache).unwrap())
        .execute(pool)
        .await
        .unwrap();
}

#[path = "claude_code_shape_tests.rs"]
mod claude_code;
