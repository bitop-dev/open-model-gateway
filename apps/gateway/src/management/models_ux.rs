//! Models catalog additions: filtered/sorted platform model list with
//! per-workload counts, route detail with data policy and prices, and a
//! workspace-visible catalog with eligibility. Rates are exact decimal strings
//! derived from integer micro-USD price lines (never floats).
use super::resources::{
    APPLICABLE_TYPE_TOKENS_PER_MINUTE, DIRECT_WORKSPACES, ENABLED_ROUTE, PRICED_ROUTE,
    SERVING_ROUTE, search,
};
use super::*;
use crate::providers::openrouter::DataCollection;

/// Workload of model `m` (protocol sets are single-workload).
pub(super) const WORKLOAD: &str = "CASE WHEN m.supported_protocols && ARRAY['chat_completions','responses','messages']::text[] THEN 'generation' ELSE m.supported_protocols[1] END";
/// Base (untiered) rate per million tokens for `meter` from a price row `dp`.
fn rate(meter: &str, legacy: &str) -> String {
    format!(
        "CASE WHEN dp.pricing_version IN (1,2) THEN dp.{legacy}::numeric ELSE (SELECT min((l->>'microusd_per_batch')::numeric*1000000/(l->>'batch')::numeric) FROM jsonb_array_elements(dp.price_lines) l WHERE l->>'meter'='{meter}' AND l->>'microusd_per_batch' IS NOT NULL AND l->>'min_prompt_tokens' IS NULL) END"
    )
}
/// Cheapest base rate across enabled routes' latest prices for model `m` (null when unknown).
fn min_rate(meter: &str, legacy: &str) -> String {
    format!(
        "(SELECT trim_scale(min({}))::text FROM deployments d JOIN LATERAL (SELECT * FROM deployment_prices x WHERE x.deployment_id=d.id ORDER BY x.created_at DESC,x.id DESC LIMIT 1) dp ON true WHERE d.model_id=m.id AND {ENABLED_ROUTE})",
        rate(meter, legacy)
    )
}
/// Cheapest headline unit-meter price line across matching routes' latest v3 prices for non-token workloads.
/// Prefers default (non-variant) lines over variant-specific lines; compares exact numeric micro-USD per unit.
fn min_unit_price(route_filter: &str) -> String {
    format!(
        "(SELECT jsonb_build_object('meter',l->>'meter','microusd_per_batch',l->>'microusd_per_batch','batch',(l->>'batch')::numeric::bigint) FROM deployments d JOIN LATERAL (SELECT * FROM deployment_prices x WHERE x.deployment_id=d.id ORDER BY x.created_at DESC,x.id DESC LIMIT 1) dp ON true CROSS JOIN LATERAL jsonb_array_elements(COALESCE(dp.price_lines,'[]'::jsonb)) l WHERE d.model_id=m.id AND {route_filter} AND dp.pricing_version=3 AND l->>'meter'=CASE WHEN ({WORKLOAD})='images' THEN 'output_images' WHEN ({WORKLOAD})='audio_transcriptions' THEN 'input_audio_seconds_ms' WHEN ({WORKLOAD})='audio_speech' THEN 'input_characters' WHEN ({WORKLOAD})='rerank' THEN 'search_units' WHEN ({WORKLOAD})='videos' THEN 'output_video_seconds_ms' ELSE NULL END AND l->>'microusd_per_batch' IS NOT NULL AND l->>'min_prompt_tokens' IS NULL AND l->>'batch' IS NOT NULL AND (l->>'batch')::numeric>0 ORDER BY (l->>'variant' IS NOT NULL) ASC,((l->>'microusd_per_batch')::numeric/(l->>'batch')::numeric) ASC,(l->>'batch')::numeric::bigint ASC LIMIT 1)"
    )
}
/// Data policy of a connection (`p`), with `$cfg` the configured OpenRouter setting.
const ROUTE_POLICY: &str = "CASE WHEN p.provider='openrouter' THEN $cfg ELSE 'unknown' END";
fn workload_valid(t: &str) -> bool {
    matches!(
        t,
        "generation"
            | "embeddings"
            | "images"
            | "audio_transcriptions"
            | "audio_speech"
            | "rerank"
            | "systemone"
            | "realtime"
            | "videos"
            | "batches"
    )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ModelListQuery {
    limit: Option<i64>,
    offset: Option<i64>,
    q: Option<String>,
    enabled: Option<bool>,
    provider_connection_id: Option<Uuid>,
    #[serde(rename = "type")]
    workload: Option<String>,
    max_input_price: Option<String>,
    data_policy: Option<String>,
    include_deprecated: Option<bool>,
    sort: Option<String>,
    /// Pickers: leave out models already in this catalog.
    not_in_catalog: Option<Uuid>,
    /// Pickers: leave out models already directly assigned to this workspace.
    not_direct_in: Option<Uuid>,
}
pub(super) async fn platform_models(
    State(s): State<Store>,
    Extension(u): Extension<ManagementPrincipal>,
    Query(p): Query<ModelListQuery>,
) -> ApiResult {
    let mut tx = resources::platform_read_tx(&s, &u).await?;
    let (l, o) = Page {
        limit: p.limit,
        offset: p.offset,
    }
    .bounds()?;
    if p.workload.as_deref().is_some_and(|t| !workload_valid(t))
        || p.data_policy
            .as_deref()
            .is_some_and(|d| !matches!(d, "allow" | "deny" | "unknown"))
    {
        return Err(invalid());
    }
    let max_price = p
        .max_input_price
        .as_deref()
        .map(governance_money)
        .transpose()?;
    let sort = PlatformModelSort::parse(p.sort.as_deref())?;
    let filters = platform_model_filters();
    let include = p.include_deprecated.unwrap_or(true);
    let cfg = DataCollection::configured().as_str();
    let data: Vec<Value> = sqlx::query_scalar(&platform_models_sql(sort))
        .bind(search(p.q.as_deref())?)
        .bind(p.enabled)
        .bind(p.provider_connection_id)
        .bind(max_price)
        .bind(p.data_policy.as_deref())
        .bind(include)
        .bind(cfg)
        .bind(p.workload.as_deref())
        .bind(l)
        .bind(o)
        .bind(p.not_in_catalog)
        .bind(p.not_direct_in)
        .fetch_all(&mut *tx)
        .await?;
    let counts: Value = sqlx::query_scalar(&format!("SELECT coalesce(jsonb_object_agg(w,n),'{{}}'::jsonb) FROM (SELECT {WORKLOAD} w,count(*) n FROM models m WHERE {filters} GROUP BY 1) c"))
        .bind(search(p.q.as_deref())?)
        .bind(p.enabled)
        .bind(p.provider_connection_id)
        .bind(max_price)
        .bind(p.data_policy.as_deref())
        .bind(include)
        .bind(cfg)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    let mut all = serde_json::Map::new();
    for w in [
        "generation",
        "embeddings",
        "images",
        "audio_transcriptions",
        "audio_speech",
        "rerank",
        "systemone",
        "realtime",
        "videos",
        "batches",
    ] {
        all.insert(w.into(), json!(counts[w].as_i64().unwrap_or(0)));
    }
    Ok(Json(json!({"data":data,"counts":all})))
}
/// `sort` values accepted by the platform model list.
#[derive(Clone, Copy)]
pub(super) enum PlatformModelSort {
    Name,
    Newest,
    Price,
}
impl PlatformModelSort {
    fn parse(v: Option<&str>) -> Result<Self, ApiError> {
        match v {
            None | Some("name") => Ok(Self::Name),
            Some("newest") => Ok(Self::Newest),
            Some("price") => Ok(Self::Price),
            Some(_) => Err(invalid()),
        }
    }
}
/// Every platform-model filter except `type` (binds $1..$7); counts per
/// workload use the same predicate.
fn platform_model_filters() -> String {
    let min_input = min_rate("input_tokens", "input_microusd_per_million");
    let policy = ROUTE_POLICY.replace("$cfg", "$7");
    format!(
        "($1::text IS NULL OR strpos(lower(m.public_name),lower($1))>0 OR strpos(lower(m.display_name),lower($1))>0) AND ($2::boolean IS NULL OR m.enabled=$2) AND ($3::uuid IS NULL OR EXISTS(SELECT 1 FROM deployments d WHERE d.model_id=m.id AND d.provider_connection_id=$3)) AND ($4::numeric IS NULL OR ({min_input})::numeric<=$4) AND ($5::text IS NULL OR EXISTS(SELECT 1 FROM deployments d JOIN provider_connections p ON p.id=d.provider_connection_id WHERE d.model_id=m.id AND {ENABLED_ROUTE} AND {policy}=$5)) AND ($6 OR m.enabled)"
    )
}
/// Platform model page. Binds: $1 q, $2 enabled, $3 connection, $4 max input
/// price, $5 data policy, $6 include deprecated, $7 configured OpenRouter
/// policy, $8 type, $9 limit, $10 offset, $11 not in this catalog, $12 not
/// directly assigned to this workspace. The page's ids are chosen first; row
/// JSON (readiness counts, connections, prices) is built only for those rows.
pub(super) fn platform_models_sql(sort: PlatformModelSort) -> String {
    let min_input = min_rate("input_tokens", "input_microusd_per_million");
    let min_unit = min_unit_price(ENABLED_ROUTE);
    let order = match sort {
        PlatformModelSort::Name => "m.public_name,m.id".to_owned(),
        PlatformModelSort::Newest => "m.created_at DESC,m.id".to_owned(),
        PlatformModelSort::Price => format!("({min_input})::numeric NULLS LAST,m.public_name,m.id"),
    };
    let filters = platform_model_filters();
    format!(
        "WITH page AS MATERIALIZED (SELECT m.id,row_number() OVER (ORDER BY {order}) n FROM models m WHERE {filters} AND ($8::text IS NULL OR {WORKLOAD}=$8) AND ($11::uuid IS NULL OR NOT EXISTS(SELECT 1 FROM catalog_models cm WHERE cm.catalog_id=$11 AND cm.model_id=m.id)) AND ($12::uuid IS NULL OR NOT EXISTS(SELECT 1 FROM workspace_model_grants g WHERE g.workspace_id=$12 AND g.model_id=m.id AND g.source='direct')) ORDER BY n LIMIT $9 OFFSET $10) SELECT {} || jsonb_build_object('workload',{WORKLOAD},'min_input_microusd_per_million',({min_input}),'min_unit_price',({min_unit}),'created_at',m.created_at) FROM page JOIN models m ON m.id=page.id ORDER BY page.n",
        model_json()
    )
}
fn governance_money(v: &str) -> Result<i64, ApiError> {
    if v.is_empty() || v.len() > 19 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    v.parse().map_err(|_| invalid())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeploymentQuery {
    limit: Option<i64>,
    offset: Option<i64>,
    q: Option<String>,
    enabled: Option<bool>,
    model_id: Option<Uuid>,
    provider_connection_id: Option<Uuid>,
}

pub(super) async fn deployments(
    State(s): State<Store>,
    Extension(u): Extension<ManagementPrincipal>,
    Query(p): Query<DeploymentQuery>,
) -> ApiResult {
    let mut tx = resources::platform_read_tx(&s, &u).await?;
    let (l, o) = Page {
        limit: p.limit,
        offset: p.offset,
    }
    .bounds()?;
    // Include each deployment's latest price, connection metadata, routing and
    // health in one query so Models/Pricing tables avoid per-route waterfalls.
    let sql = format!(
        "SELECT jsonb_build_object(\
            'id',d.id,\
            'model_id',d.model_id,\
            'model_public_name',m.public_name,\
            'provider_connection_id',d.provider_connection_id,\
            'provider_name',p.name,\
            'provider',p.provider,\
            'upstream_model',d.upstream_model,\
            'enabled',d.enabled,\
            'image_input',d.image_input,\
            'document_input',d.document_input,\
            'video',{VIDEO},\
            'connection_enabled',p.enabled,\
            'region',p.region,\
            'protocols',m.supported_protocols,\
            'workload',{WORKLOAD},\
            'residency',r.residency,\
            'routing',jsonb_build_object('priority',coalesce(r.priority,0),'weight',coalesce(r.weight,1),'residency',r.residency,'failure_threshold',coalesce(r.failure_threshold,3),'cooldown_seconds',coalesce(r.cooldown_seconds,30)),\
            'health',{HEALTH}\
        ),p.provider,lp.price \
        FROM deployments d \
        JOIN models m ON m.id=d.model_id \
        JOIN provider_connections p ON p.id=d.provider_connection_id \
        LEFT JOIN deployment_routing r ON r.deployment_id=d.id \
        LEFT JOIN deployment_health h ON h.deployment_id=d.id \
        LEFT JOIN LATERAL (\
            SELECT jsonb_build_object(\
                'id',dp.id,\
                'pricing_version',dp.pricing_version,\
                'created_at',dp.created_at,\
                'input_microusd_per_million',dp.input_microusd_per_million::text,\
                'output_microusd_per_million',dp.output_microusd_per_million::text,\
                'cache_pricing',dp.cache_pricing,\
                'price_lines',dp.price_lines,\
                'max_units',dp.max_units,\
                'batch_price_lines',dp.batch_price_lines,\
                'input_token_limit',dp.input_token_limit,\
                'output_token_limit',dp.output_token_limit\
            ) AS price \
            FROM deployment_prices dp \
            WHERE dp.deployment_id=d.id \
            ORDER BY dp.created_at DESC,dp.id DESC \
            LIMIT 1\
        ) lp ON true \
        WHERE ($3::text IS NULL OR strpos(lower(d.upstream_model),lower($3))>0) \
          AND ($4::boolean IS NULL OR d.enabled=$4) \
          AND ($5::uuid IS NULL OR d.model_id=$5) \
          AND ($6::uuid IS NULL OR d.provider_connection_id=$6) \
        ORDER BY d.created_at,d.id LIMIT $1 OFFSET $2",
        VIDEO = super::deployment_video::VIDEO_JSON,
        HEALTH = crate::routing::HEALTH_VIEW_SQL.as_str(),
    );
    let rows: Vec<(Value, String, Option<Value>)> = sqlx::query_as(&sql)
        .bind(l)
        .bind(o)
        .bind(search(p.q.as_deref())?)
        .bind(p.enabled)
        .bind(p.model_id)
        .bind(p.provider_connection_id)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    let data: Vec<Value> = rows
        .into_iter()
        .map(|(mut v, provider, price)| {
            enrich_deployment(&mut v, &provider, price);
            v
        })
        .collect();
    Ok(Json(json!({"data":data})))
}

pub(super) fn enrich_deployment(v: &mut Value, provider: &str, mut price: Option<Value>) {
    if let Some(p) = price.as_mut() {
        governance::prices::add_display(p);
    }
    // Configuration-derived facts only (no upstream capability probing).
    let mut features = Vec::new();
    if let Some(p) = &price {
        let lines = p["price_lines"].as_array().cloned().unwrap_or_default();
        if lines.iter().any(|l| {
            l["meter"]
                .as_str()
                .is_some_and(|m| m.starts_with("cache_") && l["microusd_per_batch"].is_string())
        }) || p["cache_pricing"]["read"]["status"] == "priced"
        {
            features.push("cache_pricing");
        }
        if lines.iter().any(|l| l.get("min_prompt_tokens").is_some()) {
            features.push("prompt_size_tiers");
        }
    }
    if provider == "openrouter"
        && v["upstream_model"]
            .as_str()
            .is_some_and(|m| m.ends_with(":free"))
    {
        features.push("openrouter_free_variant");
    }
    v["data_policy"] = super::requests::data_policy(provider);
    v["price"] = price.unwrap_or(Value::Null);
    v["features"] = json!(features);
}

pub(super) async fn deployment_detail(
    State(s): State<Store>,
    Extension(u): Extension<ManagementPrincipal>,
    Path(id): Path<Uuid>,
) -> ApiResult {
    let mut tx = resources::platform_read_tx(&s, &u).await?;
    let (mut v, provider): (Value, String) = sqlx::query_as(&format!("SELECT jsonb_build_object('id',d.id,'model_id',d.model_id,'model_public_name',m.public_name,'provider_connection_id',d.provider_connection_id,'provider_name',p.name,'provider',p.provider,'upstream_model',d.upstream_model,'enabled',d.enabled,'image_input',d.image_input,'document_input',d.document_input,'video',{VIDEO},'connection_enabled',p.enabled,'region',p.region,'protocols',m.supported_protocols,'workload',{WORKLOAD},'residency',(SELECT r.residency FROM deployment_routing r WHERE r.deployment_id=d.id)),p.provider FROM deployments d JOIN models m ON m.id=d.model_id JOIN provider_connections p ON p.id=d.provider_connection_id WHERE d.id=$1", VIDEO = super::deployment_video::VIDEO_JSON)).bind(id).fetch_optional(&mut *tx).await?.ok_or_else(missing)?;
    let price: Option<Value> = sqlx::query_scalar("SELECT jsonb_build_object('id',id,'pricing_version',pricing_version,'created_at',created_at,'input_microusd_per_million',input_microusd_per_million::text,'output_microusd_per_million',output_microusd_per_million::text,'cache_pricing',cache_pricing,'price_lines',price_lines,'max_units',max_units,'batch_price_lines',batch_price_lines,'input_token_limit',input_token_limit,'output_token_limit',output_token_limit) FROM deployment_prices WHERE deployment_id=$1 ORDER BY created_at DESC,id DESC LIMIT 1").bind(id).fetch_optional(&mut *tx).await?;
    tx.commit().await?;
    enrich_deployment(&mut v, &provider, price);
    Ok(Json(v))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CatalogQuery {
    limit: Option<i64>,
    offset: Option<i64>,
    q: Option<String>,
    #[serde(rename = "type")]
    workload: Option<String>,
    sort: Option<String>,
}
/// Workspace-visible catalog: enabled models eligible for (or assigned to) the workspace.
pub(super) async fn workspace_catalog(
    State(s): State<Store>,
    Extension(u): Extension<ManagementPrincipal>,
    Path(ws): Path<Uuid>,
    Query(p): Query<CatalogQuery>,
) -> ApiResult {
    let (mut tx, a) = resources::workspace_snapshot_tx(&s, &u, ws).await?;
    a.metadata_read()?;
    let (l, o) = Page {
        limit: p.limit,
        offset: p.offset,
    }
    .bounds()?;
    if p.workload.as_deref().is_some_and(|t| !workload_valid(t)) {
        return Err(invalid());
    }
    let sort = PlatformModelSort::parse(p.sort.as_deref())?;
    let data: Vec<Value> = sqlx::query_scalar(&workspace_catalog_sql(sort))
        .bind(ws)
        .bind(search(p.q.as_deref())?)
        .bind(p.workload.as_deref())
        .bind(l)
        .bind(o)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(json!({"data":data})))
}
/// Workspace catalog page. Binds: $1 workspace, $2 q, $3 type, $4 limit, $5 offset.
/// The page's ids are chosen first; row JSON is built only for those rows.
pub(super) fn workspace_catalog_sql(sort: PlatformModelSort) -> String {
    let min_input = min_rate("input_tokens", "input_microusd_per_million");
    let order = match sort {
        PlatformModelSort::Name => "m.public_name,m.id".to_owned(),
        PlatformModelSort::Newest => "m.created_at DESC,m.id".to_owned(),
        PlatformModelSort::Price => format!("({min_input})::numeric NULLS LAST,m.public_name,m.id"),
    };
    let eligible = "EXISTS(SELECT 1 FROM catalog_models cm WHERE cm.model_id=m.id AND ((EXISTS(SELECT 1 FROM workspace_catalog_overrides h WHERE h.workspace_id=w.id) AND EXISTS(SELECT 1 FROM workspace_catalog_override_items i WHERE i.workspace_id=w.id AND i.catalog_id=cm.catalog_id)) OR (NOT EXISTS(SELECT 1 FROM workspace_catalog_overrides h WHERE h.workspace_id=w.id) AND EXISTS(SELECT 1 FROM workspace_type_catalogs t WHERE t.kind=w.kind AND t.catalog_id=cm.catalog_id))))";
    // Routes that can serve: enabled, and on a connection profile that serves
    // one of the model's protocols (members see Not serving otherwise).
    let serving = &*resources::SERVING_ROUTE;
    let min_unit = min_unit_price(serving);
    format!(
        "WITH page AS MATERIALIZED (SELECT m.id,row_number() OVER (ORDER BY {order}) n FROM models m CROSS JOIN workspaces w WHERE w.id=$1 AND m.enabled AND ({eligible} OR workspace_model_allowed(w.id,m.id)) AND ($2::text IS NULL OR strpos(lower(m.public_name),lower($2))>0 OR strpos(lower(m.display_name),lower($2))>0) AND ($3::text IS NULL OR {WORKLOAD}=$3) ORDER BY n LIMIT $4 OFFSET $5) SELECT jsonb_build_object('model_id',m.id,'public_name',m.public_name,'display_name',m.display_name,'description',m.description,'protocols',m.supported_protocols,'workload',{WORKLOAD},'eligibility',CASE WHEN workspace_model_allowed(w.id,m.id) AND EXISTS(SELECT 1 FROM workspace_model_grants g WHERE g.workspace_id=w.id AND g.model_id=m.id AND g.source='direct') THEN 'direct' WHEN workspace_model_allowed(w.id,m.id) THEN 'selected' ELSE 'available_from_catalog' END,'reason',CASE WHEN workspace_model_allowed(w.id,m.id) AND EXISTS(SELECT 1 FROM workspace_model_grants g WHERE g.workspace_id=w.id AND g.model_id=m.id AND g.source='direct') THEN 'Assigned to this workspace by a Platform Admin' WHEN workspace_model_allowed(w.id,m.id) THEN 'Added to this workspace from an available catalog' ELSE 'In a catalog available to this workspace; not added yet' END,'min_input_microusd_per_million',{},'min_output_microusd_per_million',{},'min_unit_price',{},'routes',(SELECT count(*) FROM deployments d WHERE d.model_id=m.id AND {serving}),'priced_routes',(SELECT count(*) FROM deployments d WHERE d.model_id=m.id AND {serving} AND {PRICED_ROUTE}),'created_at',m.created_at) FROM page JOIN models m ON m.id=page.id CROSS JOIN workspaces w WHERE w.id=$1 ORDER BY page.n",
        min_input,
        min_rate("output_tokens", "output_microusd_per_million"),
        min_unit
    )
}

/// An enabled route of an images model that can serve image edits
/// (`providers::openai::images::edits::supports`: an `openai` connection and
/// a `gpt-image-*` upstream model) whose latest price does not rate image
/// input tokens, so it refuses edits (`image_edit_not_priced`) while still
/// generating. Informational: it does not make the route not serving. Needs
/// `p`, the route's connection.
const IMAGE_EDIT_NOT_PRICED: &str = "('images'=ANY(m.supported_protocols) AND p.provider='openai' AND d.upstream_model LIKE 'gpt-image-%' AND NOT coalesce((SELECT ip.pricing_version=3 AND ip.input_token_limit>=1 AND EXISTS(SELECT 1 FROM jsonb_array_elements(ip.price_lines) l WHERE l->>'meter'='input_image_tokens' AND l ? 'microusd_per_batch') FROM deployment_prices ip WHERE ip.deployment_id=d.id ORDER BY ip.created_at DESC,ip.id DESC LIMIT 1),false))";
/// The latest price version's worst-case per-attempt token reservation.
const ROUTE_TOKEN_CEILING: &str = "(SELECT dp.input_token_limit+dp.output_token_limit FROM deployment_prices dp WHERE dp.deployment_id=d.id ORDER BY dp.created_at DESC,dp.id DESC LIMIT 1)";
/// Model metadata plus aggregate readiness counts. Connection labels never include credential references.
/// `serving_routes` are enabled routes that serve the model ([`SERVING_ROUTE`]);
/// `unsupported_*` the enabled ones whose profile cannot, `video_routes_not_set_up` the rest;
/// `image_edit_routes_not_priced` counts serving routes that refuse edits.
pub(super) fn model_json() -> String {
    let (serving, capable) = (
        &*SERVING_ROUTE,
        crate::providers::capabilities::route_serves_sql(),
    );
    let not_set_up = super::deployment_video::NOT_SET_UP;
    format!(
        "jsonb_build_object('id',m.id,'public_name',m.public_name,'display_name',m.display_name,'description',m.description,'supported_protocols',m.supported_protocols,'enabled',m.enabled,'created_at',m.created_at,'readiness',jsonb_build_object('routes',(SELECT count(*) FROM deployments d WHERE d.model_id=m.id),'enabled_routes',(SELECT count(*) FROM deployments d WHERE d.model_id=m.id AND {ENABLED_ROUTE}),'priced_enabled_routes',(SELECT count(*) FROM deployments d WHERE d.model_id=m.id AND {ENABLED_ROUTE} AND {PRICED_ROUTE}),'serving_routes',(SELECT count(*) FROM deployments d WHERE d.model_id=m.id AND {serving}),'unsupported_routes',(SELECT count(*) FROM deployments d WHERE d.model_id=m.id AND {ENABLED_ROUTE} AND NOT {capable}),'unsupported_profiles',(SELECT coalesce(jsonb_agg(DISTINCT p.provider ORDER BY p.provider),'[]'::jsonb) FROM deployments d JOIN provider_connections p ON p.id=d.provider_connection_id WHERE d.model_id=m.id AND {ENABLED_ROUTE} AND NOT {capable}),'video_routes_not_set_up',(SELECT count(*) FROM deployments d WHERE d.model_id=m.id AND {ENABLED_ROUTE} AND {capable} AND {not_set_up}),'image_edit_routes_not_priced',(SELECT count(*) FROM deployments d JOIN provider_connections p ON p.id=d.provider_connection_id WHERE d.model_id=m.id AND {ENABLED_ROUTE} AND {capable} AND {IMAGE_EDIT_NOT_PRICED}),'type_tokens_per_minute',{APPLICABLE_TYPE_TOKENS_PER_MINUTE},'routes_over_token_limit',(SELECT count(*) FROM deployments d WHERE d.model_id=m.id AND {ENABLED_ROUTE} AND {ROUTE_TOKEN_CEILING}>{APPLICABLE_TYPE_TOKENS_PER_MINUTE}),'openrouter_free_routes',(SELECT count(*) FROM deployments d JOIN provider_connections p ON p.id=d.provider_connection_id WHERE d.model_id=m.id AND {ENABLED_ROUTE} AND p.provider='openrouter' AND d.upstream_model LIKE '%:free'),'catalogs',(SELECT count(*) FROM catalog_models cm WHERE cm.model_id=m.id),'direct_workspaces',{DIRECT_WORKSPACES},'connections',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',c.id,'name',c.name) ORDER BY c.name,c.id),'[]'::jsonb) FROM (SELECT p.id,p.name FROM provider_connections p WHERE EXISTS(SELECT 1 FROM deployments d WHERE d.model_id=m.id AND d.provider_connection_id=p.id) ORDER BY p.name,p.id LIMIT 20) c)))"
    )
}
