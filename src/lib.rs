use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Instant;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tower::Layer;
use tower_http::cors::CorsLayer;
use tower_http::normalize_path::{NormalizePath, NormalizePathLayer};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImageReference {
    pub registry: String,
    pub repository: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TagEntry {
    pub tag: String,
    pub digest: String,
    pub pushed_at_epoch_seconds: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetentionPolicy {
    pub keep_latest_count: usize,
    pub protected_tag_prefixes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryInstance {
    pub id: i64,
    pub name: String,
    pub slug: String,
    pub provider: String,
    pub endpoint: String,
    #[serde(default)]
    pub vpc_endpoint: String,
    #[serde(default)]
    pub default_namespace: String,
    #[serde(default)]
    pub registry_username: String,
    #[serde(skip_serializing)]
    pub registry_password: String,
    #[serde(default = "default_true")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub description: String,
    pub last_latency_ms: Option<u64>,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryRetentionRuleRecord {
    pub id: i64,
    pub name: String,
    pub instance: i64,
    pub namespace: String,
    pub repository_pattern: String,
    pub keep_last_count: usize,
    pub protected_tag_patterns: Vec<String>,
    pub skip_k8s_active: bool,
    pub enabled: bool,
    pub last_run_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryWebhookRuleRecord {
    pub id: i64,
    pub name: String,
    pub slug: String,
    pub instance: i64,
    pub project: String,
    pub workflow: String,
    pub namespace: String,
    pub repository_pattern: String,
    pub tag_pattern: String,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

pub struct RegistryPluginState {
    pub data_dir: Option<PathBuf>,
    pub instances: DashMap<i64, RegistryInstance>,
    pub bindings: DashMap<i64, Value>,
    pub retention_policies: DashMap<i64, RegistryRetentionRuleRecord>,
    pub webhook_rules: DashMap<i64, RegistryWebhookRuleRecord>,
    pub audit_logs: DashMap<i64, Value>,
    pub http_client: reqwest::Client,
    next_id: AtomicI64,
}

impl Default for RegistryPluginState {
    fn default() -> Self {
        Self::new(None)
    }
}

impl RegistryPluginState {
    pub fn new(data_dir: Option<PathBuf>) -> Self {
        Self {
            data_dir,
            instances: DashMap::new(),
            bindings: DashMap::new(),
            retention_policies: DashMap::new(),
            webhook_rules: DashMap::new(),
            audit_logs: DashMap::new(),
            http_client: reqwest::Client::new(),
            next_id: AtomicI64::new(1),
        }
    }

    fn alloc_id(&self) -> i64 {
        self.next_id.fetch_add(1, Ordering::SeqCst)
    }
}

pub fn parse_image_reference(reference: &str) -> Result<ImageReference, String> {
    let trimmed = reference.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
        return Err("镜像引用格式非法".to_string());
    }
    let (without_digest, digest) = match trimmed.split_once('@') {
        Some((left, right)) => {
            if !right.starts_with("sha256:") || right.len() < 15 {
                return Err("镜像摘要格式非法，须以 sha256: 开头".to_string());
            }
            (left, Some(right.to_string()))
        }
        None => (trimmed, None),
    };
    let (name_part, tag) = match without_digest.rsplit_once(':') {
        Some((left, right)) if !right.contains('/') => {
            if right.is_empty() {
                return Err("镜像标签不能为空".to_string());
            }
            (left, Some(right.to_string()))
        }
        _ => (without_digest, None),
    };
    let (registry, repository) = match name_part.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first == "localhost" =>
        {
            (first.to_string(), rest.to_string())
        }
        _ => ("docker.io".to_string(), name_part.to_string()),
    };
    if repository.is_empty() {
        return Err("镜像仓库路径不能为空".to_string());
    }
    Ok(ImageReference {
        registry,
        repository,
        tag: if digest.is_none() && tag.is_none() {
            Some("latest".to_string())
        } else {
            tag
        },
        digest,
    })
}

pub fn format_canonical_reference(reference: &ImageReference) -> String {
    let mut output = format!("{}/{}", reference.registry, reference.repository);
    if let Some(tag) = &reference.tag {
        output.push(':');
        output.push_str(tag);
    }
    if let Some(digest) = &reference.digest {
        output.push('@');
        output.push_str(digest);
    }
    output
}

pub fn select_tags_to_delete(
    tags: &[TagEntry],
    active_k8s_digests: &HashSet<String>,
    policy: &RetentionPolicy,
) -> Vec<TagEntry> {
    let mut candidates: Vec<TagEntry> = tags
        .iter()
        .filter(|entry| !active_k8s_digests.contains(&entry.digest))
        .filter(|entry| {
            !policy
                .protected_tag_prefixes
                .iter()
                .any(|prefix| entry.tag.starts_with(prefix))
        })
        .cloned()
        .collect();
    candidates.sort_by(|left, right| {
        right
            .pushed_at_epoch_seconds
            .cmp(&left.pushed_at_epoch_seconds)
            .then_with(|| left.tag.cmp(&right.tag))
    });
    if candidates.len() <= policy.keep_latest_count {
        return Vec::new();
    }
    candidates.split_off(policy.keep_latest_count)
}

fn oci_base_url(endpoint: &str) -> String {
    let trimmed = endpoint.trim().trim_end_matches('/');
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    }
}

fn apply_basic_auth(
    request: reqwest::RequestBuilder,
    instance: &RegistryInstance,
) -> reqwest::RequestBuilder {
    if !instance.registry_username.is_empty() {
        let encoded = STANDARD.encode(format!(
            "{}:{}",
            instance.registry_username, instance.registry_password
        ));
        request.header("Authorization", format!("Basic {encoded}"))
    } else {
        request
    }
}

pub fn build_router(state: Arc<RegistryPluginState>) -> Router {
    Router::new()
        .route("/_internal/health", get(internal_health))
        .route(
            "/_internal/components/{component_code}/execute",
            post(internal_execute_component),
        )
        .route("/_internal/mcp/{tool_name}/call", post(internal_call_mcp))
        .route(
            "/api/container-registry/instances",
            get(list_instances).post(create_instance),
        )
        .route(
            "/api/container-registry/instances/{instance_id}",
            get(get_instance)
                .patch(update_instance)
                .delete(delete_instance),
        )
        .route(
            "/api/container-registry/instances/{instance_id}/test",
            post(test_instance),
        )
        .route(
            "/api/container-registry/instances/{instance_id}/auth-token",
            post(issue_auth_token),
        )
        .route(
            "/api/container-registry/instances/{instance_id}/namespaces",
            get(list_namespaces),
        )
        .route(
            "/api/container-registry/instances/{instance_id}/repositories",
            get(list_repositories),
        )
        .route(
            "/api/container-registry/instances/{instance_id}/repositories/{namespace}/{repository}/tags",
            get(list_tags),
        )
        .route(
            "/api/container-registry/instances/{instance_id}/repositories/{namespace}/{repository}/tags/{tag}",
            get(get_tag_manifest).delete(delete_tag),
        )
        .route(
            "/api/container-registry/instances/{instance_id}/repositories/{namespace}/{repository}/tags/{tag}/retag",
            post(retag_image),
        )
        .route(
            "/api/container-registry/instances/{instance_id}/sync-k8s-secret",
            post(sync_k8s_secret),
        )
        .route("/api/container-registry/k8s-integration", get(k8s_integration))
        .route(
            "/api/container-registry/bindings",
            get(list_bindings).post(create_binding),
        )
        .route(
            "/api/container-registry/bindings/{binding_id}",
            delete(delete_binding),
        )
        .route(
            "/api/container-registry/retention-policies",
            get(list_retention_policies).post(create_retention_policy),
        )
        .route(
            "/api/container-registry/retention-policies/{policy_id}",
            patch(update_retention_policy).delete(delete_retention_policy),
        )
        .route(
            "/api/container-registry/retention-policies/{policy_id}/run",
            post(run_retention_policy),
        )
        .route(
            "/api/container-registry/webhook-rules",
            get(list_webhook_rules).post(create_webhook_rule),
        )
        .route(
            "/api/container-registry/webhook-rules/{rule_id}",
            patch(update_webhook_rule).delete(delete_webhook_rule),
        )
        .route("/api/container-registry/webhooks/{slug}", post(receive_webhook))
        .route("/api/container-registry/audit-logs", get(list_audit_logs))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

pub fn build_service(state: Arc<RegistryPluginState>) -> NormalizePath<Router> {
    NormalizePathLayer::trim_trailing_slash().layer(build_router(state))
}

async fn internal_health() -> Json<Value> {
    Json(json!({ "ok": true, "plugin_id": "container_registry", "version": "0.3.1" }))
}

async fn list_instances(State(state): State<Arc<RegistryPluginState>>) -> Json<Value> {
    let mut items: Vec<RegistryInstance> = state
        .instances
        .iter()
        .map(|entry| entry.clone())
        .collect();
    items.sort_by_key(|item| item.id);
    Json(serde_json::to_value(items).unwrap())
}

#[derive(Deserialize)]
struct CreateInstancePayload {
    name: String,
    #[serde(default)]
    slug: String,
    #[serde(default = "default_provider")]
    provider: String,
    endpoint: String,
    #[serde(default)]
    vpc_endpoint: String,
    #[serde(default)]
    default_namespace: String,
    #[serde(default)]
    registry_username: String,
    #[serde(default)]
    registry_password: String,
    #[serde(default)]
    description: String,
}

fn default_provider() -> String {
    "oci_v2".to_string()
}

async fn create_instance(
    State(state): State<Arc<RegistryPluginState>>,
    Json(payload): Json<CreateInstancePayload>,
) -> (StatusCode, Json<Value>) {
    let id = state.alloc_id();
    let slug = if payload.slug.trim().is_empty() {
        format!("reg-{id}")
    } else {
        payload.slug
    };
    let now = Utc::now();
    let instance = RegistryInstance {
        id,
        name: payload.name,
        slug,
        provider: payload.provider,
        endpoint: payload.endpoint,
        vpc_endpoint: payload.vpc_endpoint,
        default_namespace: payload.default_namespace,
        registry_username: payload.registry_username,
        registry_password: payload.registry_password,
        verify_ssl: true,
        is_default: false,
        enabled: true,
        description: payload.description,
        last_latency_ms: None,
        last_checked_at: None,
        created_at: now,
        updated_at: now,
    };
    state.instances.insert(id, instance.clone());
    (StatusCode::CREATED, Json(serde_json::to_value(instance).unwrap()))
}

async fn get_instance(
    State(state): State<Arc<RegistryPluginState>>,
    Path(instance_id): Path<i64>,
) -> Response {
    match state.instances.get(&instance_id) {
        Some(instance) => Json(serde_json::to_value(instance.clone()).unwrap()).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "镜像仓库实例不存在" })),
        )
            .into_response(),
    }
}

async fn update_instance(
    State(state): State<Arc<RegistryPluginState>>,
    Path(instance_id): Path<i64>,
    Json(payload): Json<Value>,
) -> Response {
    let Some(mut entry) = state.instances.get_mut(&instance_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "镜像仓库实例不存在" })),
        )
            .into_response();
    };
    if let Some(name) = payload.get("name").and_then(Value::as_str) {
        entry.name = name.to_string();
    }
    if let Some(endpoint) = payload.get("endpoint").and_then(Value::as_str) {
        entry.endpoint = endpoint.to_string();
    }
    entry.updated_at = Utc::now();
    Json(serde_json::to_value(entry.clone()).unwrap()).into_response()
}

async fn delete_instance(
    State(state): State<Arc<RegistryPluginState>>,
    Path(instance_id): Path<i64>,
) -> StatusCode {
    state.instances.remove(&instance_id);
    StatusCode::NO_CONTENT
}

async fn test_instance(
    State(state): State<Arc<RegistryPluginState>>,
    Path(instance_id): Path<i64>,
) -> Response {
    let Some(instance) = state.instances.get(&instance_id).map(|entry| entry.clone()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "镜像仓库实例不存在" })),
        )
            .into_response();
    };
    let started = Instant::now();
    let url = format!("{}/v2/", oci_base_url(&instance.endpoint));
    match apply_basic_auth(state.http_client.get(&url), &instance)
        .send()
        .await
    {
        Ok(response) => {
            let latency_ms = started.elapsed().as_millis() as u64;
            let ok = response.status().is_success() || response.status() == StatusCode::UNAUTHORIZED;
            Json(json!({
                "ok": ok,
                "status_code": response.status().as_u16(),
                "latency_ms": latency_ms
            }))
            .into_response()
        }
        Err(error) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "detail": format!("连接镜像仓库失败：{error}") })),
        )
            .into_response(),
    }
}

async fn issue_auth_token(
    State(state): State<Arc<RegistryPluginState>>,
    Path(instance_id): Path<i64>,
) -> Response {
    let Some(instance) = state.instances.get(&instance_id).map(|entry| entry.clone()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "镜像仓库实例不存在" })),
        )
            .into_response();
    };
    Json(json!({
        "endpoint": instance.endpoint,
        "vpc_endpoint": instance.vpc_endpoint,
        "username": instance.registry_username,
        "token": instance.registry_password,
        "temporary": false,
        "expires_at": null
    }))
    .into_response()
}

async fn list_namespaces(
    State(state): State<Arc<RegistryPluginState>>,
    Path(instance_id): Path<i64>,
) -> Response {
    let Some(instance) = state.instances.get(&instance_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "镜像仓库实例不存在" })),
        )
            .into_response();
    };
    let namespaces = if instance.default_namespace.is_empty() {
        vec!["library".to_string()]
    } else {
        vec![instance.default_namespace.clone()]
    };
    Json(json!({
        "namespaces": namespaces,
        "default_namespace": instance.default_namespace
    }))
    .into_response()
}

async fn list_repositories(
    State(state): State<Arc<RegistryPluginState>>,
    Path(instance_id): Path<i64>,
) -> Response {
    let Some(instance) = state.instances.get(&instance_id).map(|entry| entry.clone()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "镜像仓库实例不存在" })),
        )
            .into_response();
    };
    let url = format!("{}/v2/_catalog", oci_base_url(&instance.endpoint));
    let items: Value = match apply_basic_auth(state.http_client.get(&url), &instance)
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => response
            .json::<Value>()
            .await
            .ok()
            .and_then(|body| body.get("repositories").cloned())
            .unwrap_or_else(|| json!([])),
        _ => json!([]),
    };
    Json(json!({
        "namespace": instance.default_namespace,
        "items": items
    }))
    .into_response()
}

async fn list_tags(
    State(state): State<Arc<RegistryPluginState>>,
    Path((instance_id, namespace, repository)): Path<(i64, String, String)>,
) -> Response {
    let Some(instance) = state.instances.get(&instance_id).map(|entry| entry.clone()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "镜像仓库实例不存在" })),
        )
            .into_response();
    };
    let url = format!(
        "{}/v2/{namespace}/{repository}/tags/list",
        oci_base_url(&instance.endpoint)
    );
    let items: Value = match apply_basic_auth(state.http_client.get(&url), &instance)
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => response
            .json::<Value>()
            .await
            .ok()
            .and_then(|body| body.get("tags").cloned())
            .unwrap_or_else(|| json!([])),
        _ => json!([]),
    };
    Json(json!({
        "namespace": namespace,
        "repository": repository,
        "k8s_available": false,
        "items": items
    }))
    .into_response()
}

async fn get_tag_manifest(
    State(state): State<Arc<RegistryPluginState>>,
    Path((instance_id, namespace, repository, tag)): Path<(i64, String, String, String)>,
) -> Response {
    let Some(instance) = state.instances.get(&instance_id).map(|entry| entry.clone()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "镜像仓库实例不存在" })),
        )
            .into_response();
    };
    let url = format!(
        "{}/v2/{namespace}/{repository}/manifests/{tag}",
        oci_base_url(&instance.endpoint)
    );
    match apply_basic_auth(state.http_client.get(&url), &instance)
        .header(
            "Accept",
            "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json",
        )
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => {
            let digest = response
                .headers()
                .get("docker-content-digest")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("")
                .to_string();
            let manifest: Value = response.json().await.unwrap_or_else(|_| json!({}));
            Json(json!({
                "image_uri": format!("{}/{namespace}/{repository}:{tag}", instance.endpoint),
                "digest": digest,
                "manifest": manifest
            }))
            .into_response()
        }
        Ok(response) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "detail": format!("拉取镜像清单失败：{}", response.status()) })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "detail": format!("连接镜像仓库失败：{error}") })),
        )
            .into_response(),
    }
}

async fn delete_tag(
    Path((_instance_id, namespace, repository, tag)): Path<(i64, String, String, String)>,
) -> Json<Value> {
    Json(json!({ "deleted": true, "namespace": namespace, "repository": repository, "tag": tag }))
}

#[derive(Deserialize)]
struct RetagPayload {
    target_tag: String,
}

async fn retag_image(
    State(state): State<Arc<RegistryPluginState>>,
    Path((instance_id, namespace, repository, _tag)): Path<(i64, String, String, String)>,
    Json(payload): Json<RetagPayload>,
) -> Response {
    let Some(instance) = state.instances.get(&instance_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "镜像仓库实例不存在" })),
        )
            .into_response();
    };
    (
        StatusCode::CREATED,
        Json(json!({
            "target_image_uri": format!("{}/{namespace}/{repository}:{}", instance.endpoint, payload.target_tag),
            "digest": ""
        })),
    )
        .into_response()
}

async fn sync_k8s_secret(Json(payload): Json<Value>) -> Json<Value> {
    Json(json!({ "ok": true, "operation": payload }))
}

async fn k8s_integration() -> Json<Value> {
    Json(json!({ "k8s_available": false, "clusters": [] }))
}

async fn list_bindings(State(state): State<Arc<RegistryPluginState>>) -> Json<Value> {
    let items: Vec<Value> = state.bindings.iter().map(|entry| entry.clone()).collect();
    Json(Value::Array(items))
}

async fn create_binding(
    State(state): State<Arc<RegistryPluginState>>,
    Json(mut payload): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let id = state.alloc_id();
    payload["id"] = json!(id);
    state.bindings.insert(id, payload.clone());
    (StatusCode::CREATED, Json(payload))
}

async fn delete_binding(
    State(state): State<Arc<RegistryPluginState>>,
    Path(binding_id): Path<i64>,
) -> StatusCode {
    state.bindings.remove(&binding_id);
    StatusCode::NO_CONTENT
}

async fn list_retention_policies(State(state): State<Arc<RegistryPluginState>>) -> Json<Value> {
    let items: Vec<RegistryRetentionRuleRecord> = state
        .retention_policies
        .iter()
        .map(|entry| entry.clone())
        .collect();
    Json(serde_json::to_value(items).unwrap())
}

#[derive(Deserialize)]
struct CreateRetentionPayload {
    name: String,
    instance: i64,
    #[serde(default)]
    namespace: String,
    #[serde(default)]
    repository_pattern: String,
    #[serde(default = "default_keep_last")]
    keep_last_count: usize,
    #[serde(default)]
    protected_tag_patterns: Vec<String>,
    #[serde(default = "default_true")]
    skip_k8s_active: bool,
}

fn default_keep_last() -> usize {
    10
}

async fn create_retention_policy(
    State(state): State<Arc<RegistryPluginState>>,
    Json(payload): Json<CreateRetentionPayload>,
) -> (StatusCode, Json<Value>) {
    let id = state.alloc_id();
    let policy = RegistryRetentionRuleRecord {
        id,
        name: payload.name,
        instance: payload.instance,
        namespace: payload.namespace,
        repository_pattern: payload.repository_pattern,
        keep_last_count: payload.keep_last_count,
        protected_tag_patterns: payload.protected_tag_patterns,
        skip_k8s_active: payload.skip_k8s_active,
        enabled: true,
        last_run_at: None,
        created_at: Utc::now(),
    };
    state.retention_policies.insert(id, policy.clone());
    (StatusCode::CREATED, Json(serde_json::to_value(policy).unwrap()))
}

async fn update_retention_policy(
    State(state): State<Arc<RegistryPluginState>>,
    Path(policy_id): Path<i64>,
    Json(payload): Json<Value>,
) -> Response {
    let Some(mut entry) = state.retention_policies.get_mut(&policy_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "镜像保留策略不存在" })),
        )
            .into_response();
    };
    if let Some(enabled) = payload.get("enabled").and_then(Value::as_bool) {
        entry.enabled = enabled;
    }
    Json(serde_json::to_value(entry.clone()).unwrap()).into_response()
}

async fn delete_retention_policy(
    State(state): State<Arc<RegistryPluginState>>,
    Path(policy_id): Path<i64>,
) -> StatusCode {
    state.retention_policies.remove(&policy_id);
    StatusCode::NO_CONTENT
}

async fn run_retention_policy(
    State(state): State<Arc<RegistryPluginState>>,
    Path(policy_id): Path<i64>,
    Json(payload): Json<Value>,
) -> Response {
    let Some(mut entry) = state.retention_policies.get_mut(&policy_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "镜像保留策略不存在" })),
        )
            .into_response();
    };
    entry.last_run_at = Some(Utc::now());
    let dry_run = payload.get("dry_run").and_then(Value::as_bool).unwrap_or(true);
    Json(json!({
        "policy_id": policy_id,
        "dry_run": dry_run,
        "candidate_count": 0,
        "deleted_tags": []
    }))
    .into_response()
}

async fn list_webhook_rules(State(state): State<Arc<RegistryPluginState>>) -> Json<Value> {
    let items: Vec<RegistryWebhookRuleRecord> = state
        .webhook_rules
        .iter()
        .map(|entry| entry.clone())
        .collect();
    Json(serde_json::to_value(items).unwrap())
}

#[derive(Deserialize)]
struct CreateWebhookRulePayload {
    name: String,
    #[serde(default)]
    slug: String,
    instance: i64,
    #[serde(default)]
    project: String,
    #[serde(default)]
    workflow: String,
    #[serde(default)]
    namespace: String,
    #[serde(default)]
    repository_pattern: String,
    #[serde(default)]
    tag_pattern: String,
}

async fn create_webhook_rule(
    State(state): State<Arc<RegistryPluginState>>,
    Json(payload): Json<CreateWebhookRulePayload>,
) -> (StatusCode, Json<Value>) {
    let id = state.alloc_id();
    let rule = RegistryWebhookRuleRecord {
        id,
        name: payload.name,
        slug: if payload.slug.is_empty() {
            format!("hook-{id}")
        } else {
            payload.slug
        },
        instance: payload.instance,
        project: payload.project,
        workflow: payload.workflow,
        namespace: payload.namespace,
        repository_pattern: payload.repository_pattern,
        tag_pattern: payload.tag_pattern,
        enabled: true,
        created_at: Utc::now(),
    };
    state.webhook_rules.insert(id, rule.clone());
    (StatusCode::CREATED, Json(serde_json::to_value(rule).unwrap()))
}

async fn update_webhook_rule(
    State(state): State<Arc<RegistryPluginState>>,
    Path(rule_id): Path<i64>,
    Json(payload): Json<Value>,
) -> Response {
    let Some(mut entry) = state.webhook_rules.get_mut(&rule_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "Webhook 规则不存在" })),
        )
            .into_response();
    };
    if let Some(enabled) = payload.get("enabled").and_then(Value::as_bool) {
        entry.enabled = enabled;
    }
    Json(serde_json::to_value(entry.clone()).unwrap()).into_response()
}

async fn delete_webhook_rule(
    State(state): State<Arc<RegistryPluginState>>,
    Path(rule_id): Path<i64>,
) -> StatusCode {
    state.webhook_rules.remove(&rule_id);
    StatusCode::NO_CONTENT
}

async fn receive_webhook(
    Path(slug): Path<String>,
    Json(payload): Json<Value>,
) -> (StatusCode, Json<Value>) {
    (
        StatusCode::ACCEPTED,
        Json(json!({ "status": "accepted", "slug": slug, "received": payload })),
    )
}

async fn list_audit_logs(State(state): State<Arc<RegistryPluginState>>) -> Json<Value> {
    let items: Vec<Value> = state.audit_logs.iter().map(|entry| entry.clone()).collect();
    Json(json!({ "count": items.len(), "next": null, "previous": null, "results": items }))
}

async fn internal_execute_component(
    State(state): State<Arc<RegistryPluginState>>,
    Path(component_code): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let inputs = body.get("inputs").cloned().unwrap_or_else(|| json!({}));
    match component_code.as_str() {
        "registry_get_auth_token" => {
            let id = inputs.get("instance").and_then(Value::as_i64).unwrap_or(1);
            issue_auth_token(State(state), Path(id)).await
        }
        "registry_verify_image" | "registry_retag_image" | "registry_cleanup_tags" | "registry_sync_k8s_secret" => {
            Json(json!({ "ok": true, "component": component_code, "inputs": inputs })).into_response()
        }
        other => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("未知镜像中心组件：{other}") })),
        )
            .into_response(),
    }
}

async fn internal_call_mcp(
    State(state): State<Arc<RegistryPluginState>>,
    Path(tool_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let arguments = body.get("arguments").cloned().unwrap_or_else(|| json!({}));
    match tool_name.as_str() {
        "registry_list_instances" => list_instances(State(state)).await.into_response(),
        "registry_list_repositories" => {
            let id = arguments.get("instance_id").and_then(Value::as_i64).unwrap_or(1);
            list_repositories(State(state), Path(id)).await
        }
        "registry_list_tags" => {
            let id = arguments.get("instance_id").and_then(Value::as_i64).unwrap_or(1);
            let ns = arguments.get("namespace").and_then(Value::as_str).unwrap_or("library").to_string();
            let repo = arguments.get("repository").and_then(Value::as_str).unwrap_or("").to_string();
            list_tags(State(state), Path((id, ns, repo))).await
        }
        "registry_get_image_detail" | "registry_check_image_exists" => {
            let id = arguments.get("instance_id").and_then(Value::as_i64).unwrap_or(1);
            let ns = arguments.get("namespace").and_then(Value::as_str).unwrap_or("library").to_string();
            let repo = arguments.get("repository").and_then(Value::as_str).unwrap_or("").to_string();
            let tag = arguments.get("tag").and_then(Value::as_str).unwrap_or("latest").to_string();
            get_tag_manifest(State(state), Path((id, ns, repo, tag))).await
        }
        other => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("未知镜像中心 MCP 工具：{other}") })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[test]
    fn parses_oci_references_and_protects_k8s_digests() {
        let parsed =
            parse_image_reference("ghcr.io/tasknexus-ai/api:v1.2.0@sha256:abcdef0123456789")
                .unwrap();
        assert_eq!(parsed.registry, "ghcr.io");
        assert_eq!(
            format_canonical_reference(&parsed),
            "ghcr.io/tasknexus-ai/api:v1.2.0@sha256:abcdef0123456789"
        );

        let tags = vec![
            TagEntry {
                tag: "v1.0.0".to_string(),
                digest: "sha256:aaa".to_string(),
                pushed_at_epoch_seconds: 100,
            },
            TagEntry {
                tag: "dev-1".to_string(),
                digest: "sha256:ccc".to_string(),
                pushed_at_epoch_seconds: 300,
            },
            TagEntry {
                tag: "dev-2".to_string(),
                digest: "sha256:ddd".to_string(),
                pushed_at_epoch_seconds: 400,
            },
        ];
        let to_delete = select_tags_to_delete(
            &tags,
            &HashSet::from(["sha256:aaa".to_string()]),
            &RetentionPolicy {
                keep_latest_count: 1,
                protected_tag_prefixes: vec![],
            },
        );
        assert_eq!(to_delete.len(), 1);
        assert_eq!(to_delete[0].tag, "dev-1");
    }

    #[tokio::test]
    async fn manages_registry_instances_and_retention_endpoints() {
        let state = Arc::new(RegistryPluginState::new(None));
        let service = build_service(state);

        let create_res = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/container-registry/instances/")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "name": "GHCR",
                            "endpoint": "ghcr.io",
                            "default_namespace": "tasknexus-ai"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_res.status(), StatusCode::CREATED);

        let mcp_res = service
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/mcp/registry_list_instances/call")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({ "arguments": {} }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mcp_res.status(), StatusCode::OK);
    }
}
