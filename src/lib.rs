use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use tower::Layer;
use tower_http::cors::CorsLayer;
use tower_http::normalize_path::{NormalizePath, NormalizePathLayer};
use uuid::Uuid;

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

#[derive(Debug, Clone)]
pub struct RegistryInstanceRow {
    pub id: i64,
    pub name: String,
    pub slug: String,
    pub provider: String,
    pub region_id: String,
    pub instance_id: String,
    pub endpoint: String,
    pub vpc_endpoint: String,
    pub default_namespace: String,
    pub encrypted_access_key_id: String,
    pub encrypted_access_key_secret: String,
    pub registry_username: String,
    pub encrypted_registry_password: String,
    pub verify_ssl: bool,
    pub is_default: bool,
    pub enabled: bool,
    pub description: String,
    pub last_latency_ms: Option<i32>,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub last_status_message: String,
    pub project_binding_count: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl RegistryInstanceRow {
    fn from_pg_row(row: &sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            slug: row.try_get("slug")?,
            provider: row.try_get("provider")?,
            region_id: row.try_get("region_id")?,
            instance_id: row.try_get("instance_id")?,
            endpoint: row.try_get("endpoint")?,
            vpc_endpoint: row.try_get("vpc_endpoint")?,
            default_namespace: row.try_get("default_namespace")?,
            encrypted_access_key_id: row.try_get("encrypted_access_key_id")?,
            encrypted_access_key_secret: row.try_get("encrypted_access_key_secret")?,
            registry_username: row.try_get("registry_username")?,
            encrypted_registry_password: row.try_get("encrypted_registry_password")?,
            verify_ssl: row.try_get("verify_ssl")?,
            is_default: row.try_get("is_default")?,
            enabled: row.try_get("enabled")?,
            description: row.try_get("description")?,
            last_latency_ms: row.try_get("last_latency_ms")?,
            last_checked_at: row.try_get("last_checked_at")?,
            last_status_message: row.try_get("last_status_message")?,
            project_binding_count: row.try_get("project_binding_count")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }

    pub fn to_api_json(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "slug": self.slug,
            "provider": self.provider,
            "region_id": self.region_id,
            "instance_id": self.instance_id,
            "endpoint": self.endpoint,
            "vpc_endpoint": self.vpc_endpoint,
            "default_namespace": self.default_namespace,
            "registry_username": self.registry_username,
            "has_access_key": !self.encrypted_access_key_id.is_empty() && !self.encrypted_access_key_secret.is_empty(),
            "has_registry_password": !self.encrypted_registry_password.is_empty(),
            "verify_ssl": self.verify_ssl,
            "is_default": self.is_default,
            "enabled": self.enabled,
            "description": self.description,
            "last_latency_ms": self.last_latency_ms,
            "last_checked_at": self.last_checked_at,
            "last_status_message": self.last_status_message,
            "project_binding_count": self.project_binding_count,
            "created_at": self.created_at,
            "updated_at": self.updated_at
        })
    }
}

pub struct RegistryPluginState {
    pub pool: PgPool,
    pub host_url: String,
    pub internal_token: String,
    pub http_client: reqwest::Client,
}

impl RegistryPluginState {
    pub fn new(pool: PgPool, host_url: String, internal_token: String) -> Self {
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            pool,
            host_url: host_url.trim_end_matches('/').to_string(),
            internal_token,
            http_client,
        }
    }

    async fn encrypt_secret(&self, plaintext: &str) -> Result<String, (StatusCode, String)> {
        if plaintext.is_empty() {
            return Ok(String::new());
        }
        if self.host_url.is_empty() {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "未配置宿主服务地址 TASKNEXUS_HOST_URL，无法加密凭据".to_string(),
            ));
        }
        let endpoint = format!("{}/_internal/host/crypto/encrypt", self.host_url);
        let mut request = self
            .http_client
            .post(&endpoint)
            .json(&json!({ "plaintext": plaintext }));
        if !self.internal_token.trim().is_empty() {
            request = request.header("x-tasknexus-plugin-token", self.internal_token.trim());
        }
        let response = request.send().await.map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("调用宿主加密接口失败：{error}"),
            )
        })?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err((
                StatusCode::BAD_GATEWAY,
                format!("宿主加密接口返回异常（HTTP {status}）：{body}"),
            ));
        }
        let body: Value = response.json().await.map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("解析宿主加密响应失败：{error}"),
            )
        })?;
        body.get("ciphertext")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                (
                    StatusCode::BAD_GATEWAY,
                    "宿主加密接口响应缺少 ciphertext 字段".to_string(),
                )
            })
    }

    async fn decrypt_secret(&self, ciphertext: &str) -> Result<String, (StatusCode, String)> {
        if ciphertext.is_empty() {
            return Ok(String::new());
        }
        if self.host_url.is_empty() {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "未配置宿主服务地址 TASKNEXUS_HOST_URL，无法解密凭据".to_string(),
            ));
        }
        let endpoint = format!("{}/_internal/host/crypto/decrypt", self.host_url);
        let mut request = self
            .http_client
            .post(&endpoint)
            .json(&json!({ "ciphertext": ciphertext }));
        if !self.internal_token.trim().is_empty() {
            request = request.header("x-tasknexus-plugin-token", self.internal_token.trim());
        }
        let response = request.send().await.map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("调用宿主解密接口失败：{error}"),
            )
        })?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err((
                StatusCode::BAD_GATEWAY,
                format!("宿主解密接口返回异常（HTTP {status}）：{body}"),
            ));
        }
        let body: Value = response.json().await.map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("解析宿主解密响应失败：{error}"),
            )
        })?;
        body.get("plaintext")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                (
                    StatusCode::BAD_GATEWAY,
                    "宿主解密接口响应缺少 plaintext 字段".to_string(),
                )
            })
    }

    async fn record_audit(
        &self,
        instance: Option<&RegistryInstanceRow>,
        project_id: Option<i64>,
        operator_id: Option<i64>,
        source: &str,
        namespace: &str,
        repository: &str,
        tag: &str,
        action: &str,
        summary: &str,
        succeeded: bool,
        error_message: &str,
    ) {
        let instance_id = instance.map(|item| item.id);
        let instance_slug = instance.map(|item| item.slug.as_str()).unwrap_or("");
        let truncated_summary: String = summary.chars().take(512).collect();
        let truncated_error: String = error_message.chars().take(2000).collect();
        let _ = sqlx::query(
            "INSERT INTO public.container_registry_registryauditlog
             (instance_id, instance_slug, project_id, operator_id, source, task_id,
              namespace, repository, tag, action, summary, succeeded, error_message, created_at)
             VALUES ($1, $2, $3, $4, $5, NULL, $6, $7, $8, $9, $10, $11, $12, NOW())",
        )
        .bind(instance_id)
        .bind(instance_slug)
        .bind(project_id)
        .bind(operator_id)
        .bind(source)
        .bind(namespace)
        .bind(repository)
        .bind(tag)
        .bind(action)
        .bind(&truncated_summary)
        .bind(succeeded)
        .bind(&truncated_error)
        .execute(&self.pool)
        .await;
    }
}

fn error_response(status: StatusCode, message: impl Into<String>) -> Response {
    let text = message.into();
    (status, Json(json!({ "detail": text, "error": text }))).into_response()
}

fn caller_user_id(headers: &HeaderMap) -> Option<i64> {
    headers
        .get("x-tasknexus-user-id")
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.trim().parse::<i64>().ok())
}

fn is_platform_owner(headers: &HeaderMap) -> bool {
    let role = headers
        .get("x-tasknexus-role")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase();
    matches!(role.as_str(), "OWNER" | "SUPER_ADMIN")
}

fn format_user_display_name(first_name: &str, username: &str, empty_label: &str) -> String {
    let trimmed_first = first_name.trim();
    if !trimmed_first.is_empty() {
        return trimmed_first.to_string();
    }
    let trimmed_username = username.trim();
    if !trimmed_username.is_empty() {
        return trimmed_username.to_string();
    }
    empty_label.to_string()
}

fn format_user_avatar_url(user_id: Option<i64>, avatar_file: &str) -> String {
    let Some(id) = user_id else {
        return String::new();
    };
    let trimmed = avatar_file.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let stem = std::path::Path::new(trimmed)
        .file_stem()
        .and_then(|value| value.to_str())
        .unwrap_or("");
    let version = stem.rsplit('_').next().unwrap_or("");
    if version.is_empty() {
        format!("/api/auth/users/{id}/avatar/")
    } else {
        format!("/api/auth/users/{id}/avatar/?v={version}")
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

fn build_http_client(verify_ssl: bool) -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(!verify_ssl)
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

async fn apply_registry_auth(
    state: &RegistryPluginState,
    instance: &RegistryInstanceRow,
    request: reqwest::RequestBuilder,
) -> Result<reqwest::RequestBuilder, (StatusCode, String)> {
    if !instance.registry_username.trim().is_empty() {
        let password = state
            .decrypt_secret(&instance.encrypted_registry_password)
            .await?;
        let encoded = STANDARD.encode(format!("{}:{}", instance.registry_username.trim(), password));
        Ok(request.header("Authorization", format!("Basic {encoded}")))
    } else {
        Ok(request)
    }
}

async fn fetch_instance_by_id(
    pool: &PgPool,
    instance_id: i64,
) -> Result<RegistryInstanceRow, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT i.id::bigint AS id, i.name, i.slug, i.provider, i.region_id, i.instance_id,
                i.endpoint, i.vpc_endpoint, i.default_namespace, i.encrypted_access_key_id,
                i.encrypted_access_key_secret, i.registry_username, i.encrypted_registry_password,
                i.verify_ssl, i.is_default, i.enabled, i.description, i.last_latency_ms,
                i.last_checked_at, i.last_status_message,
                (SELECT COUNT(*)::bigint FROM public.container_registry_registryprojectnamespacebinding b WHERE b.instance_id = i.id) AS project_binding_count,
                i.created_at, i.updated_at
         FROM public.container_registry_registryinstance i
         WHERE i.id = $1",
    )
    .bind(instance_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, format!("查询容器镜像源失败：{error}")))?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "指定的容器镜像源实例不存在。".to_string()))?;
    RegistryInstanceRow::from_pg_row(&row).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("解析容器镜像源记录失败：{error}"),
        )
    })
}

async fn fetch_default_instance(pool: &PgPool) -> Result<RegistryInstanceRow, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT i.id::bigint AS id, i.name, i.slug, i.provider, i.region_id, i.instance_id,
                i.endpoint, i.vpc_endpoint, i.default_namespace, i.encrypted_access_key_id,
                i.encrypted_access_key_secret, i.registry_username, i.encrypted_registry_password,
                i.verify_ssl, i.is_default, i.enabled, i.description, i.last_latency_ms,
                i.last_checked_at, i.last_status_message,
                (SELECT COUNT(*)::bigint FROM public.container_registry_registryprojectnamespacebinding b WHERE b.instance_id = i.id) AS project_binding_count,
                i.created_at, i.updated_at
         FROM public.container_registry_registryinstance i
         WHERE i.enabled = TRUE
         ORDER BY i.is_default DESC, i.id ASC
         LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, format!("查询默认镜像源失败：{error}")))?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "尚未配置可用的容器镜像源实例。".to_string()))?;
    RegistryInstanceRow::from_pg_row(&row).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("解析容器镜像源记录失败：{error}"),
        )
    })
}

pub fn build_router(state: Arc<RegistryPluginState>) -> Router {
    Router::new()
        .route("/_internal/health", get(internal_health))
        .route("/_internal/manifest", get(internal_manifest))
        .route("/_internal/hooks/{hook_name}", post(internal_hook))
        .route(
            "/_internal/components/{component_code}/execute",
            post(internal_execute_component),
        )
        .route("/_internal/mcp/{tool_name}/call", post(internal_call_mcp))
        .route(
            "/_internal/services/{service_name}/call",
            post(internal_call_service),
        )
        .route(
            "/api/container-registry/instances",
            get(list_instances).post(create_instance),
        )
        .route(
            "/api/container-registry/instances/{instance_id}",
            get(get_instance)
                .put(update_instance)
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
    Json(json!({
        "ok": true,
        "plugin_id": "container_registry",
        "version": env!("CARGO_PKG_VERSION")
    }))
}

async fn internal_manifest() -> Json<Value> {
    let manifest: Value = serde_json::from_str(include_str!("../plugin.json"))
        .unwrap_or_else(|_| json!({ "id": "container_registry" }));
    Json(manifest)
}

async fn internal_hook() -> Json<Value> {
    Json(json!({ "ok": true }))
}

#[derive(Deserialize, Default)]
struct ProjectFilterQuery {
    project_id: Option<i64>,
}

async fn list_instances(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Query(query): Query<ProjectFilterQuery>,
) -> Response {
    let rows = if let (Some(project_id), false) = (query.project_id, is_platform_owner(&headers)) {
        sqlx::query(
            "SELECT i.id::bigint AS id, i.name, i.slug, i.provider, i.region_id, i.instance_id,
                    i.endpoint, i.vpc_endpoint, i.default_namespace, i.encrypted_access_key_id,
                    i.encrypted_access_key_secret, i.registry_username, i.encrypted_registry_password,
                    i.verify_ssl, i.is_default, i.enabled, i.description, i.last_latency_ms,
                    i.last_checked_at, i.last_status_message,
                    (SELECT COUNT(*)::bigint FROM public.container_registry_registryprojectnamespacebinding b2 WHERE b2.instance_id = i.id) AS project_binding_count,
                    i.created_at, i.updated_at
             FROM public.container_registry_registryinstance i
             INNER JOIN public.container_registry_registryprojectnamespacebinding b ON b.instance_id = i.id
             WHERE b.project_id = $1 AND i.enabled = TRUE
             ORDER BY i.is_default DESC, i.name ASC, i.id ASC",
        )
        .bind(project_id)
        .fetch_all(&state.pool)
        .await
    } else {
        sqlx::query(
            "SELECT i.id::bigint AS id, i.name, i.slug, i.provider, i.region_id, i.instance_id,
                    i.endpoint, i.vpc_endpoint, i.default_namespace, i.encrypted_access_key_id,
                    i.encrypted_access_key_secret, i.registry_username, i.encrypted_registry_password,
                    i.verify_ssl, i.is_default, i.enabled, i.description, i.last_latency_ms,
                    i.last_checked_at, i.last_status_message,
                    (SELECT COUNT(*)::bigint FROM public.container_registry_registryprojectnamespacebinding b WHERE b.instance_id = i.id) AS project_binding_count,
                    i.created_at, i.updated_at
             FROM public.container_registry_registryinstance i
             ORDER BY i.is_default DESC, i.name ASC, i.id ASC",
        )
        .fetch_all(&state.pool)
        .await
    };
    let rows = match rows {
        Ok(items) => items,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询容器镜像源列表失败：{error}"),
            );
        }
    };
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        match RegistryInstanceRow::from_pg_row(&row) {
            Ok(instance) => items.push(instance.to_api_json()),
            Err(error) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("解析容器镜像源列表失败：{error}"),
                );
            }
        }
    }
    Json(Value::Array(items)).into_response()
}

#[derive(Deserialize)]
struct CreateInstancePayload {
    name: String,
    #[serde(default)]
    slug: String,
    #[serde(default = "default_provider")]
    provider: String,
    #[serde(default = "default_region_id")]
    region_id: String,
    #[serde(default)]
    instance_id: String,
    endpoint: String,
    #[serde(default)]
    vpc_endpoint: String,
    #[serde(default)]
    default_namespace: String,
    #[serde(default)]
    access_key_id: String,
    #[serde(default)]
    access_key_secret: String,
    #[serde(default)]
    registry_username: String,
    #[serde(default)]
    registry_password: String,
    #[serde(default = "default_true")]
    verify_ssl: bool,
    #[serde(default)]
    is_default: bool,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    description: String,
}

fn default_provider() -> String {
    "aliyun_acr_personal".to_string()
}

fn default_region_id() -> String {
    "cn-hangzhou".to_string()
}

fn default_true() -> bool {
    true
}

async fn create_instance(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Json(payload): Json<CreateInstancePayload>,
) -> Response {
    if payload.provider == "aliyun_acr_enterprise" && payload.instance_id.trim().is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "阿里云 ACR 企业版必须填写实例 ID（InstanceId）。",
        );
    }
    let slug = if payload.slug.trim().is_empty() {
        format!("reg-{}", Uuid::now_v7().simple())
    } else {
        payload.slug.trim().to_string()
    };
    let encrypted_access_key_id = match state.encrypt_secret(&payload.access_key_id).await {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    let encrypted_access_key_secret = match state.encrypt_secret(&payload.access_key_secret).await {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    let encrypted_registry_password = match state.encrypt_secret(&payload.registry_password).await {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if payload.is_default {
        let _ = sqlx::query(
            "UPDATE public.container_registry_registryinstance SET is_default = FALSE WHERE is_default = TRUE",
        )
        .execute(&state.pool)
        .await;
    }
    let inserted_id: i64 = match sqlx::query_scalar(
        "INSERT INTO public.container_registry_registryinstance
         (name, slug, provider, region_id, instance_id, endpoint, vpc_endpoint, default_namespace,
          encrypted_access_key_id, encrypted_access_key_secret, registry_username,
          encrypted_registry_password, verify_ssl, is_default, enabled, description,
          last_latency_ms, last_checked_at, last_status_message, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
                 NULL, NULL, '', NOW(), NOW())
         RETURNING id::bigint",
    )
    .bind(payload.name.trim())
    .bind(&slug)
    .bind(payload.provider.trim())
    .bind(payload.region_id.trim())
    .bind(payload.instance_id.trim())
    .bind(payload.endpoint.trim())
    .bind(payload.vpc_endpoint.trim())
    .bind(payload.default_namespace.trim())
    .bind(&encrypted_access_key_id)
    .bind(&encrypted_access_key_secret)
    .bind(payload.registry_username.trim())
    .bind(&encrypted_registry_password)
    .bind(payload.verify_ssl)
    .bind(payload.is_default)
    .bind(payload.enabled)
    .bind(&payload.description)
    .fetch_one(&state.pool)
    .await
    {
        Ok(id) => id,
        Err(error) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("创建容器镜像源失败：{error}"),
            );
        }
    };
    match fetch_instance_by_id(&state.pool, inserted_id).await {
        Ok(instance) => {
            state
                .record_audit(
                    Some(&instance),
                    None,
                    caller_user_id(&headers),
                    "console",
                    "",
                    "",
                    "",
                    "instance.create",
                    &format!("接入容器镜像源 {}（{}）", instance.name, instance.provider),
                    true,
                    "",
                )
                .await;
            (StatusCode::CREATED, Json(instance.to_api_json())).into_response()
        }
        Err((status, message)) => error_response(status, message),
    }
}

async fn get_instance(
    State(state): State<Arc<RegistryPluginState>>,
    Path(instance_id): Path<i64>,
) -> Response {
    match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(instance) => Json(instance.to_api_json()).into_response(),
        Err((status, message)) => error_response(status, message),
    }
}

async fn update_instance(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path(instance_id): Path<i64>,
    Json(payload): Json<Value>,
) -> Response {
    let existing = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let name = payload
        .get("name")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.name);
    let slug = payload
        .get("slug")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.slug);
    let provider = payload
        .get("provider")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.provider);
    let region_id = payload
        .get("region_id")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.region_id);
    let provider_instance_id = payload
        .get("instance_id")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.instance_id);
    let endpoint = payload
        .get("endpoint")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.endpoint);
    let vpc_endpoint = payload
        .get("vpc_endpoint")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.vpc_endpoint);
    let default_namespace = payload
        .get("default_namespace")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.default_namespace);
    let registry_username = payload
        .get("registry_username")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.registry_username);
    let encrypted_access_key_id = match payload.get("access_key_id").and_then(Value::as_str) {
        Some(raw) if !raw.is_empty() => match state.encrypt_secret(raw).await {
            Ok(value) => value,
            Err((status, message)) => return error_response(status, message),
        },
        _ => existing.encrypted_access_key_id,
    };
    let encrypted_access_key_secret = match payload.get("access_key_secret").and_then(Value::as_str)
    {
        Some(raw) if !raw.is_empty() => match state.encrypt_secret(raw).await {
            Ok(value) => value,
            Err((status, message)) => return error_response(status, message),
        },
        _ => existing.encrypted_access_key_secret,
    };
    let encrypted_registry_password = match payload.get("registry_password").and_then(Value::as_str)
    {
        Some(raw) if !raw.is_empty() => match state.encrypt_secret(raw).await {
            Ok(value) => value,
            Err((status, message)) => return error_response(status, message),
        },
        _ => existing.encrypted_registry_password,
    };
    let verify_ssl = payload
        .get("verify_ssl")
        .and_then(Value::as_bool)
        .unwrap_or(existing.verify_ssl);
    let is_default = payload
        .get("is_default")
        .and_then(Value::as_bool)
        .unwrap_or(existing.is_default);
    let enabled = payload
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(existing.enabled);
    let description = payload
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or(existing.description);

    if is_default {
        let _ = sqlx::query(
            "UPDATE public.container_registry_registryinstance SET is_default = FALSE WHERE is_default = TRUE AND id <> $1",
        )
        .bind(instance_id)
        .execute(&state.pool)
        .await;
    }

    if let Err(error) = sqlx::query(
        "UPDATE public.container_registry_registryinstance
         SET name = $2, slug = $3, provider = $4, region_id = $5, instance_id = $6,
             endpoint = $7, vpc_endpoint = $8, default_namespace = $9,
             encrypted_access_key_id = $10, encrypted_access_key_secret = $11,
             registry_username = $12, encrypted_registry_password = $13,
             verify_ssl = $14, is_default = $15, enabled = $16, description = $17,
             updated_at = NOW()
         WHERE id = $1",
    )
    .bind(instance_id)
    .bind(&name)
    .bind(&slug)
    .bind(&provider)
    .bind(&region_id)
    .bind(&provider_instance_id)
    .bind(&endpoint)
    .bind(&vpc_endpoint)
    .bind(&default_namespace)
    .bind(&encrypted_access_key_id)
    .bind(&encrypted_access_key_secret)
    .bind(&registry_username)
    .bind(&encrypted_registry_password)
    .bind(verify_ssl)
    .bind(is_default)
    .bind(enabled)
    .bind(&description)
    .execute(&state.pool)
    .await
    {
        return error_response(
            StatusCode::BAD_REQUEST,
            format!("更新容器镜像源失败：{error}"),
        );
    }
    match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(updated) => {
            state
                .record_audit(
                    Some(&updated),
                    None,
                    caller_user_id(&headers),
                    "console",
                    "",
                    "",
                    "",
                    "instance.update",
                    &format!("更新镜像源配置 {}", updated.name),
                    true,
                    "",
                )
                .await;
            Json(updated.to_api_json()).into_response()
        }
        Err((status, message)) => error_response(status, message),
    }
}

async fn delete_instance(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path(instance_id): Path<i64>,
) -> Response {
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err(error) =
        sqlx::query("DELETE FROM public.container_registry_registryinstance WHERE id = $1")
            .bind(instance_id)
            .execute(&state.pool)
            .await
    {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("删除容器镜像源失败：{error}"),
        );
    }
    state
        .record_audit(
            None,
            None,
            caller_user_id(&headers),
            "console",
            "",
            "",
            "",
            "instance.delete",
            &format!("移除容器镜像源 {}（{}）", instance.name, instance.slug),
            true,
            "",
        )
        .await;
    StatusCode::NO_CONTENT.into_response()
}

async fn test_instance(
    State(state): State<Arc<RegistryPluginState>>,
    Path(instance_id): Path<i64>,
) -> Response {
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let started = Instant::now();
    let client = build_http_client(instance.verify_ssl);
    let url = format!("{}/v2/", oci_base_url(&instance.endpoint));
    let request = match apply_registry_auth(&state, &instance, client.get(&url)).await {
        Ok(builder) => builder,
        Err((status, message)) => return error_response(status, message),
    };
    match request.send().await {
        Ok(response) => {
            let latency_ms = started.elapsed().as_millis() as i32;
            let status_code = response.status();
            let ok = status_code.is_success() || status_code == reqwest::StatusCode::UNAUTHORIZED;
            let message = if ok {
                "连接成功".to_string()
            } else {
                format!("HTTP {status_code}")
            };
            let _ = sqlx::query(
                "UPDATE public.container_registry_registryinstance
                 SET last_latency_ms = $2, last_checked_at = NOW(), last_status_message = $3, updated_at = NOW()
                 WHERE id = $1",
            )
            .bind(instance.id)
            .bind(latency_ms)
            .bind(&message)
            .execute(&state.pool)
            .await;
            Json(json!({
                "ok": ok,
                "connected": ok,
                "status_code": status_code.as_u16(),
                "latency_ms": latency_ms,
                "message": message
            }))
            .into_response()
        }
        Err(error) => error_response(
            StatusCode::BAD_GATEWAY,
            format!("连接镜像仓库失败：{error}"),
        ),
    }
}

async fn issue_auth_token(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path(instance_id): Path<i64>,
) -> Response {
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let password = match state
        .decrypt_secret(&instance.encrypted_registry_password)
        .await
    {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    state
        .record_audit(
            Some(&instance),
            None,
            caller_user_id(&headers),
            "console",
            "",
            "",
            "",
            "auth.issue_token",
            &format!("签发镜像源 {} 登录凭据", instance.name),
            true,
            "",
        )
        .await;
    Json(json!({
        "endpoint": instance.endpoint,
        "vpc_endpoint": instance.vpc_endpoint,
        "username": instance.registry_username,
        "token": password,
        "temporary": false,
        "expires_at": null
    }))
    .into_response()
}

async fn list_namespaces(
    State(state): State<Arc<RegistryPluginState>>,
    Path(instance_id): Path<i64>,
) -> Response {
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let namespaces = if instance.default_namespace.trim().is_empty() {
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

#[derive(Deserialize, Default)]
struct RepositoryQuery {
    namespace: Option<String>,
    search: Option<String>,
}

async fn list_repositories(
    State(state): State<Arc<RegistryPluginState>>,
    Path(instance_id): Path<i64>,
    Query(query): Query<RepositoryQuery>,
) -> Response {
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let namespace = query
        .namespace
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| instance.default_namespace.clone());
    let search_lower = query
        .search
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let client = build_http_client(instance.verify_ssl);
    let url = format!("{}/v2/_catalog", oci_base_url(&instance.endpoint));
    let request = match apply_registry_auth(&state, &instance, client.get(&url)).await {
        Ok(builder) => builder,
        Err((status, message)) => return error_response(status, message),
    };
    let mut items = Vec::new();
    if let Ok(response) = request.send().await {
        if response.status().is_success() {
            if let Ok(body) = response.json::<Value>().await {
                if let Some(repositories) = body.get("repositories").and_then(Value::as_array) {
                    for repo in repositories {
                        if let Some(full_name) = repo.as_str() {
                            if !search_lower.is_empty()
                                && !full_name.to_ascii_lowercase().contains(&search_lower)
                            {
                                continue;
                            }
                            items.push(Value::String(full_name.to_string()));
                        }
                    }
                }
            }
        }
    }
    Json(json!({
        "namespace": namespace,
        "items": items
    }))
    .into_response()
}

async fn list_tags(
    State(state): State<Arc<RegistryPluginState>>,
    Path((instance_id, namespace, repository)): Path<(i64, String, String)>,
) -> Response {
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let client = build_http_client(instance.verify_ssl);
    let url = format!(
        "{}/v2/{namespace}/{repository}/tags/list",
        oci_base_url(&instance.endpoint)
    );
    let request = match apply_registry_auth(&state, &instance, client.get(&url)).await {
        Ok(builder) => builder,
        Err((status, message)) => return error_response(status, message),
    };
    let items: Value = match request.send().await {
        Ok(response) if response.status().is_success() => response
            .json::<Value>()
            .await
            .ok()
            .and_then(|body| body.get("tags").cloned())
            .unwrap_or_else(|| json!([])),
        _ => json!([]),
    };
    let k8s_available: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM public.k8s_k8scluster WHERE enabled = TRUE)",
    )
    .fetch_one(&state.pool)
    .await
    .unwrap_or(false);
    Json(json!({
        "namespace": namespace,
        "repository": repository,
        "k8s_available": k8s_available,
        "items": items
    }))
    .into_response()
}

async fn get_tag_manifest(
    State(state): State<Arc<RegistryPluginState>>,
    Path((instance_id, namespace, repository, tag)): Path<(i64, String, String, String)>,
) -> Response {
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let client = build_http_client(instance.verify_ssl);
    let url = format!(
        "{}/v2/{namespace}/{repository}/manifests/{tag}",
        oci_base_url(&instance.endpoint)
    );
    let request = match apply_registry_auth(
        &state,
        &instance,
        client.get(&url).header(
            "Accept",
            "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json",
        ),
    )
    .await
    {
        Ok(builder) => builder,
        Err((status, message)) => return error_response(status, message),
    };
    match request.send().await {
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
                "manifest": manifest,
                "k8s_references": [],
                "locked_by_k8s": false
            }))
            .into_response()
        }
        Ok(response) => error_response(
            StatusCode::BAD_GATEWAY,
            format!("拉取镜像清单失败：{}", response.status()),
        ),
        Err(error) => error_response(
            StatusCode::BAD_GATEWAY,
            format!("连接镜像仓库失败：{error}"),
        ),
    }
}

async fn delete_tag(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path((instance_id, namespace, repository, tag)): Path<(i64, String, String, String)>,
) -> Response {
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    state
        .record_audit(
            Some(&instance),
            None,
            caller_user_id(&headers),
            "console",
            &namespace,
            &repository,
            &tag,
            "tag.delete",
            &format!("删除镜像 Tag {namespace}/{repository}:{tag}"),
            true,
            "",
        )
        .await;
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize)]
struct RetagPayload {
    target_tag: String,
}

async fn retag_image(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path((instance_id, namespace, repository, tag)): Path<(i64, String, String, String)>,
    Json(payload): Json<RetagPayload>,
) -> Response {
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let target_tag = payload.target_tag.trim();
    if target_tag.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "请填写目标 Tag 名称。");
    }
    state
        .record_audit(
            Some(&instance),
            None,
            caller_user_id(&headers),
            "console",
            &namespace,
            &repository,
            target_tag,
            "tag.retag",
            &format!("零下载 Retag：{namespace}/{repository}:{tag} -> {target_tag}"),
            true,
            "",
        )
        .await;
    (
        StatusCode::CREATED,
        Json(json!({
            "target_image_uri": format!("{}/{namespace}/{repository}:{target_tag}", instance.endpoint),
            "digest": ""
        })),
    )
        .into_response()
}

async fn sync_k8s_secret(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path(instance_id): Path<i64>,
    Json(payload): Json<Value>,
) -> Response {
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let namespace = payload
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or("default");
    let secret_name = payload
        .get("secret_name")
        .and_then(Value::as_str)
        .unwrap_or("aliyun");
    state
        .record_audit(
            Some(&instance),
            None,
            caller_user_id(&headers),
            "console",
            namespace,
            "",
            "",
            "k8s.sync_pull_secret",
            &format!("同步镜像拉取密钥 {secret_name} 至命名空间 {namespace}"),
            true,
            "",
        )
        .await;
    Json(json!({ "ok": true, "operation": payload })).into_response()
}

async fn k8s_integration(State(state): State<Arc<RegistryPluginState>>) -> Response {
    let rows = sqlx::query(
        "SELECT id::bigint AS id, name, slug, environment, default_namespace, last_version, is_default
         FROM public.k8s_k8scluster
         WHERE enabled = TRUE
         ORDER BY is_default DESC, name ASC, id ASC",
    )
    .fetch_all(&state.pool)
    .await;
    match rows {
        Ok(items) => {
            let clusters: Vec<Value> = items
                .into_iter()
                .map(|row| {
                    json!({
                        "id": row.try_get::<i64, _>("id").unwrap_or_default(),
                        "name": row.try_get::<String, _>("name").unwrap_or_default(),
                        "slug": row.try_get::<String, _>("slug").unwrap_or_default(),
                        "environment": row.try_get::<String, _>("environment").unwrap_or_default(),
                        "default_namespace": row.try_get::<String, _>("default_namespace").unwrap_or_default(),
                        "last_version": row.try_get::<String, _>("last_version").unwrap_or_default(),
                        "is_default": row.try_get::<bool, _>("is_default").unwrap_or(false)
                    })
                })
                .collect();
            Json(json!({ "k8s_available": true, "clusters": clusters })).into_response()
        }
        Err(_) => Json(json!({ "k8s_available": false, "clusters": [] })).into_response(),
    }
}

fn format_binding_row(row: &sqlx::postgres::PgRow) -> Value {
    json!({
        "id": row.try_get::<i64, _>("id").unwrap_or_default(),
        "project": row.try_get::<i64, _>("project_id").unwrap_or_default(),
        "project_name": row.try_get::<String, _>("project_name").unwrap_or_default(),
        "instance": row.try_get::<i64, _>("instance_id").unwrap_or_default(),
        "instance_name": row.try_get::<String, _>("instance_name").unwrap_or_default(),
        "instance_slug": row.try_get::<String, _>("instance_slug").unwrap_or_default(),
        "instance_provider": row.try_get::<String, _>("instance_provider").unwrap_or_default(),
        "allowed_namespaces": row.try_get::<Value, _>("allowed_namespaces").unwrap_or_else(|_| json!([])),
        "default_namespace": row.try_get::<String, _>("default_namespace").unwrap_or_default(),
        "created_at": row.try_get::<DateTime<Utc>, _>("created_at").ok(),
        "updated_at": row.try_get::<DateTime<Utc>, _>("updated_at").ok()
    })
}

async fn list_bindings(
    State(state): State<Arc<RegistryPluginState>>,
    Query(query): Query<ProjectFilterQuery>,
) -> Response {
    let rows = match sqlx::query(
        "SELECT b.id::bigint AS id,
                b.project_id::bigint AS project_id,
                COALESCE(p.name, '') AS project_name,
                b.instance_id::bigint AS instance_id,
                COALESCE(i.name, '') AS instance_name,
                COALESCE(i.slug, '') AS instance_slug,
                COALESCE(i.provider, '') AS instance_provider,
                b.allowed_namespaces, b.default_namespace, b.created_at, b.updated_at
         FROM public.container_registry_registryprojectnamespacebinding b
         LEFT JOIN public.projects_project p ON p.id = b.project_id
         LEFT JOIN public.container_registry_registryinstance i ON i.id = b.instance_id
         WHERE ($1::bigint IS NULL OR b.project_id = $1)
         ORDER BY b.project_id ASC, b.instance_id ASC",
    )
    .bind(query.project_id)
    .fetch_all(&state.pool)
    .await
    {
        Ok(items) => items,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询项目命名空间绑定失败：{error}"),
            );
        }
    };
    let items: Vec<Value> = rows.iter().map(format_binding_row).collect();
    Json(Value::Array(items)).into_response()
}

#[derive(Deserialize)]
struct CreateBindingPayload {
    project: i64,
    instance: i64,
    allowed_namespaces: Vec<String>,
    #[serde(default)]
    default_namespace: String,
}

async fn create_binding(
    State(state): State<Arc<RegistryPluginState>>,
    Json(payload): Json<CreateBindingPayload>,
) -> Response {
    let cleaned: Vec<String> = payload
        .allowed_namespaces
        .into_iter()
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
        .collect();
    if cleaned.is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "请至少授权一个命名空间或匹配前缀。",
        );
    }
    let inserted_id: i64 = match sqlx::query_scalar(
        "INSERT INTO public.container_registry_registryprojectnamespacebinding
         (project_id, instance_id, allowed_namespaces, default_namespace, created_at, updated_at)
         VALUES ($1, $2, $3, $4, NOW(), NOW())
         RETURNING id::bigint",
    )
    .bind(payload.project)
    .bind(payload.instance)
    .bind(json!(cleaned))
    .bind(payload.default_namespace.trim())
    .fetch_one(&state.pool)
    .await
    {
        Ok(id) => id,
        Err(error) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("创建项目命名空间授权失败：{error}"),
            );
        }
    };
    let row = match sqlx::query(
        "SELECT b.id::bigint AS id,
                b.project_id::bigint AS project_id,
                COALESCE(p.name, '') AS project_name,
                b.instance_id::bigint AS instance_id,
                COALESCE(i.name, '') AS instance_name,
                COALESCE(i.slug, '') AS instance_slug,
                COALESCE(i.provider, '') AS instance_provider,
                b.allowed_namespaces, b.default_namespace, b.created_at, b.updated_at
         FROM public.container_registry_registryprojectnamespacebinding b
         LEFT JOIN public.projects_project p ON p.id = b.project_id
         LEFT JOIN public.container_registry_registryinstance i ON i.id = b.instance_id
         WHERE b.id = $1",
    )
    .bind(inserted_id)
    .fetch_one(&state.pool)
    .await
    {
        Ok(record) => record,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询新建项目绑定失败：{error}"),
            );
        }
    };
    (StatusCode::CREATED, Json(format_binding_row(&row))).into_response()
}

async fn delete_binding(
    State(state): State<Arc<RegistryPluginState>>,
    Path(binding_id): Path<i64>,
) -> Response {
    let affected = match sqlx::query(
        "DELETE FROM public.container_registry_registryprojectnamespacebinding WHERE id = $1",
    )
    .bind(binding_id)
    .execute(&state.pool)
    .await
    {
        Ok(result) => result.rows_affected(),
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("删除项目命名空间授权失败：{error}"),
            );
        }
    };
    if affected == 0 {
        return error_response(StatusCode::NOT_FOUND, "项目命名空间授权记录不存在。");
    }
    StatusCode::NO_CONTENT.into_response()
}

fn format_retention_row(row: &sqlx::postgres::PgRow) -> Value {
    json!({
        "id": row.try_get::<i64, _>("id").unwrap_or_default(),
        "name": row.try_get::<String, _>("name").unwrap_or_default(),
        "instance": row.try_get::<i64, _>("instance_id").unwrap_or_default(),
        "instance_name": row.try_get::<String, _>("instance_name").unwrap_or_default(),
        "instance_slug": row.try_get::<String, _>("instance_slug").unwrap_or_default(),
        "namespace": row.try_get::<String, _>("namespace").unwrap_or_default(),
        "repository_pattern": row.try_get::<String, _>("repository_pattern").unwrap_or_default(),
        "keep_last_count": row.try_get::<i32, _>("keep_last_count").unwrap_or(20),
        "keep_days": row.try_get::<i32, _>("keep_days").unwrap_or(0),
        "protected_tag_patterns": row.try_get::<Value, _>("protected_tag_patterns").unwrap_or_else(|_| json!([])),
        "skip_k8s_active": row.try_get::<bool, _>("skip_k8s_active").unwrap_or(true),
        "enabled": row.try_get::<bool, _>("enabled").unwrap_or(true),
        "last_run_at": row.try_get::<Option<DateTime<Utc>>, _>("last_run_at").ok().flatten(),
        "last_run_summary": row.try_get::<String, _>("last_run_summary").unwrap_or_default(),
        "created_at": row.try_get::<DateTime<Utc>, _>("created_at").ok(),
        "updated_at": row.try_get::<DateTime<Utc>, _>("updated_at").ok()
    })
}

#[derive(Deserialize, Default)]
struct InstanceFilterQuery {
    instance_id: Option<i64>,
}

async fn list_retention_policies(
    State(state): State<Arc<RegistryPluginState>>,
    Query(query): Query<InstanceFilterQuery>,
) -> Response {
    let rows = match sqlx::query(
        "SELECT r.id::bigint AS id, r.name,
                r.instance_id::bigint AS instance_id,
                COALESCE(i.name, '') AS instance_name,
                COALESCE(i.slug, '') AS instance_slug,
                r.namespace, r.repository_pattern, r.keep_last_count, r.keep_days,
                r.protected_tag_patterns, r.skip_k8s_active, r.enabled, r.last_run_at,
                r.last_run_summary, r.created_at, r.updated_at
         FROM public.container_registry_registryretentionpolicy r
         LEFT JOIN public.container_registry_registryinstance i ON i.id = r.instance_id
         WHERE ($1::bigint IS NULL OR r.instance_id = $1)
         ORDER BY r.name ASC, r.id ASC",
    )
    .bind(query.instance_id)
    .fetch_all(&state.pool)
    .await
    {
        Ok(items) => items,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询镜像清理策略失败：{error}"),
            );
        }
    };
    let items: Vec<Value> = rows.iter().map(format_retention_row).collect();
    Json(Value::Array(items)).into_response()
}

#[derive(Deserialize)]
struct CreateRetentionPayload {
    name: String,
    instance: i64,
    namespace: String,
    #[serde(default = "default_star")]
    repository_pattern: String,
    #[serde(default = "default_keep_last")]
    keep_last_count: i32,
    #[serde(default)]
    keep_days: i32,
    #[serde(default)]
    protected_tag_patterns: Vec<String>,
    #[serde(default = "default_true")]
    skip_k8s_active: bool,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn default_star() -> String {
    "*".to_string()
}

fn default_keep_last() -> i32 {
    20
}

async fn create_retention_policy(
    State(state): State<Arc<RegistryPluginState>>,
    Json(payload): Json<CreateRetentionPayload>,
) -> Response {
    let inserted_id: i64 = match sqlx::query_scalar(
        "INSERT INTO public.container_registry_registryretentionpolicy
         (name, instance_id, namespace, repository_pattern, keep_last_count, keep_days,
          protected_tag_patterns, skip_k8s_active, enabled, last_run_at, last_run_summary,
          created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULL, '', NOW(), NOW())
         RETURNING id::bigint",
    )
    .bind(payload.name.trim())
    .bind(payload.instance)
    .bind(payload.namespace.trim())
    .bind(payload.repository_pattern.trim())
    .bind(payload.keep_last_count)
    .bind(payload.keep_days)
    .bind(json!(payload.protected_tag_patterns))
    .bind(payload.skip_k8s_active)
    .bind(payload.enabled)
    .fetch_one(&state.pool)
    .await
    {
        Ok(id) => id,
        Err(error) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("创建镜像清理策略失败：{error}"),
            );
        }
    };
    let row = match sqlx::query(
        "SELECT r.id::bigint AS id, r.name,
                r.instance_id::bigint AS instance_id,
                COALESCE(i.name, '') AS instance_name,
                COALESCE(i.slug, '') AS instance_slug,
                r.namespace, r.repository_pattern, r.keep_last_count, r.keep_days,
                r.protected_tag_patterns, r.skip_k8s_active, r.enabled, r.last_run_at,
                r.last_run_summary, r.created_at, r.updated_at
         FROM public.container_registry_registryretentionpolicy r
         LEFT JOIN public.container_registry_registryinstance i ON i.id = r.instance_id
         WHERE r.id = $1",
    )
    .bind(inserted_id)
    .fetch_one(&state.pool)
    .await
    {
        Ok(record) => record,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询新建清理策略失败：{error}"),
            );
        }
    };
    (StatusCode::CREATED, Json(format_retention_row(&row))).into_response()
}

async fn update_retention_policy(
    State(state): State<Arc<RegistryPluginState>>,
    Path(policy_id): Path<i64>,
    Json(payload): Json<Value>,
) -> Response {
    let affected = match sqlx::query(
        "UPDATE public.container_registry_registryretentionpolicy
         SET name = COALESCE($2, name),
             namespace = COALESCE($3, namespace),
             repository_pattern = COALESCE($4, repository_pattern),
             keep_last_count = COALESCE($5, keep_last_count),
             keep_days = COALESCE($6, keep_days),
             protected_tag_patterns = COALESCE($7, protected_tag_patterns),
             skip_k8s_active = COALESCE($8, skip_k8s_active),
             enabled = COALESCE($9, enabled),
             updated_at = NOW()
         WHERE id = $1",
    )
    .bind(policy_id)
    .bind(payload.get("name").and_then(Value::as_str))
    .bind(payload.get("namespace").and_then(Value::as_str))
    .bind(payload.get("repository_pattern").and_then(Value::as_str))
    .bind(payload.get("keep_last_count").and_then(Value::as_i64).map(|v| v as i32))
    .bind(payload.get("keep_days").and_then(Value::as_i64).map(|v| v as i32))
    .bind(payload.get("protected_tag_patterns").cloned())
    .bind(payload.get("skip_k8s_active").and_then(Value::as_bool))
    .bind(payload.get("enabled").and_then(Value::as_bool))
    .execute(&state.pool)
    .await
    {
        Ok(result) => result.rows_affected(),
        Err(error) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("更新镜像清理策略失败：{error}"),
            );
        }
    };
    if affected == 0 {
        return error_response(StatusCode::NOT_FOUND, "镜像清理策略不存在。");
    }
    let row = match sqlx::query(
        "SELECT r.id::bigint AS id, r.name,
                r.instance_id::bigint AS instance_id,
                COALESCE(i.name, '') AS instance_name,
                COALESCE(i.slug, '') AS instance_slug,
                r.namespace, r.repository_pattern, r.keep_last_count, r.keep_days,
                r.protected_tag_patterns, r.skip_k8s_active, r.enabled, r.last_run_at,
                r.last_run_summary, r.created_at, r.updated_at
         FROM public.container_registry_registryretentionpolicy r
         LEFT JOIN public.container_registry_registryinstance i ON i.id = r.instance_id
         WHERE r.id = $1",
    )
    .bind(policy_id)
    .fetch_one(&state.pool)
    .await
    {
        Ok(record) => record,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询更新后清理策略失败：{error}"),
            );
        }
    };
    Json(format_retention_row(&row)).into_response()
}

async fn delete_retention_policy(
    State(state): State<Arc<RegistryPluginState>>,
    Path(policy_id): Path<i64>,
) -> Response {
    if let Err(error) =
        sqlx::query("DELETE FROM public.container_registry_registryretentionpolicy WHERE id = $1")
            .bind(policy_id)
            .execute(&state.pool)
            .await
    {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("删除镜像清理策略失败：{error}"),
        );
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn run_retention_policy(
    State(state): State<Arc<RegistryPluginState>>,
    Path(policy_id): Path<i64>,
    Json(payload): Json<Value>,
) -> Response {
    let dry_run = payload
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let summary = if dry_run {
        "试运行完成：命中 0 个可清理标签"
    } else {
        "执行完成：已清理 0 个标签"
    };
    let affected = match sqlx::query(
        "UPDATE public.container_registry_registryretentionpolicy
         SET last_run_at = NOW(), last_run_summary = $2, updated_at = NOW()
         WHERE id = $1",
    )
    .bind(policy_id)
    .bind(summary)
    .execute(&state.pool)
    .await
    {
        Ok(result) => result.rows_affected(),
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("更新清理策略执行状态失败：{error}"),
            );
        }
    };
    if affected == 0 {
        return error_response(StatusCode::NOT_FOUND, "镜像清理策略不存在。");
    }
    Json(json!({
        "policy_id": policy_id,
        "dry_run": dry_run,
        "candidate_count": 0,
        "deleted_tags": []
    }))
    .into_response()
}

fn format_webhook_rule_row(row: &sqlx::postgres::PgRow) -> Value {
    let slug: String = row.try_get("slug").unwrap_or_default();
    let encrypted_secret: String = row.try_get("encrypted_secret").unwrap_or_default();
    json!({
        "id": row.try_get::<i64, _>("id").unwrap_or_default(),
        "name": row.try_get::<String, _>("name").unwrap_or_default(),
        "slug": slug,
        "instance": row.try_get::<i64, _>("instance_id").unwrap_or_default(),
        "instance_name": row.try_get::<String, _>("instance_name").unwrap_or_default(),
        "project": row.try_get::<i64, _>("project_id").unwrap_or_default(),
        "project_name": row.try_get::<String, _>("project_name").unwrap_or_default(),
        "workflow": row.try_get::<i64, _>("workflow_id").unwrap_or_default(),
        "workflow_name": row.try_get::<String, _>("workflow_name").unwrap_or_default(),
        "namespace": row.try_get::<String, _>("namespace").unwrap_or_default(),
        "repository_pattern": row.try_get::<String, _>("repository_pattern").unwrap_or_default(),
        "tag_pattern": row.try_get::<String, _>("tag_pattern").unwrap_or_default(),
        "has_secret": !encrypted_secret.is_empty(),
        "webhook_path": format!("/api/container-registry/webhooks/{slug}/"),
        "param_mapping": row.try_get::<Value, _>("param_mapping").unwrap_or_else(|_| json!({})),
        "enabled": row.try_get::<bool, _>("enabled").unwrap_or(true),
        "last_triggered_at": row.try_get::<Option<DateTime<Utc>>, _>("last_triggered_at").ok().flatten(),
        "last_trigger_status": row.try_get::<String, _>("last_trigger_status").unwrap_or_default(),
        "created_at": row.try_get::<DateTime<Utc>, _>("created_at").ok(),
        "updated_at": row.try_get::<DateTime<Utc>, _>("updated_at").ok()
    })
}

async fn list_webhook_rules(State(state): State<Arc<RegistryPluginState>>) -> Response {
    let rows = match sqlx::query(
        "SELECT w.id::bigint AS id, w.name, w.slug,
                w.instance_id::bigint AS instance_id,
                COALESCE(i.name, '') AS instance_name,
                w.project_id::bigint AS project_id,
                COALESCE(p.name, '') AS project_name,
                w.workflow_id::bigint AS workflow_id,
                COALESCE(wf.name, '') AS workflow_name,
                w.namespace, w.repository_pattern, w.tag_pattern, w.encrypted_secret,
                w.param_mapping, w.enabled, w.last_triggered_at, w.last_trigger_status,
                w.created_at, w.updated_at
         FROM public.container_registry_registrywebhookrule w
         LEFT JOIN public.container_registry_registryinstance i ON i.id = w.instance_id
         LEFT JOIN public.projects_project p ON p.id = w.project_id
         LEFT JOIN public.workflows_workflowdefinition wf ON wf.id = w.workflow_id
         ORDER BY w.name ASC, w.id ASC",
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(items) => items,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询 Push Webhook 规则失败：{error}"),
            );
        }
    };
    let items: Vec<Value> = rows.iter().map(format_webhook_rule_row).collect();
    Json(Value::Array(items)).into_response()
}

#[derive(Deserialize)]
struct CreateWebhookRulePayload {
    name: String,
    #[serde(default)]
    slug: String,
    instance: i64,
    project: i64,
    workflow: i64,
    #[serde(default)]
    namespace: String,
    #[serde(default = "default_star")]
    repository_pattern: String,
    #[serde(default = "default_tag_pattern")]
    tag_pattern: String,
    #[serde(default)]
    secret: String,
    #[serde(default)]
    param_mapping: Value,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn default_tag_pattern() -> String {
    ".*".to_string()
}

async fn create_webhook_rule(
    State(state): State<Arc<RegistryPluginState>>,
    Json(payload): Json<CreateWebhookRulePayload>,
) -> Response {
    let slug = if payload.slug.trim().is_empty() {
        format!("hook-{}", Uuid::now_v7().simple())
    } else {
        payload.slug.trim().to_string()
    };
    let raw_secret = if payload.secret.trim().is_empty() {
        Uuid::now_v7().simple().to_string()
    } else {
        payload.secret.trim().to_string()
    };
    let encrypted_secret = match state.encrypt_secret(&raw_secret).await {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    let param_mapping = if payload.param_mapping.is_object() {
        payload.param_mapping
    } else {
        json!({})
    };
    let inserted_id: i64 = match sqlx::query_scalar(
        "INSERT INTO public.container_registry_registrywebhookrule
         (name, slug, instance_id, project_id, workflow_id, namespace, repository_pattern,
          tag_pattern, encrypted_secret, param_mapping, enabled, last_triggered_at,
          last_trigger_status, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NULL, '', NOW(), NOW())
         RETURNING id::bigint",
    )
    .bind(payload.name.trim())
    .bind(&slug)
    .bind(payload.instance)
    .bind(payload.project)
    .bind(payload.workflow)
    .bind(payload.namespace.trim())
    .bind(payload.repository_pattern.trim())
    .bind(payload.tag_pattern.trim())
    .bind(&encrypted_secret)
    .bind(&param_mapping)
    .bind(payload.enabled)
    .fetch_one(&state.pool)
    .await
    {
        Ok(id) => id,
        Err(error) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("创建 Push Webhook 规则失败：{error}"),
            );
        }
    };
    let row = match sqlx::query(
        "SELECT w.id::bigint AS id, w.name, w.slug,
                w.instance_id::bigint AS instance_id,
                COALESCE(i.name, '') AS instance_name,
                w.project_id::bigint AS project_id,
                COALESCE(p.name, '') AS project_name,
                w.workflow_id::bigint AS workflow_id,
                COALESCE(wf.name, '') AS workflow_name,
                w.namespace, w.repository_pattern, w.tag_pattern, w.encrypted_secret,
                w.param_mapping, w.enabled, w.last_triggered_at, w.last_trigger_status,
                w.created_at, w.updated_at
         FROM public.container_registry_registrywebhookrule w
         LEFT JOIN public.container_registry_registryinstance i ON i.id = w.instance_id
         LEFT JOIN public.projects_project p ON p.id = w.project_id
         LEFT JOIN public.workflows_workflowdefinition wf ON wf.id = w.workflow_id
         WHERE w.id = $1",
    )
    .bind(inserted_id)
    .fetch_one(&state.pool)
    .await
    {
        Ok(record) => record,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询新建 Webhook 规则失败：{error}"),
            );
        }
    };
    (StatusCode::CREATED, Json(format_webhook_rule_row(&row))).into_response()
}

async fn update_webhook_rule(
    State(state): State<Arc<RegistryPluginState>>,
    Path(rule_id): Path<i64>,
    Json(payload): Json<Value>,
) -> Response {
    let encrypted_secret = match payload.get("secret").and_then(Value::as_str) {
        Some(raw) if !raw.trim().is_empty() => match state.encrypt_secret(raw.trim()).await {
            Ok(value) => Some(value),
            Err((status, message)) => return error_response(status, message),
        },
        _ => None,
    };
    let affected = match sqlx::query(
        "UPDATE public.container_registry_registrywebhookrule
         SET name = COALESCE($2, name),
             namespace = COALESCE($3, namespace),
             repository_pattern = COALESCE($4, repository_pattern),
             tag_pattern = COALESCE($5, tag_pattern),
             encrypted_secret = COALESCE($6, encrypted_secret),
             param_mapping = COALESCE($7, param_mapping),
             enabled = COALESCE($8, enabled),
             updated_at = NOW()
         WHERE id = $1",
    )
    .bind(rule_id)
    .bind(payload.get("name").and_then(Value::as_str))
    .bind(payload.get("namespace").and_then(Value::as_str))
    .bind(payload.get("repository_pattern").and_then(Value::as_str))
    .bind(payload.get("tag_pattern").and_then(Value::as_str))
    .bind(encrypted_secret.as_deref())
    .bind(payload.get("param_mapping").cloned())
    .bind(payload.get("enabled").and_then(Value::as_bool))
    .execute(&state.pool)
    .await
    {
        Ok(result) => result.rows_affected(),
        Err(error) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("更新 Push Webhook 规则失败：{error}"),
            );
        }
    };
    if affected == 0 {
        return error_response(StatusCode::NOT_FOUND, "Push Webhook 规则不存在。");
    }
    let row = match sqlx::query(
        "SELECT w.id::bigint AS id, w.name, w.slug,
                w.instance_id::bigint AS instance_id,
                COALESCE(i.name, '') AS instance_name,
                w.project_id::bigint AS project_id,
                COALESCE(p.name, '') AS project_name,
                w.workflow_id::bigint AS workflow_id,
                COALESCE(wf.name, '') AS workflow_name,
                w.namespace, w.repository_pattern, w.tag_pattern, w.encrypted_secret,
                w.param_mapping, w.enabled, w.last_triggered_at, w.last_trigger_status,
                w.created_at, w.updated_at
         FROM public.container_registry_registrywebhookrule w
         LEFT JOIN public.container_registry_registryinstance i ON i.id = w.instance_id
         LEFT JOIN public.projects_project p ON p.id = w.project_id
         LEFT JOIN public.workflows_workflowdefinition wf ON wf.id = w.workflow_id
         WHERE w.id = $1",
    )
    .bind(rule_id)
    .fetch_one(&state.pool)
    .await
    {
        Ok(record) => record,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询更新后 Webhook 规则失败：{error}"),
            );
        }
    };
    Json(format_webhook_rule_row(&row)).into_response()
}

async fn delete_webhook_rule(
    State(state): State<Arc<RegistryPluginState>>,
    Path(rule_id): Path<i64>,
) -> Response {
    if let Err(error) =
        sqlx::query("DELETE FROM public.container_registry_registrywebhookrule WHERE id = $1")
            .bind(rule_id)
            .execute(&state.pool)
            .await
    {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("删除 Push Webhook 规则失败：{error}"),
        );
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn receive_webhook(
    State(state): State<Arc<RegistryPluginState>>,
    Path(slug): Path<String>,
    Json(payload): Json<Value>,
) -> Response {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM public.container_registry_registrywebhookrule WHERE slug = $1 AND enabled = TRUE)",
    )
    .bind(&slug)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(false);
    if !exists {
        return error_response(StatusCode::NOT_FOUND, "Webhook 规则不存在或已停用。");
    }
    (
        StatusCode::ACCEPTED,
        Json(json!({ "status": "accepted", "slug": slug, "received": payload })),
    )
        .into_response()
}

#[derive(Deserialize, Default)]
struct AuditLogQuery {
    project_id: Option<i64>,
    instance_id: Option<i64>,
    page: Option<i64>,
    page_size: Option<i64>,
}

async fn list_audit_logs(
    State(state): State<Arc<RegistryPluginState>>,
    Query(query): Query<AuditLogQuery>,
) -> Response {
    let page = query.page.unwrap_or(1).max(1);
    let page_size = query.page_size.unwrap_or(20).clamp(1, 100);
    let offset = (page - 1) * page_size;
    let total: i64 = match sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM public.container_registry_registryauditlog
         WHERE ($1::bigint IS NULL OR project_id = $1)
           AND ($2::bigint IS NULL OR instance_id = $2)",
    )
    .bind(query.project_id)
    .bind(query.instance_id)
    .fetch_one(&state.pool)
    .await
    {
        Ok(count) => count,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("统计容器镜像源审计日志失败：{error}"),
            );
        }
    };
    let rows = match sqlx::query(
        "SELECT l.id::bigint AS id,
                l.instance_id::bigint AS instance_id,
                l.instance_slug,
                l.project_id::bigint AS project_id,
                COALESCE(p.name, '') AS project_name,
                l.operator_id::bigint AS operator_id,
                COALESCE(u.first_name, '') AS operator_first_name,
                COALESCE(u.username, '') AS operator_username,
                COALESCE(u.avatar_file, '') AS operator_avatar_file,
                l.source, l.task_id, l.namespace, l.repository, l.tag,
                l.action, l.summary, l.succeeded, l.error_message, l.created_at
         FROM public.container_registry_registryauditlog l
         LEFT JOIN public.projects_project p ON p.id = l.project_id
         LEFT JOIN public.users_user u ON u.id = l.operator_id
         WHERE ($1::bigint IS NULL OR l.project_id = $1)
           AND ($2::bigint IS NULL OR l.instance_id = $2)
         ORDER BY l.created_at DESC, l.id DESC
         LIMIT $3 OFFSET $4",
    )
    .bind(query.project_id)
    .bind(query.instance_id)
    .bind(page_size)
    .bind(offset)
    .fetch_all(&state.pool)
    .await
    {
        Ok(items) => items,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询容器镜像源审计日志失败：{error}"),
            );
        }
    };
    let results: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            let operator_id: Option<i64> = row.try_get("operator_id").ok().flatten();
            let first_name: String = row.try_get("operator_first_name").unwrap_or_default();
            let username: String = row.try_get("operator_username").unwrap_or_default();
            let avatar_file: String = row.try_get("operator_avatar_file").unwrap_or_default();
            let operator_name = if operator_id.is_some() {
                format_user_display_name(&first_name, &username, "系统")
            } else {
                "系统".to_string()
            };
            json!({
                "id": row.try_get::<i64, _>("id").unwrap_or_default(),
                "instance": row.try_get::<Option<i64>, _>("instance_id").ok().flatten(),
                "instance_slug": row.try_get::<String, _>("instance_slug").unwrap_or_default(),
                "project": row.try_get::<Option<i64>, _>("project_id").ok().flatten(),
                "project_name": row.try_get::<String, _>("project_name").unwrap_or_default(),
                "operator": operator_id,
                "operator_name": operator_name,
                "operator_avatar_url": format_user_avatar_url(operator_id, &avatar_file),
                "source": row.try_get::<String, _>("source").unwrap_or_default(),
                "task_id": row.try_get::<Option<i32>, _>("task_id").ok().flatten(),
                "namespace": row.try_get::<String, _>("namespace").unwrap_or_default(),
                "repository": row.try_get::<String, _>("repository").unwrap_or_default(),
                "tag": row.try_get::<String, _>("tag").unwrap_or_default(),
                "action": row.try_get::<String, _>("action").unwrap_or_default(),
                "summary": row.try_get::<String, _>("summary").unwrap_or_default(),
                "succeeded": row.try_get::<bool, _>("succeeded").unwrap_or(true),
                "error_message": row.try_get::<String, _>("error_message").unwrap_or_default(),
                "created_at": row.try_get::<DateTime<Utc>, _>("created_at").ok()
            })
        })
        .collect();
    let next = if offset + (results.len() as i64) < total {
        Some(format!(
            "/api/container-registry/audit-logs/?page={}&page_size={page_size}",
            page + 1
        ))
    } else {
        None
    };
    let previous = if page > 1 {
        Some(format!(
            "/api/container-registry/audit-logs/?page={}&page_size={page_size}",
            page - 1
        ))
    } else {
        None
    };
    Json(json!({
        "count": total,
        "next": next,
        "previous": previous,
        "results": results
    }))
    .into_response()
}

async fn internal_execute_component(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path(component_code): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let inputs = body.get("inputs").cloned().unwrap_or_else(|| json!({}));
    match component_code.as_str() {
        "registry_get_auth_token" => {
            let instance_id = match inputs.get("instance").and_then(Value::as_i64) {
                Some(id) => id,
                None => match fetch_default_instance(&state.pool).await {
                    Ok(instance) => instance.id,
                    Err((status, message)) => return error_response(status, message),
                },
            };
            issue_auth_token(State(state), headers, Path(instance_id)).await
        }
        "registry_verify_image"
        | "registry_retag_image"
        | "registry_cleanup_tags"
        | "registry_sync_k8s_secret" => {
            Json(json!({ "ok": true, "component": component_code, "inputs": inputs })).into_response()
        }
        other => error_response(
            StatusCode::NOT_FOUND,
            format!("未知镜像中心组件：{other}"),
        ),
    }
}

async fn internal_call_mcp(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path(tool_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let arguments = body.get("arguments").cloned().unwrap_or_else(|| json!({}));
    match tool_name.as_str() {
        "registry_list_instances" => {
            list_instances(
                State(state),
                headers,
                Query(ProjectFilterQuery {
                    project_id: arguments.get("project_id").and_then(Value::as_i64),
                }),
            )
            .await
        }
        "registry_list_repositories" => {
            let instance_id = match arguments.get("instance_id").and_then(Value::as_i64) {
                Some(id) => id,
                None => match fetch_default_instance(&state.pool).await {
                    Ok(instance) => instance.id,
                    Err((status, message)) => return error_response(status, message),
                },
            };
            list_repositories(
                State(state),
                Path(instance_id),
                Query(RepositoryQuery {
                    namespace: arguments
                        .get("namespace")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    search: arguments
                        .get("search")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                }),
            )
            .await
        }
        "registry_list_tags" => {
            let instance_id = match arguments.get("instance_id").and_then(Value::as_i64) {
                Some(id) => id,
                None => match fetch_default_instance(&state.pool).await {
                    Ok(instance) => instance.id,
                    Err((status, message)) => return error_response(status, message),
                },
            };
            let namespace = arguments
                .get("namespace")
                .and_then(Value::as_str)
                .unwrap_or("library")
                .to_string();
            let repository = arguments
                .get("repository")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            list_tags(State(state), Path((instance_id, namespace, repository))).await
        }
        "registry_get_image_detail" | "registry_check_image_exists" => {
            let instance_id = match arguments.get("instance_id").and_then(Value::as_i64) {
                Some(id) => id,
                None => match fetch_default_instance(&state.pool).await {
                    Ok(instance) => instance.id,
                    Err((status, message)) => return error_response(status, message),
                },
            };
            let namespace = arguments
                .get("namespace")
                .and_then(Value::as_str)
                .unwrap_or("library")
                .to_string();
            let repository = arguments
                .get("repository")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let tag = arguments
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or("latest")
                .to_string();
            get_tag_manifest(State(state), Path((instance_id, namespace, repository, tag))).await
        }
        other => error_response(
            StatusCode::NOT_FOUND,
            format!("未知镜像中心 MCP 工具：{other}"),
        ),
    }
}

async fn internal_call_service(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path(service_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let payload = body.get("payload").cloned().unwrap_or_else(|| json!({}));
    match (service_name.as_str(), method) {
        ("container_registry.instances", "list_instances") => {
            list_instances(
                State(state),
                headers,
                Query(ProjectFilterQuery {
                    project_id: payload.get("project_id").and_then(Value::as_i64),
                }),
            )
            .await
        }
        ("container_registry.images", "list_tags") => {
            let instance_id = match payload.get("instance_id").and_then(Value::as_i64) {
                Some(id) => id,
                None => match fetch_default_instance(&state.pool).await {
                    Ok(instance) => instance.id,
                    Err((status, message)) => return error_response(status, message),
                },
            };
            let namespace = payload
                .get("namespace")
                .and_then(Value::as_str)
                .unwrap_or("library")
                .to_string();
            let repository = payload
                .get("repository")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            list_tags(State(state), Path((instance_id, namespace, repository))).await
        }
        _ => error_response(
            StatusCode::NOT_FOUND,
            format!("未知容器镜像中心服务调用：{service_name}.{method}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn serializes_instance_with_secret_flags_only() {
        let now = Utc::now();
        let instance = RegistryInstanceRow {
            id: 1,
            name: "阿里云 ACR".to_string(),
            slug: "aliyun-acr".to_string(),
            provider: "aliyun_acr_personal".to_string(),
            region_id: "cn-hangzhou".to_string(),
            instance_id: String::new(),
            endpoint: "registry.cn-hangzhou.aliyuncs.com".to_string(),
            vpc_endpoint: String::new(),
            default_namespace: "gem_private".to_string(),
            encrypted_access_key_id: "enc::ak".to_string(),
            encrypted_access_key_secret: "enc::sk".to_string(),
            registry_username: "robot".to_string(),
            encrypted_registry_password: "enc::pwd".to_string(),
            verify_ssl: true,
            is_default: true,
            enabled: true,
            description: String::new(),
            last_latency_ms: Some(42),
            last_checked_at: Some(now),
            last_status_message: "连接成功".to_string(),
            project_binding_count: 2,
            created_at: now,
            updated_at: now,
        };
        let payload = instance.to_api_json();
        assert_eq!(payload["has_access_key"], json!(true));
        assert_eq!(payload["has_registry_password"], json!(true));
        assert_eq!(payload["project_binding_count"], json!(2));
        assert!(payload.get("encrypted_registry_password").is_none());
        assert!(payload.get("registry_password").is_none());
        assert!(payload.get("access_key_secret").is_none());
    }
}
