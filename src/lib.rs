pub mod adapters;
pub mod aliyun;
pub mod auth;
pub mod cleanup;
pub mod k8s_bridge;
pub mod oci;
pub mod retention;
pub mod webhook;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::{PgPool, Row};
use tower::Layer;
use tower_http::cors::CorsLayer;
use tower_http::normalize_path::{NormalizePath, NormalizePathLayer};
use uuid::Uuid;

use crate::adapters::{PROVIDER_ALIYUN_ENTERPRISE, RegistryAdapter, build_image_uri};
use crate::auth::{
    PERMISSION_DELETE, PERMISSION_MANAGE, PERMISSION_OPERATE, PERMISSION_PULL_TOKEN,
    PERMISSION_VIEW, assert_namespace_allowed, authenticate_caller, authenticate_internal_caller,
    constant_time_equals, fetch_project_binding, filter_allowed_namespaces,
    parse_optional_project_id, parse_optional_project_id_str, require_registry_permission,
    verify_internal_token,
};
use crate::cleanup::{
    CLEANUP_PROVIDER_AUDIT_LOGS, cleanup_providers_json, execute_audit_logs_cleanup,
    preview_audit_logs_cleanup, workflow_spec_docs_json,
};
use crate::k8s_bridge::{
    find_k8s_workloads_using_image, get_k8s_clusters_status, sync_k8s_image_pull_secret,
};
use crate::retention::{execute_retention_policy, fetch_retention_policy_by_id};
use crate::webhook::{
    check_push_filters, evaluate_push_trigger, extract_webhook_token, map_event_params,
    parse_push_webhook_payload, start_host_workflow_task,
};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceRoute {
    ImagesListInstances,
    ImagesListNamespaces,
    ImagesListRepositories,
    ImagesListTags,
    ImagesGetTagDetail,
    AuthGetAuthorizationToken,
}

pub fn resolve_service_route(
    service_name: &str,
    method: &str,
) -> Result<ServiceRoute, (StatusCode, String)> {
    match (service_name, method) {
        ("registry.images", "list_instances") => Ok(ServiceRoute::ImagesListInstances),
        ("registry.images", "list_namespaces") => Ok(ServiceRoute::ImagesListNamespaces),
        ("registry.images", "list_repositories") => Ok(ServiceRoute::ImagesListRepositories),
        ("registry.images", "list_tags") => Ok(ServiceRoute::ImagesListTags),
        ("registry.images", "get_tag_detail") => Ok(ServiceRoute::ImagesGetTagDetail),
        ("registry.auth", "get_authorization_token") => Ok(ServiceRoute::AuthGetAuthorizationToken),
        _ => Err((
            StatusCode::NOT_FOUND,
            format!("未知容器镜像中心服务调用：{service_name}.{method}"),
        )),
    }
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

    pub fn to_service_summary_json(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "slug": self.slug,
            "provider": self.provider,
            "region_id": self.region_id,
            "endpoint": self.endpoint,
            "vpc_endpoint": self.vpc_endpoint,
            "default_namespace": self.default_namespace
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

    pub async fn encrypt_secret(&self, plaintext: &str) -> Result<String, (StatusCode, String)> {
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

    pub async fn decrypt_secret(&self, ciphertext: &str) -> Result<String, (StatusCode, String)> {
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

    #[allow(clippy::too_many_arguments)]
    pub async fn record_audit(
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
        self.record_audit_with_task(
            instance,
            project_id,
            operator_id,
            source,
            None,
            namespace,
            repository,
            tag,
            action,
            summary,
            succeeded,
            error_message,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn record_audit_with_task(
        &self,
        instance: Option<&RegistryInstanceRow>,
        project_id: Option<i64>,
        operator_id: Option<i64>,
        source: &str,
        task_id: Option<i32>,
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
        let truncated_error: String = error_message.chars().take(4096).collect();
        let _ = sqlx::query(
            "INSERT INTO public.container_registry_registryauditlog
             (instance_id, instance_slug, project_id, operator_id, source, task_id,
              namespace, repository, tag, action, summary, succeeded, error_message, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, NOW())",
        )
        .bind(instance_id)
        .bind(instance_slug)
        .bind(project_id)
        .bind(operator_id)
        .bind(source)
        .bind(task_id)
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

fn parse_optional_json_body(bytes: &Bytes) -> Result<Value, (StatusCode, String)> {
    if bytes.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(bytes)
        .map_err(|error| (StatusCode::BAD_REQUEST, format!("请求体 JSON 格式无效：{error}")))
}

fn parse_bool_value(value: Option<&Value>, default_value: bool) -> bool {
    match value {
        None | Some(Value::Null) => default_value,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_i64().unwrap_or(0) != 0,
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                default_value
            } else {
                matches!(
                    trimmed.to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            }
        }
        _ => default_value,
    }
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

const INSTANCE_SELECT_SQL: &str = "SELECT i.id::bigint AS id, i.name, i.slug, i.provider, i.region_id, i.instance_id,
                i.endpoint, i.vpc_endpoint, i.default_namespace, i.encrypted_access_key_id,
                i.encrypted_access_key_secret, i.registry_username, i.encrypted_registry_password,
                i.verify_ssl, i.is_default, i.enabled, i.description, i.last_latency_ms,
                i.last_checked_at, i.last_status_message,
                (SELECT COUNT(*)::bigint FROM public.container_registry_registryprojectnamespacebinding b WHERE b.instance_id = i.id) AS project_binding_count,
                i.created_at, i.updated_at
         FROM public.container_registry_registryinstance i";

pub async fn fetch_instance_by_id(
    pool: &PgPool,
    instance_id: i64,
) -> Result<RegistryInstanceRow, (StatusCode, String)> {
    let sql = format!("{INSTANCE_SELECT_SQL} WHERE i.id = $1");
    let row = sqlx::query(&sql)
        .bind(instance_id)
        .fetch_optional(pool)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询容器镜像源失败：{error}"),
            )
        })?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "指定的容器镜像源实例不存在。".to_string()))?;
    RegistryInstanceRow::from_pg_row(&row).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("解析容器镜像源记录失败：{error}"),
        )
    })
}

pub async fn fetch_default_instance(
    pool: &PgPool,
) -> Result<RegistryInstanceRow, (StatusCode, String)> {
    let sql = format!(
        "{INSTANCE_SELECT_SQL} WHERE i.enabled = TRUE ORDER BY i.is_default DESC, i.id ASC LIMIT 1"
    );
    let row = sqlx::query(&sql)
        .fetch_optional(pool)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询默认镜像源失败：{error}"),
            )
        })?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "尚未配置可用的容器镜像源实例。".to_string()))?;
    RegistryInstanceRow::from_pg_row(&row).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("解析容器镜像源记录失败：{error}"),
        )
    })
}

pub fn extract_instance_reference(payload: &Value) -> String {
    for key in [
        "instance_reference",
        "instance_ref",
        "instance",
        "instance_slug",
        "instance_id",
    ] {
        if let Some(value) = payload.get(key) {
            match value {
                Value::String(text) if !text.trim().is_empty() => {
                    return text.trim().to_string();
                }
                Value::Number(number) => {
                    if let Some(id) = number.as_i64() {
                        return id.to_string();
                    }
                }
                _ => {}
            }
        }
    }
    String::new()
}

pub async fn fetch_instance_by_reference(
    pool: &PgPool,
    reference: &str,
) -> Result<RegistryInstanceRow, (StatusCode, String)> {
    let cleaned = reference.trim();
    if cleaned.is_empty() {
        return fetch_default_instance(pool).await;
    }
    if cleaned.chars().all(|character| character.is_ascii_digit())
        && let Ok(parsed_id) = cleaned.parse::<i64>()
    {
        let sql = format!("{INSTANCE_SELECT_SQL} WHERE i.id = $1 AND i.enabled = TRUE LIMIT 1");
        if let Some(row) = sqlx::query(&sql)
            .bind(parsed_id)
            .fetch_optional(pool)
            .await
            .map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("查询容器镜像源失败：{error}"),
                )
            })?
        {
            return RegistryInstanceRow::from_pg_row(&row).map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("解析容器镜像源记录失败：{error}"),
                )
            });
        }
    }

    let sql = format!(
        "{INSTANCE_SELECT_SQL}
         WHERE i.enabled = TRUE AND (i.slug = $1 OR i.name = $1)
         ORDER BY (i.slug = $1) DESC, i.id ASC
         LIMIT 1"
    );
    let row = sqlx::query(&sql)
        .bind(cleaned)
        .fetch_optional(pool)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询容器镜像源失败：{error}"),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("未找到已启用的容器镜像源：{cleaned}"),
            )
        })?;
    RegistryInstanceRow::from_pg_row(&row).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("解析容器镜像源记录失败：{error}"),
        )
    })
}

async fn resolve_effective_namespace(
    pool: &PgPool,
    explicit_namespace: Option<&str>,
    instance: &RegistryInstanceRow,
    project_id: Option<i64>,
) -> Result<String, (StatusCode, String)> {
    if let Some(raw) = explicit_namespace {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    if let Some(resolved_project_id) = project_id
        && let Some(binding) = fetch_project_binding(pool, resolved_project_id, instance.id).await?
    {
        if !binding.default_namespace.trim().is_empty() {
            return Ok(binding.default_namespace.trim().to_string());
        }
        if let Some(first_pattern) = binding.allowed_namespaces.first()
            && !first_pattern.contains('*')
        {
            return Ok(first_pattern.clone());
        }
    }
    Ok(instance.default_namespace.trim().to_string())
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
            "/_internal/triggers/{trigger_key}/handle",
            post(internal_handle_trigger),
        )
        .route("/_internal/cleanup/providers", get(internal_cleanup_providers))
        .route("/_internal/cleanup/preview", post(internal_cleanup_preview))
        .route("/_internal/cleanup/run", post(internal_cleanup_run))
        .route(
            "/_internal/workflow_spec_docs",
            get(internal_workflow_spec_docs),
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
        .route(
            "/api/container-registry/k8s-integration",
            get(k8s_integration),
        )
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
        .route(
            "/api/container-registry/webhooks/{slug}",
            post(receive_webhook),
        )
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

async fn internal_manifest(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    let manifest: Value = serde_json::from_str(include_str!("../plugin.json"))
        .unwrap_or_else(|_| json!({ "id": "container_registry" }));
    Json(manifest).into_response()
}

async fn internal_hook(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    Json(json!({ "ok": true })).into_response()
}

async fn internal_cleanup_providers(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    Json(cleanup_providers_json()).into_response()
}

async fn internal_cleanup_preview(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    let payload = match parse_optional_json_body(&body) {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    let provider_key = payload
        .get("provider_key")
        .or_else(|| payload.get("key"))
        .and_then(Value::as_str)
        .unwrap_or(CLEANUP_PROVIDER_AUDIT_LOGS);
    if provider_key != CLEANUP_PROVIDER_AUDIT_LOGS {
        return error_response(
            StatusCode::NOT_FOUND,
            format!("未知的数据清理提供器：{provider_key}"),
        );
    }
    let retention_days = payload
        .get("retention_days")
        .and_then(Value::as_i64)
        .unwrap_or(90);
    let keep_min = payload.get("keep_min").and_then(Value::as_i64).unwrap_or(0);
    let max_items = payload
        .get("max_items")
        .and_then(Value::as_i64)
        .unwrap_or(1000);
    match preview_audit_logs_cleanup(&state.pool, retention_days, keep_min, max_items).await {
        Ok(count) => Json(json!({
            "provider_key": CLEANUP_PROVIDER_AUDIT_LOGS,
            "deleted_count": count,
            "estimated_count": count,
            "categories": { CLEANUP_PROVIDER_AUDIT_LOGS: count },
            "total_estimated_count": count
        }))
        .into_response(),
        Err((status, message)) => error_response(status, message),
    }
}

async fn internal_cleanup_run(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    let payload = match parse_optional_json_body(&body) {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    let provider_key = payload
        .get("provider_key")
        .or_else(|| payload.get("key"))
        .and_then(Value::as_str)
        .unwrap_or(CLEANUP_PROVIDER_AUDIT_LOGS);
    if provider_key != CLEANUP_PROVIDER_AUDIT_LOGS {
        return error_response(
            StatusCode::NOT_FOUND,
            format!("未知的数据清理提供器：{provider_key}"),
        );
    }
    let retention_days = payload
        .get("retention_days")
        .and_then(Value::as_i64)
        .unwrap_or(90);
    let keep_min = payload.get("keep_min").and_then(Value::as_i64).unwrap_or(0);
    let batch_size = payload
        .get("batch_size")
        .and_then(Value::as_i64)
        .unwrap_or(200);
    let max_items = payload
        .get("max_items")
        .and_then(Value::as_i64)
        .unwrap_or(1000);
    match execute_audit_logs_cleanup(&state.pool, retention_days, keep_min, batch_size, max_items)
        .await
    {
        Ok(deleted_count) => Json(json!({
            "provider_key": CLEANUP_PROVIDER_AUDIT_LOGS,
            "status": "SUCCEEDED",
            "deleted_count": deleted_count,
            "total_deleted_count": deleted_count,
            "summary": { CLEANUP_PROVIDER_AUDIT_LOGS: deleted_count }
        }))
        .into_response(),
        Err((status, message)) => error_response(status, message),
    }
}

async fn internal_workflow_spec_docs(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    Json(workflow_spec_docs_json()).into_response()
}

async fn internal_handle_trigger(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path(trigger_key): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    if trigger_key != "push" {
        return error_response(
            StatusCode::NOT_FOUND,
            format!("未知容器镜像中心触发器：{trigger_key}"),
        );
    }
    let trigger_headers: BTreeMap<String, String> = serde_json::from_value(
        body.get("headers").cloned().unwrap_or_else(|| json!({})),
    )
    .unwrap_or_default();
    let trigger_body = body.get("body").cloned().unwrap_or_else(|| json!({}));
    let trigger_config = body.get("config").cloned().unwrap_or_else(|| json!({}));
    match evaluate_push_trigger(&trigger_headers, &trigger_body, &trigger_config) {
        Ok(result) => Json(result).into_response(),
        Err((status, message)) => error_response(status, message),
    }
}

#[derive(Deserialize, Default)]
struct ProjectFilterQuery {
    project_id: Option<String>,
}

async fn list_instances(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Query(query): Query<ProjectFilterQuery>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    let project_id = match parse_optional_project_id_str(query.project_id.as_deref()) {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_VIEW, project_id).await
    {
        return error_response(status, message);
    }

    let rows = if let (Some(resolved_project_id), false) = (project_id, caller.is_platform_owner())
    {
        let sql = format!(
            "{INSTANCE_SELECT_SQL}
             INNER JOIN public.container_registry_registryprojectnamespacebinding pb ON pb.instance_id = i.id
             WHERE pb.project_id = $1 AND i.enabled = TRUE
             ORDER BY i.is_default DESC, i.name ASC, i.id ASC"
        );
        sqlx::query(&sql)
            .bind(resolved_project_id)
            .fetch_all(&state.pool)
            .await
    } else {
        let sql = format!(
            "{INSTANCE_SELECT_SQL} ORDER BY i.is_default DESC, i.name ASC, i.id ASC"
        );
        sqlx::query(&sql).fetch_all(&state.pool).await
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
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_MANAGE, None).await
    {
        return error_response(status, message);
    }
    if payload.provider == PROVIDER_ALIYUN_ENTERPRISE && payload.instance_id.trim().is_empty() {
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
                    Some(caller.user_id),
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
    headers: HeaderMap,
    Path(instance_id): Path<i64>,
    Query(query): Query<ProjectFilterQuery>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    let project_id = match parse_optional_project_id_str(query.project_id.as_deref()) {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_VIEW, project_id).await
    {
        return error_response(status, message);
    }
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if project_id.is_some()
        && let Err((status, message)) = assert_namespace_allowed(
            &state.pool,
            caller.is_platform_owner(),
            instance.id,
            &instance.name,
            instance.enabled,
            "",
            project_id,
        )
        .await
    {
        return error_response(status, message);
    }
    Json(instance.to_api_json()).into_response()
}

async fn update_instance(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path(instance_id): Path<i64>,
    Json(payload): Json<Value>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_MANAGE, None).await
    {
        return error_response(status, message);
    }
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
    if provider == PROVIDER_ALIYUN_ENTERPRISE && provider_instance_id.trim().is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "阿里云 ACR 企业版必须填写实例 ID（InstanceId）。",
        );
    }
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
                    Some(caller.user_id),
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
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_MANAGE, None).await
    {
        return error_response(status, message);
    }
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
            Some(caller.user_id),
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
    headers: HeaderMap,
    Path(instance_id): Path<i64>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_VIEW, None).await
    {
        return error_response(status, message);
    }
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let adapter = match RegistryAdapter::load(&state, &instance).await {
        Ok(loaded) => loaded,
        Err((status, message)) => return error_response(status, message),
    };
    match adapter.test_connection().await {
        Ok(result) => {
            let latency_ms = result
                .get("latency_ms")
                .and_then(Value::as_i64)
                .map(|value| value as i32);
            let message: String = result
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("连接成功")
                .chars()
                .take(255)
                .collect();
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
            Json(result).into_response()
        }
        Err((status, message)) => {
            let truncated: String = message.chars().take(255).collect();
            let _ = sqlx::query(
                "UPDATE public.container_registry_registryinstance
                 SET last_checked_at = NOW(), last_status_message = $2, updated_at = NOW()
                 WHERE id = $1",
            )
            .bind(instance.id)
            .bind(&truncated)
            .execute(&state.pool)
            .await;
            error_response(status, message)
        }
    }
}

async fn issue_auth_token(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path(instance_id): Path<i64>,
    Query(query): Query<ProjectFilterQuery>,
    body: Bytes,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    let payload = match parse_optional_json_body(&body) {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    let project_id = match parse_optional_project_id_str(query.project_id.as_deref()) {
        Ok(Some(id)) => Some(id),
        Ok(None) => match parse_optional_project_id(payload.get("project_id")) {
            Ok(id) => id,
            Err((status, message)) => return error_response(status, message),
        },
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_PULL_TOKEN, project_id).await
    {
        return error_response(status, message);
    }
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) = assert_namespace_allowed(
        &state.pool,
        caller.is_platform_owner(),
        instance.id,
        &instance.name,
        instance.enabled,
        "",
        project_id,
    )
    .await
    {
        return error_response(status, message);
    }
    let adapter = match RegistryAdapter::load(&state, &instance).await {
        Ok(loaded) => loaded,
        Err((status, message)) => return error_response(status, message),
    };
    let token_data = match adapter.get_authorization_token().await {
        Ok(result) => result,
        Err((status, message)) => return error_response(status, message),
    };
    let credential_label = if token_data.temporary {
        "临时"
    } else {
        "登录"
    };
    state
        .record_audit(
            Some(&instance),
            project_id,
            Some(caller.user_id),
            "console",
            "",
            "",
            "",
            "auth.issue_token",
            &format!("签发镜像源 {} {}凭据", instance.name, credential_label),
            true,
            "",
        )
        .await;
    Json(json!(token_data)).into_response()
}

async fn list_namespaces(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path(instance_id): Path<i64>,
    Query(query): Query<ProjectFilterQuery>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    let project_id = match parse_optional_project_id_str(query.project_id.as_deref()) {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_VIEW, project_id).await
    {
        return error_response(status, message);
    }
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let adapter = match RegistryAdapter::load(&state, &instance).await {
        Ok(loaded) => loaded,
        Err((status, message)) => return error_response(status, message),
    };
    let all_namespaces = match adapter.list_namespaces().await {
        Ok(items) => items,
        Err((status, message)) => return error_response(status, message),
    };
    let allowed = match filter_allowed_namespaces(
        &state.pool,
        caller.is_platform_owner(),
        instance.id,
        all_namespaces,
        project_id,
    )
    .await
    {
        Ok(items) => items,
        Err((status, message)) => return error_response(status, message),
    };
    let mut default_namespace =
        match resolve_effective_namespace(&state.pool, None, &instance, project_id).await {
            Ok(value) => value,
            Err((status, message)) => return error_response(status, message),
        };
    if default_namespace.is_empty()
        && let Some(first) = allowed.first()
    {
        default_namespace = first.clone();
    }
    Json(json!({
        "namespaces": allowed,
        "default_namespace": default_namespace
    }))
    .into_response()
}

#[derive(Deserialize, Default)]
struct RepositoryQuery {
    namespace: Option<String>,
    search: Option<String>,
    project_id: Option<String>,
}

async fn list_repositories(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path(instance_id): Path<i64>,
    Query(query): Query<RepositoryQuery>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    let project_id = match parse_optional_project_id_str(query.project_id.as_deref()) {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_VIEW, project_id).await
    {
        return error_response(status, message);
    }
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let namespace = match resolve_effective_namespace(
        &state.pool,
        query.namespace.as_deref(),
        &instance,
        project_id,
    )
    .await
    {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) = assert_namespace_allowed(
        &state.pool,
        caller.is_platform_owner(),
        instance.id,
        &instance.name,
        instance.enabled,
        &namespace,
        project_id,
    )
    .await
    {
        return error_response(status, message);
    }
    let adapter = match RegistryAdapter::load(&state, &instance).await {
        Ok(loaded) => loaded,
        Err((status, message)) => return error_response(status, message),
    };
    let items = match adapter
        .list_repositories(&namespace, query.search.as_deref().unwrap_or(""))
        .await
    {
        Ok(records) => records,
        Err((status, message)) => return error_response(status, message),
    };
    Json(json!({
        "namespace": namespace,
        "items": items
    }))
    .into_response()
}

#[derive(Deserialize, Default)]
struct TagListQuery {
    project_id: Option<String>,
    include_k8s: Option<String>,
}

async fn list_tags(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path((instance_id, namespace, repository)): Path<(i64, String, String)>,
    Query(query): Query<TagListQuery>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    let project_id = match parse_optional_project_id_str(query.project_id.as_deref()) {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_VIEW, project_id).await
    {
        return error_response(status, message);
    }
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) = assert_namespace_allowed(
        &state.pool,
        caller.is_platform_owner(),
        instance.id,
        &instance.name,
        instance.enabled,
        &namespace,
        project_id,
    )
    .await
    {
        return error_response(status, message);
    }
    let adapter = match RegistryAdapter::load(&state, &instance).await {
        Ok(loaded) => loaded,
        Err((status, message)) => return error_response(status, message),
    };
    let mut tags = match adapter.list_tags(&namespace, &repository).await {
        Ok(items) => items,
        Err((status, message)) => return error_response(status, message),
    };
    let include_k8s = !matches!(
        query
            .include_k8s
            .as_deref()
            .unwrap_or("true")
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "0" | "false" | "no"
    );
    let (k8s_available, _) = get_k8s_clusters_status(&state, Some(&headers)).await;
    if include_k8s && k8s_available {
        let image_prefix = format!("/{namespace}/{repository}:");
        let all_references =
            find_k8s_workloads_using_image(&state, Some(&headers), &image_prefix).await;
        let mut references_by_tag: HashMap<String, Vec<Value>> = HashMap::new();
        for reference in all_references {
            if let Some(images) = reference.get("images").and_then(Value::as_array) {
                for image_value in images {
                    if let Some(image_text) = image_value.as_str()
                        && image_text.contains(&image_prefix)
                        && let Some((_, raw_tag)) = image_text.rsplit_once(':')
                    {
                        let matched_tag = raw_tag.split('@').next().unwrap_or("").to_string();
                        if !matched_tag.is_empty() {
                            references_by_tag
                                .entry(matched_tag)
                                .or_default()
                                .push(reference.clone());
                        }
                    }
                }
            }
        }
        for item in &mut tags {
            if let Some(references) = references_by_tag.remove(&item.tag) {
                item.locked_by_k8s = !references.is_empty();
                item.k8s_references = references;
            }
        }
    }
    Json(json!({
        "namespace": namespace,
        "repository": repository,
        "k8s_available": k8s_available,
        "items": tags
    }))
    .into_response()
}

async fn get_tag_manifest(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path((instance_id, namespace, repository, tag)): Path<(i64, String, String, String)>,
    Query(query): Query<ProjectFilterQuery>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    let project_id = match parse_optional_project_id_str(query.project_id.as_deref()) {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_VIEW, project_id).await
    {
        return error_response(status, message);
    }
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) = assert_namespace_allowed(
        &state.pool,
        caller.is_platform_owner(),
        instance.id,
        &instance.name,
        instance.enabled,
        &namespace,
        project_id,
    )
    .await
    {
        return error_response(status, message);
    }
    let adapter = match RegistryAdapter::load(&state, &instance).await {
        Ok(loaded) => loaded,
        Err((status, message)) => return error_response(status, message),
    };
    let mut detail = match adapter.get_tag_detail(&namespace, &repository, &tag).await {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    let k8s_references = find_k8s_workloads_using_image(
        &state,
        Some(&headers),
        &format!("/{namespace}/{repository}:{tag}"),
    )
    .await;
    let locked_by_k8s = !k8s_references.is_empty();
    if let Some(object) = detail.as_object_mut() {
        object.insert("k8s_references".to_string(), Value::Array(k8s_references));
        object.insert("locked_by_k8s".to_string(), Value::Bool(locked_by_k8s));
    }
    Json(detail).into_response()
}

#[derive(Deserialize, Default)]
struct DeleteTagQuery {
    project_id: Option<String>,
    force: Option<String>,
}

async fn delete_tag(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path((instance_id, namespace, repository, tag)): Path<(i64, String, String, String)>,
    Query(query): Query<DeleteTagQuery>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    let project_id = match parse_optional_project_id_str(query.project_id.as_deref()) {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_DELETE, project_id).await
    {
        return error_response(status, message);
    }
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) = assert_namespace_allowed(
        &state.pool,
        caller.is_platform_owner(),
        instance.id,
        &instance.name,
        instance.enabled,
        &namespace,
        project_id,
    )
    .await
    {
        return error_response(status, message);
    }
    let force = matches!(
        query
            .force
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    );
    if !force {
        let active_references = find_k8s_workloads_using_image(
            &state,
            Some(&headers),
            &format!("/{namespace}/{repository}:{tag}"),
        )
        .await;
        if !active_references.is_empty() {
            let labels = active_references
                .iter()
                .take(5)
                .map(|reference| {
                    format!(
                        "{}/{}/{}",
                        reference
                            .get("cluster_slug")
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                        reference
                            .get("namespace")
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                        reference.get("name").and_then(Value::as_str).unwrap_or("")
                    )
                })
                .collect::<Vec<String>>()
                .join(", ");
            return error_response(
                StatusCode::CONFLICT,
                format!(
                    "防误删保护：镜像 {namespace}/{repository}:{tag} 正在被 Kubernetes 工作负载使用（{labels}），禁止直接删除。"
                ),
            );
        }
    }
    let adapter = match RegistryAdapter::load(&state, &instance).await {
        Ok(loaded) => loaded,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) = adapter.delete_tag(&namespace, &repository, &tag).await {
        return error_response(status, message);
    }
    state
        .record_audit(
            Some(&instance),
            project_id,
            Some(caller.user_id),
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

async fn retag_image(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path((instance_id, namespace, repository, tag)): Path<(i64, String, String, String)>,
    Query(query): Query<ProjectFilterQuery>,
    Json(payload): Json<Value>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    let project_id = match parse_optional_project_id_str(query.project_id.as_deref()) {
        Ok(Some(id)) => Some(id),
        Ok(None) => match parse_optional_project_id(payload.get("project_id")) {
            Ok(id) => id,
            Err((status, message)) => return error_response(status, message),
        },
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_OPERATE, project_id).await
    {
        return error_response(status, message);
    }
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) = assert_namespace_allowed(
        &state.pool,
        caller.is_platform_owner(),
        instance.id,
        &instance.name,
        instance.enabled,
        &namespace,
        project_id,
    )
    .await
    {
        return error_response(status, message);
    }
    let target_tag = payload
        .get("target_tag")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if target_tag.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "请填写目标 Tag 名称。");
    }
    let adapter = match RegistryAdapter::load(&state, &instance).await {
        Ok(loaded) => loaded,
        Err((status, message)) => return error_response(status, message),
    };
    let result = match adapter
        .retag_image(&namespace, &repository, &tag, target_tag)
        .await
    {
        Ok(outcome) => outcome,
        Err((status, message)) => return error_response(status, message),
    };
    state
        .record_audit(
            Some(&instance),
            project_id,
            Some(caller.user_id),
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
    (StatusCode::CREATED, Json(result)).into_response()
}

async fn sync_k8s_secret(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path(instance_id): Path<i64>,
    Query(query): Query<ProjectFilterQuery>,
    Json(payload): Json<Value>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    let project_id = match parse_optional_project_id_str(query.project_id.as_deref()) {
        Ok(Some(id)) => Some(id),
        Ok(None) => match parse_optional_project_id(payload.get("project_id")) {
            Ok(id) => id,
            Err((status, message)) => return error_response(status, message),
        },
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_OPERATE, project_id).await
    {
        return error_response(status, message);
    }
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) = assert_namespace_allowed(
        &state.pool,
        caller.is_platform_owner(),
        instance.id,
        &instance.name,
        instance.enabled,
        "",
        project_id,
    )
    .await
    {
        return error_response(status, message);
    }
    let cluster_reference = match payload.get("cluster") {
        Some(Value::String(text)) => text.trim().to_string(),
        Some(Value::Number(number)) => number.to_string(),
        _ => String::new(),
    };
    if cluster_reference.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "请选择目标 Kubernetes 集群。");
    }
    let namespace = payload
        .get("namespace")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("default");
    let secret_name = payload
        .get("secret_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("aliyun");
    let use_vpc = parse_bool_value(payload.get("use_vpc"), false);

    let result = match sync_k8s_image_pull_secret(
        &state,
        Some(&headers),
        &instance,
        &cluster_reference,
        namespace,
        secret_name,
        use_vpc,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err((status, message)) => return error_response(status, message),
    };
    let resolved_cluster = result
        .get("cluster")
        .and_then(Value::as_str)
        .unwrap_or(&cluster_reference);
    state
        .record_audit(
            Some(&instance),
            project_id,
            Some(caller.user_id),
            "console",
            namespace,
            "",
            "",
            "k8s.sync_pull_secret",
            &format!("同步镜像拉取密钥 {secret_name} 至 K8s 集群 {resolved_cluster} / {namespace}"),
            true,
            "",
        )
        .await;
    Json(result).into_response()
}

async fn k8s_integration(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_VIEW, None).await
    {
        return error_response(status, message);
    }
    let (k8s_available, clusters) = get_k8s_clusters_status(&state, Some(&headers)).await;
    Json(json!({
        "k8s_available": k8s_available,
        "clusters": clusters
    }))
    .into_response()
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
    headers: HeaderMap,
    Query(query): Query<ProjectFilterQuery>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    let project_id = match parse_optional_project_id_str(query.project_id.as_deref()) {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_VIEW, project_id).await
    {
        return error_response(status, message);
    }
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
    .bind(project_id)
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
    headers: HeaderMap,
    Json(payload): Json<CreateBindingPayload>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_MANAGE, None).await
    {
        return error_response(status, message);
    }
    let mut cleaned = Vec::new();
    let mut seen = HashSet::new();
    for item in payload.allowed_namespaces {
        let trimmed = item.trim().to_string();
        if !trimmed.is_empty() && seen.insert(trimmed.clone()) {
            cleaned.push(trimmed);
        }
    }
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
    let formatted = format_binding_row(&row);
    let project_name = formatted
        .get("project_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let instance_record = fetch_instance_by_id(&state.pool, payload.instance)
        .await
        .ok();
    state
        .record_audit(
            instance_record.as_ref(),
            Some(payload.project),
            Some(caller.user_id),
            "console",
            "",
            "",
            "",
            "binding.create",
            &format!("授权项目 {project_name} 访问命名空间 {}", cleaned.join(", ")),
            true,
            "",
        )
        .await;
    (StatusCode::CREATED, Json(formatted)).into_response()
}

async fn delete_binding(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path(binding_id): Path<i64>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_MANAGE, None).await
    {
        return error_response(status, message);
    }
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
    headers: HeaderMap,
    Query(query): Query<InstanceFilterQuery>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_VIEW, None).await
    {
        return error_response(status, message);
    }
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
    headers: HeaderMap,
    Json(payload): Json<CreateRetentionPayload>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_MANAGE, None).await
    {
        return error_response(status, message);
    }
    let cleaned_patterns: Vec<String> = payload
        .protected_tag_patterns
        .into_iter()
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
        .collect();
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
    .bind(json!(cleaned_patterns))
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
    headers: HeaderMap,
    Path(policy_id): Path<i64>,
    Json(payload): Json<Value>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_MANAGE, None).await
    {
        return error_response(status, message);
    }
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
    .bind(
        payload
            .get("keep_last_count")
            .and_then(Value::as_i64)
            .map(|value| value as i32),
    )
    .bind(
        payload
            .get("keep_days")
            .and_then(Value::as_i64)
            .map(|value| value as i32),
    )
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
    headers: HeaderMap,
    Path(policy_id): Path<i64>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_MANAGE, None).await
    {
        return error_response(status, message);
    }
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
    headers: HeaderMap,
    Path(policy_id): Path<i64>,
    body: Bytes,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    let payload = match parse_optional_json_body(&body) {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    let dry_run = parse_bool_value(payload.get("dry_run"), true);
    let required_permission = if dry_run {
        PERMISSION_VIEW
    } else {
        PERMISSION_DELETE
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, required_permission, None).await
    {
        return error_response(status, message);
    }
    let (policy, instance) = match fetch_retention_policy_by_id(&state, policy_id).await {
        Ok(pair) => pair,
        Err((status, message)) => return error_response(status, message),
    };
    match execute_retention_policy(
        &state,
        &policy,
        &instance,
        dry_run,
        Some(caller.user_id),
        "console",
        None,
        Some(&headers),
    )
    .await
    {
        Ok(result) => Json(result).into_response(),
        Err((status, message)) => error_response(status, message),
    }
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

async fn list_webhook_rules(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_VIEW, None).await
    {
        return error_response(status, message);
    }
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
    headers: HeaderMap,
    Json(payload): Json<CreateWebhookRulePayload>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_MANAGE, None).await
    {
        return error_response(status, message);
    }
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
    headers: HeaderMap,
    Path(rule_id): Path<i64>,
    Json(payload): Json<Value>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_MANAGE, None).await
    {
        return error_response(status, message);
    }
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
    headers: HeaderMap,
    Path(rule_id): Path<i64>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_MANAGE, None).await
    {
        return error_response(status, message);
    }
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

#[derive(Deserialize, Default)]
struct WebhookReceiveQuery {
    token: Option<String>,
}

async fn receive_webhook(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Query(query): Query<WebhookReceiveQuery>,
    Json(payload): Json<Value>,
) -> Response {
    let row = match sqlx::query(
        "SELECT w.id::bigint AS id, w.slug, w.instance_id::bigint AS instance_id,
                w.project_id::bigint AS project_id, w.workflow_id::bigint AS workflow_id,
                w.namespace, w.repository_pattern, w.tag_pattern, w.encrypted_secret,
                w.param_mapping,
                COALESCE(wf.name, '') AS workflow_name,
                wf.created_by_id::bigint AS workflow_created_by_id
         FROM public.container_registry_registrywebhookrule w
         LEFT JOIN public.workflows_workflowdefinition wf ON wf.id = w.workflow_id
         WHERE w.slug = $1 AND w.enabled = TRUE
         LIMIT 1",
    )
    .bind(&slug)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(Some(record)) => record,
        Ok(None) => return error_response(StatusCode::NOT_FOUND, "Webhook 规则不存在或已停用。"),
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询 Webhook 规则失败：{error}"),
            );
        }
    };

    let rule_id: i64 = row.try_get("id").unwrap_or_default();
    let instance_id: i64 = row.try_get("instance_id").unwrap_or_default();
    let project_id: i64 = row.try_get("project_id").unwrap_or_default();
    let workflow_id: i64 = row.try_get("workflow_id").unwrap_or_default();
    let rule_namespace: String = row.try_get("namespace").unwrap_or_default();
    let repository_pattern: String = row
        .try_get("repository_pattern")
        .unwrap_or_else(|_| "*".to_string());
    let tag_pattern: String = row
        .try_get("tag_pattern")
        .unwrap_or_else(|_| ".*".to_string());
    let encrypted_secret: String = row.try_get("encrypted_secret").unwrap_or_default();
    let param_mapping: Value = row.try_get("param_mapping").unwrap_or_else(|_| json!({}));
    let workflow_name: String = row.try_get("workflow_name").unwrap_or_default();
    let workflow_created_by_id: Option<i64> =
        row.try_get("workflow_created_by_id").ok().flatten();

    if !encrypted_secret.is_empty() {
        let expected_secret = match state.decrypt_secret(&encrypted_secret).await {
            Ok(secret) => secret,
            Err((status, message)) => return error_response(status, message),
        };
        let provided_secret = extract_webhook_token(&headers, query.token.as_deref());
        if !expected_secret.is_empty()
            && (provided_secret.is_empty()
                || !constant_time_equals(&provided_secret, &expected_secret))
        {
            return error_response(StatusCode::FORBIDDEN, "Webhook 校验令牌无效。");
        }
    }

    let event = parse_push_webhook_payload(&payload, &rule_namespace);
    match check_push_filters(&rule_namespace, &repository_pattern, &tag_pattern, &event) {
        Ok(Some(reason)) => {
            return Json(json!({ "status": "ignored", "reason": reason })).into_response();
        }
        Err((status, message)) => return error_response(status, message),
        Ok(None) => {}
    }

    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let image_ref = build_image_uri(
        &instance,
        &event.namespace,
        &event.repository,
        &event.tag,
        false,
    );
    let mut event_vars = Map::new();
    event_vars.insert("image_ref".to_string(), json!(image_ref));
    event_vars.insert("namespace".to_string(), json!(event.namespace));
    event_vars.insert("repository".to_string(), json!(event.repository));
    event_vars.insert("tag".to_string(), json!(event.tag));
    event_vars.insert("digest".to_string(), json!(event.digest));
    let workflow_params = map_event_params(&event_vars, &param_mapping);

    let task_name = format!("[镜像推送] {}:{}", event.repository, event.tag);
    match start_host_workflow_task(
        &state,
        workflow_id,
        workflow_created_by_id,
        &task_name,
        workflow_params,
        &slug,
        &image_ref,
    )
    .await
    {
        Ok(task_id) => {
            let status_text = format!("已触发任务 #{task_id}");
            let _ = sqlx::query(
                "UPDATE public.container_registry_registrywebhookrule
                 SET last_triggered_at = NOW(), last_trigger_status = $2, updated_at = NOW()
                 WHERE id = $1",
            )
            .bind(rule_id)
            .bind(&status_text)
            .execute(&state.pool)
            .await;
            state
                .record_audit_with_task(
                    Some(&instance),
                    Some(project_id),
                    workflow_created_by_id,
                    "webhook",
                    i32::try_from(task_id).ok().filter(|id| *id > 0),
                    &event.namespace,
                    &event.repository,
                    &event.tag,
                    "webhook.trigger_workflow",
                    &format!("Push Webhook 触发工作流 {workflow_name}（任务 #{task_id}）"),
                    true,
                    "",
                )
                .await;
            (
                StatusCode::CREATED,
                Json(json!({
                    "status": "triggered",
                    "task_id": task_id,
                    "image_ref": image_ref,
                    "error": ""
                })),
            )
                .into_response()
        }
        Err(error_text) => {
            let status_text: String = format!("触发失败：{error_text}").chars().take(255).collect();
            let _ = sqlx::query(
                "UPDATE public.container_registry_registrywebhookrule
                 SET last_triggered_at = NOW(), last_trigger_status = $2, updated_at = NOW()
                 WHERE id = $1",
            )
            .bind(rule_id)
            .bind(&status_text)
            .execute(&state.pool)
            .await;
            state
                .record_audit(
                    Some(&instance),
                    Some(project_id),
                    workflow_created_by_id,
                    "webhook",
                    &event.namespace,
                    &event.repository,
                    &event.tag,
                    "webhook.trigger_workflow",
                    &format!("Push Webhook 触发工作流 {workflow_name} 失败"),
                    false,
                    &error_text,
                )
                .await;
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "status": "failed",
                    "task_id": null,
                    "image_ref": image_ref,
                    "error": error_text
                })),
            )
                .into_response()
        }
    }
}

#[derive(Deserialize, Default)]
struct AuditLogQuery {
    project_id: Option<String>,
    instance_id: Option<i64>,
    page: Option<i64>,
    page_size: Option<i64>,
}

async fn list_audit_logs(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Query(query): Query<AuditLogQuery>,
) -> Response {
    let caller = match authenticate_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    let project_id = match parse_optional_project_id_str(query.project_id.as_deref()) {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_VIEW, project_id).await
    {
        return error_response(status, message);
    }
    let page = query.page.unwrap_or(1).max(1);
    let page_size = query.page_size.unwrap_or(20).clamp(1, 100);
    let offset = (page - 1) * page_size;
    let total: i64 = match sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM public.container_registry_registryauditlog
         WHERE ($1::bigint IS NULL OR project_id = $1)
           AND ($2::bigint IS NULL OR instance_id = $2)",
    )
    .bind(project_id)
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
    .bind(project_id)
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

fn extract_context_i64(context: &Value, keys: &[&str]) -> Option<i64> {
    for key in keys {
        if let Some(value) = context.get(*key) {
            if let Some(id) = value.as_i64() {
                return Some(id);
            }
            if let Some(text) = value.as_str()
                && let Ok(parsed) = text.trim().parse::<i64>()
            {
                return Some(parsed);
            }
        }
    }
    None
}

async fn resolve_component_operator_owner(
    pool: &PgPool,
    operator_id: Option<i64>,
    context: &Value,
) -> bool {
    if let Some(role) = context
        .get("platform_role")
        .or_else(|| context.get("role"))
        .and_then(Value::as_str)
        && matches!(
            role.trim().to_ascii_uppercase().as_str(),
            "OWNER" | "SUPER_ADMIN" | "SUPERADMIN"
        )
    {
        return true;
    }
    let Some(user_id) = operator_id else {
        return false;
    };
    sqlx::query_scalar::<_, bool>(
        "SELECT COALESCE(is_superuser OR UPPER(platform_role) = 'OWNER', FALSE)
         FROM public.users_user
         WHERE id = $1
         LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .unwrap_or(false)
}

async fn internal_execute_component(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path(component_code): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    let inputs = body.get("inputs").cloned().unwrap_or_else(|| json!({}));
    let context = body.get("context").cloned().unwrap_or_else(|| json!({}));
    let project_id = extract_context_i64(&context, &["project_id", "tn_project_id"]);
    let operator_id = extract_context_i64(
        &context,
        &["operator_id", "created_by_id", "user_id", "tn_operator_id"],
    );
    let task_id = extract_context_i64(&context, &["task_id", "tn_task_id"])
        .and_then(|id| i32::try_from(id).ok());
    let is_owner = resolve_component_operator_owner(&state.pool, operator_id, &context).await;

    match component_code.as_str() {
        "registry_get_auth_token" => {
            let reference = extract_instance_reference(&inputs);
            let instance = match fetch_instance_by_reference(&state.pool, &reference).await {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            if let Err((status, message)) = assert_namespace_allowed(
                &state.pool,
                is_owner,
                instance.id,
                &instance.name,
                instance.enabled,
                "",
                project_id,
            )
            .await
            {
                return error_response(status, message);
            }
            let adapter = match RegistryAdapter::load(&state, &instance).await {
                Ok(loaded) => loaded,
                Err((status, message)) => return error_response(status, message),
            };
            let token_data = match adapter.get_authorization_token().await {
                Ok(result) => result,
                Err((status, message)) => return error_response(status, message),
            };
            state
                .record_audit_with_task(
                    Some(&instance),
                    project_id,
                    operator_id,
                    "workflow",
                    task_id,
                    "",
                    "",
                    "",
                    "workflow.get_auth_token",
                    &format!("工作流签发镜像源 {} 登录凭据", instance.name),
                    true,
                    "",
                )
                .await;
            Json(json!({
                "ok": true,
                "outputs": {
                    "endpoint": token_data.endpoint,
                    "vpc_endpoint": token_data.vpc_endpoint,
                    "username": token_data.username,
                    "token": token_data.token,
                    "expires_at": token_data.expires_at,
                    "temporary": token_data.temporary
                }
            }))
            .into_response()
        }
        "registry_verify_image" => {
            let reference = extract_instance_reference(&inputs);
            let instance = match fetch_instance_by_reference(&state.pool, &reference).await {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let namespace = inputs
                .get("namespace")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or(instance.default_namespace.trim())
                .to_string();
            let repository = inputs
                .get("repository")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let tag = inputs
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if namespace.is_empty() || repository.is_empty() || tag.is_empty() {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "必须提供命名空间、仓库名称与 Tag。",
                );
            }
            if let Err((status, message)) = assert_namespace_allowed(
                &state.pool,
                is_owner,
                instance.id,
                &instance.name,
                instance.enabled,
                &namespace,
                project_id,
            )
            .await
            {
                return error_response(status, message);
            }
            let adapter = match RegistryAdapter::load(&state, &instance).await {
                Ok(loaded) => loaded,
                Err((status, message)) => return error_response(status, message),
            };
            let detail = match adapter.get_tag_detail(&namespace, &repository, &tag).await {
                Ok(value) => value,
                Err((status, message)) => return error_response(status, message),
            };
            let platforms: Vec<String> = detail
                .get("platforms")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let required_platform = inputs
                .get("required_platform")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if !required_platform.is_empty()
                && !platforms.is_empty()
                && !platforms.iter().any(|item| item == required_platform)
            {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "镜像架构校验未通过：要求 {required_platform}，实际包含 {}。",
                        platforms.join(", ")
                    ),
                );
            }
            let fail_on_high_cve = parse_bool_value(inputs.get("fail_on_high_cve"), false);
            if fail_on_high_cve
                && let Some(high_count) = detail
                    .get("scan_summary")
                    .and_then(|summary| summary.get("high"))
                    .and_then(Value::as_i64)
                && high_count > 0
            {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    format!("安全门禁拦截：镜像存在 {high_count} 个高危漏洞。"),
                );
            }
            let platforms_json =
                serde_json::to_string(&platforms).unwrap_or_else(|_| "[]".to_string());
            Json(json!({
                "ok": true,
                "outputs": {
                    "image_uri": detail.get("image_uri").and_then(Value::as_str).unwrap_or(""),
                    "digest": detail.get("digest").and_then(Value::as_str).unwrap_or(""),
                    "size_bytes": detail.get("size_bytes").and_then(Value::as_u64).unwrap_or(0),
                    "platforms": platforms_json
                }
            }))
            .into_response()
        }
        "registry_retag_image" => {
            let reference = extract_instance_reference(&inputs);
            let instance = match fetch_instance_by_reference(&state.pool, &reference).await {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let namespace = inputs
                .get("namespace")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or(instance.default_namespace.trim())
                .to_string();
            let repository = inputs
                .get("repository")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let source_tag = inputs
                .get("source_tag")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let target_tag = inputs
                .get("target_tag")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if namespace.is_empty()
                || repository.is_empty()
                || source_tag.is_empty()
                || target_tag.is_empty()
            {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "请完整填写命名空间、仓库名称、源 Tag 与目标 Tag。",
                );
            }
            if let Err((status, message)) = assert_namespace_allowed(
                &state.pool,
                is_owner,
                instance.id,
                &instance.name,
                instance.enabled,
                &namespace,
                project_id,
            )
            .await
            {
                return error_response(status, message);
            }
            let adapter = match RegistryAdapter::load(&state, &instance).await {
                Ok(loaded) => loaded,
                Err((status, message)) => return error_response(status, message),
            };
            let result = match adapter
                .retag_image(&namespace, &repository, &source_tag, &target_tag)
                .await
            {
                Ok(outcome) => outcome,
                Err((status, message)) => return error_response(status, message),
            };
            state
                .record_audit_with_task(
                    Some(&instance),
                    project_id,
                    operator_id,
                    "workflow",
                    task_id,
                    &namespace,
                    &repository,
                    &target_tag,
                    "workflow.retag",
                    &format!("工作流零下载 Retag：{namespace}/{repository}:{source_tag} -> {target_tag}"),
                    true,
                    "",
                )
                .await;
            Json(json!({
                "ok": true,
                "outputs": {
                    "target_image_uri": result.get("target_image_uri").and_then(Value::as_str).unwrap_or(""),
                    "digest": result.get("digest").and_then(Value::as_str).unwrap_or("")
                }
            }))
            .into_response()
        }
        "registry_cleanup_tags" => {
            let policy_id = match inputs.get("policy_id") {
                Some(Value::Number(number)) => number.as_i64(),
                Some(Value::String(text)) => text.trim().parse::<i64>().ok(),
                _ => None,
            };
            let Some(resolved_policy_id) = policy_id else {
                return error_response(StatusCode::BAD_REQUEST, "清理策略 ID 必须是有效整数。");
            };
            let dry_run = parse_bool_value(inputs.get("dry_run"), true);
            let (policy, instance) =
                match fetch_retention_policy_by_id(&state, resolved_policy_id).await {
                    Ok(pair) => pair,
                    Err((status, message)) => return error_response(status, message),
                };
            let result = match execute_retention_policy(
                &state,
                &policy,
                &instance,
                dry_run,
                operator_id,
                "workflow",
                task_id,
                None,
            )
            .await
            {
                Ok(outcome) => outcome,
                Err((status, message)) => return error_response(status, message),
            };
            let candidate_count = result
                .get("candidates")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            Json(json!({
                "ok": true,
                "outputs": {
                    "summary": result.get("summary").and_then(Value::as_str).unwrap_or(""),
                    "candidate_count": candidate_count
                }
            }))
            .into_response()
        }
        "registry_sync_k8s_secret" => {
            let reference = extract_instance_reference(&inputs);
            let instance = match fetch_instance_by_reference(&state.pool, &reference).await {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let cluster_reference = match inputs.get("cluster") {
                Some(Value::String(text)) => text.trim().to_string(),
                Some(Value::Number(number)) => number.to_string(),
                _ => String::new(),
            };
            if cluster_reference.is_empty() {
                return error_response(StatusCode::BAD_REQUEST, "必须指定目标 Kubernetes 集群。");
            }
            let namespace = inputs
                .get("namespace")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or("default");
            let secret_name = inputs
                .get("secret_name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or("aliyun");
            let use_vpc = parse_bool_value(inputs.get("use_vpc"), false);
            let result = match sync_k8s_image_pull_secret(
                &state,
                None,
                &instance,
                &cluster_reference,
                namespace,
                secret_name,
                use_vpc,
            )
            .await
            {
                Ok(outcome) => outcome,
                Err((status, message)) => return error_response(status, message),
            };
            let resolved_cluster = result
                .get("cluster")
                .and_then(Value::as_str)
                .unwrap_or(&cluster_reference);
            let operation = result
                .get("operation")
                .and_then(Value::as_str)
                .unwrap_or("updated");
            state
                .record_audit_with_task(
                    Some(&instance),
                    project_id,
                    operator_id,
                    "workflow",
                    task_id,
                    namespace,
                    "",
                    "",
                    "workflow.sync_k8s_secret",
                    &format!("工作流同步 PullSecret {secret_name} 至集群 {resolved_cluster}/{namespace}"),
                    true,
                    "",
                )
                .await;
            Json(json!({
                "ok": true,
                "outputs": {
                    "operation": operation
                }
            }))
            .into_response()
        }
        other => error_response(StatusCode::NOT_FOUND, format!("未知镜像中心组件：{other}")),
    }
}

async fn internal_call_mcp(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path(tool_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let caller = match authenticate_internal_caller(&headers, &state.internal_token) {
        Ok(identity) => identity,
        Err((status, message)) => return error_response(status, message),
    };
    let arguments = body.get("arguments").cloned().unwrap_or_else(|| json!({}));
    let project_id = match parse_optional_project_id(arguments.get("project_id")) {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_registry_permission(&state.pool, &caller, PERMISSION_VIEW, project_id).await
    {
        return error_response(status, message);
    }

    match tool_name.as_str() {
        "registry_list_instances" => {
            let rows = if let (Some(resolved_project_id), false) =
                (project_id, caller.is_platform_owner())
            {
                let sql = format!(
                    "{INSTANCE_SELECT_SQL}
                     INNER JOIN public.container_registry_registryprojectnamespacebinding pb ON pb.instance_id = i.id
                     WHERE pb.project_id = $1 AND i.enabled = TRUE
                     ORDER BY i.is_default DESC, i.name ASC, i.id ASC"
                );
                sqlx::query(&sql)
                    .bind(resolved_project_id)
                    .fetch_all(&state.pool)
                    .await
            } else {
                let sql = format!(
                    "{INSTANCE_SELECT_SQL} WHERE i.enabled = TRUE ORDER BY i.is_default DESC, i.name ASC, i.id ASC"
                );
                sqlx::query(&sql).fetch_all(&state.pool).await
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
            let mut instances = Vec::with_capacity(rows.len());
            for row in rows {
                match RegistryInstanceRow::from_pg_row(&row) {
                    Ok(instance) => instances.push(instance.to_service_summary_json()),
                    Err(error) => {
                        return error_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("解析容器镜像源列表失败：{error}"),
                        );
                    }
                }
            }
            Json(json!({ "instances": instances })).into_response()
        }
        "registry_list_repositories" => {
            let reference = extract_instance_reference(&arguments);
            let instance = match fetch_instance_by_reference(&state.pool, &reference).await {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let namespace = match resolve_effective_namespace(
                &state.pool,
                arguments.get("namespace").and_then(Value::as_str),
                &instance,
                project_id,
            )
            .await
            {
                Ok(value) => value,
                Err((status, message)) => return error_response(status, message),
            };
            if let Err((status, message)) = assert_namespace_allowed(
                &state.pool,
                caller.is_platform_owner(),
                instance.id,
                &instance.name,
                instance.enabled,
                &namespace,
                project_id,
            )
            .await
            {
                return error_response(status, message);
            }
            let adapter = match RegistryAdapter::load(&state, &instance).await {
                Ok(loaded) => loaded,
                Err((status, message)) => return error_response(status, message),
            };
            let search = arguments
                .get("search")
                .and_then(Value::as_str)
                .unwrap_or("");
            let items = match adapter.list_repositories(&namespace, search).await {
                Ok(records) => records,
                Err((status, message)) => return error_response(status, message),
            };
            Json(json!({
                "instance": instance.slug,
                "namespace": namespace,
                "items": items
            }))
            .into_response()
        }
        "registry_list_tags" => {
            let reference = extract_instance_reference(&arguments);
            let instance = match fetch_instance_by_reference(&state.pool, &reference).await {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let namespace = match resolve_effective_namespace(
                &state.pool,
                arguments.get("namespace").and_then(Value::as_str),
                &instance,
                project_id,
            )
            .await
            {
                Ok(value) => value,
                Err((status, message)) => return error_response(status, message),
            };
            let repository = arguments
                .get("repository")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if repository.is_empty() {
                return error_response(StatusCode::BAD_REQUEST, "必须提供仓库名称 repository。");
            }
            if let Err((status, message)) = assert_namespace_allowed(
                &state.pool,
                caller.is_platform_owner(),
                instance.id,
                &instance.name,
                instance.enabled,
                &namespace,
                project_id,
            )
            .await
            {
                return error_response(status, message);
            }
            let adapter = match RegistryAdapter::load(&state, &instance).await {
                Ok(loaded) => loaded,
                Err((status, message)) => return error_response(status, message),
            };
            let mut tags = match adapter.list_tags(&namespace, repository).await {
                Ok(records) => records,
                Err((status, message)) => return error_response(status, message),
            };
            let limit = arguments
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(30)
                .clamp(1, 100) as usize;
            tags.truncate(limit);
            Json(json!({
                "instance": instance.slug,
                "namespace": namespace,
                "repository": repository,
                "items": tags
            }))
            .into_response()
        }
        "registry_get_image_detail" => {
            let reference = extract_instance_reference(&arguments);
            let instance = match fetch_instance_by_reference(&state.pool, &reference).await {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let namespace = match resolve_effective_namespace(
                &state.pool,
                arguments.get("namespace").and_then(Value::as_str),
                &instance,
                project_id,
            )
            .await
            {
                Ok(value) => value,
                Err((status, message)) => return error_response(status, message),
            };
            let repository = arguments
                .get("repository")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let tag = arguments
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if repository.is_empty() || tag.is_empty() {
                return error_response(StatusCode::BAD_REQUEST, "必须提供 repository 与 tag。");
            }
            if let Err((status, message)) = assert_namespace_allowed(
                &state.pool,
                caller.is_platform_owner(),
                instance.id,
                &instance.name,
                instance.enabled,
                &namespace,
                project_id,
            )
            .await
            {
                return error_response(status, message);
            }
            let adapter = match RegistryAdapter::load(&state, &instance).await {
                Ok(loaded) => loaded,
                Err((status, message)) => return error_response(status, message),
            };
            let mut detail = match adapter.get_tag_detail(&namespace, repository, tag).await {
                Ok(value) => value,
                Err((status, message)) => return error_response(status, message),
            };
            let k8s_references = find_k8s_workloads_using_image(
                &state,
                Some(&headers),
                &format!("/{namespace}/{repository}:{tag}"),
            )
            .await;
            let locked_by_k8s = !k8s_references.is_empty();
            if let Some(object) = detail.as_object_mut() {
                object.insert("k8s_references".to_string(), Value::Array(k8s_references));
                object.insert("locked_by_k8s".to_string(), Value::Bool(locked_by_k8s));
            }
            Json(detail).into_response()
        }
        "registry_check_image_exists" => {
            let reference = extract_instance_reference(&arguments);
            let instance = match fetch_instance_by_reference(&state.pool, &reference).await {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let namespace = match resolve_effective_namespace(
                &state.pool,
                arguments.get("namespace").and_then(Value::as_str),
                &instance,
                project_id,
            )
            .await
            {
                Ok(value) => value,
                Err((status, message)) => return error_response(status, message),
            };
            let repository = arguments
                .get("repository")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let tag = arguments
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if repository.is_empty() || tag.is_empty() {
                return error_response(StatusCode::BAD_REQUEST, "必须提供 repository 与 tag。");
            }
            if let Err((status, message)) = assert_namespace_allowed(
                &state.pool,
                caller.is_platform_owner(),
                instance.id,
                &instance.name,
                instance.enabled,
                &namespace,
                project_id,
            )
            .await
            {
                return error_response(status, message);
            }
            let adapter = match RegistryAdapter::load(&state, &instance).await {
                Ok(loaded) => loaded,
                Err((status, message)) => return error_response(status, message),
            };
            match adapter.get_tag_detail(&namespace, repository, tag).await {
                Ok(detail) => Json(json!({
                    "exists": true,
                    "image_uri": detail.get("image_uri").and_then(Value::as_str).unwrap_or(""),
                    "digest": detail.get("digest").and_then(Value::as_str).unwrap_or(""),
                    "platforms": detail.get("platforms").cloned().unwrap_or_else(|| json!([])),
                    "size_bytes": detail.get("size_bytes").and_then(Value::as_u64).unwrap_or(0)
                }))
                .into_response(),
                Err((StatusCode::NOT_FOUND, message)) => Json(json!({
                    "exists": false,
                    "detail": message
                }))
                .into_response(),
                Err((status, message)) => error_response(status, message),
            }
        }
        other => error_response(StatusCode::NOT_FOUND, format!("未知镜像中心 MCP 工具：{other}")),
    }
}

async fn internal_call_service(
    State(state): State<Arc<RegistryPluginState>>,
    headers: HeaderMap,
    Path(service_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let payload = body.get("payload").cloned().unwrap_or_else(|| json!({}));
    let route = match resolve_service_route(&service_name, method) {
        Ok(matched) => matched,
        Err((status, message)) => return error_response(status, message),
    };

    match route {
        ServiceRoute::ImagesListInstances => {
            let sql = format!(
                "{INSTANCE_SELECT_SQL} WHERE i.enabled = TRUE ORDER BY i.is_default DESC, i.name ASC, i.id ASC"
            );
            let rows = match sqlx::query(&sql).fetch_all(&state.pool).await {
                Ok(items) => items,
                Err(error) => {
                    return error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("查询容器镜像源列表失败：{error}"),
                    );
                }
            };
            let mut instances = Vec::with_capacity(rows.len());
            for row in rows {
                match RegistryInstanceRow::from_pg_row(&row) {
                    Ok(instance) => instances.push(instance.to_service_summary_json()),
                    Err(error) => {
                        return error_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("解析容器镜像源列表失败：{error}"),
                        );
                    }
                }
            }
            Json(Value::Array(instances)).into_response()
        }
        ServiceRoute::ImagesListNamespaces => {
            let reference = extract_instance_reference(&payload);
            let instance = match fetch_instance_by_reference(&state.pool, &reference).await {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let adapter = match RegistryAdapter::load(&state, &instance).await {
                Ok(loaded) => loaded,
                Err((status, message)) => return error_response(status, message),
            };
            let namespaces = match adapter.list_namespaces().await {
                Ok(items) => items,
                Err((status, message)) => return error_response(status, message),
            };
            Json(json!({
                "instance": instance.slug,
                "namespaces": namespaces,
                "default_namespace": instance.default_namespace
            }))
            .into_response()
        }
        ServiceRoute::ImagesListRepositories => {
            let reference = extract_instance_reference(&payload);
            let instance = match fetch_instance_by_reference(&state.pool, &reference).await {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let namespace = payload
                .get("namespace")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or(instance.default_namespace.trim())
                .to_string();
            let search = payload.get("search").and_then(Value::as_str).unwrap_or("");
            let adapter = match RegistryAdapter::load(&state, &instance).await {
                Ok(loaded) => loaded,
                Err((status, message)) => return error_response(status, message),
            };
            let items = match adapter.list_repositories(&namespace, search).await {
                Ok(records) => records,
                Err((status, message)) => return error_response(status, message),
            };
            Json(json!({
                "instance": instance.slug,
                "namespace": namespace,
                "items": items
            }))
            .into_response()
        }
        ServiceRoute::ImagesListTags => {
            let reference = extract_instance_reference(&payload);
            let instance = match fetch_instance_by_reference(&state.pool, &reference).await {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let namespace = payload
                .get("namespace")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or(instance.default_namespace.trim())
                .to_string();
            let repository = payload
                .get("repository")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if repository.is_empty() {
                return error_response(StatusCode::BAD_REQUEST, "必须提供仓库名称 repository。");
            }
            let adapter = match RegistryAdapter::load(&state, &instance).await {
                Ok(loaded) => loaded,
                Err((status, message)) => return error_response(status, message),
            };
            let tags = match adapter.list_tags(&namespace, repository).await {
                Ok(records) => records,
                Err((status, message)) => return error_response(status, message),
            };
            Json(json!({
                "instance": instance.slug,
                "namespace": namespace,
                "repository": repository,
                "items": tags,
                "tags": tags
            }))
            .into_response()
        }
        ServiceRoute::ImagesGetTagDetail => {
            let reference = extract_instance_reference(&payload);
            let instance = match fetch_instance_by_reference(&state.pool, &reference).await {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let namespace = payload
                .get("namespace")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or(instance.default_namespace.trim())
                .to_string();
            let repository = payload
                .get("repository")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let tag = payload
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if repository.is_empty() || tag.is_empty() {
                return error_response(StatusCode::BAD_REQUEST, "必须提供 repository 与 tag。");
            }
            let adapter = match RegistryAdapter::load(&state, &instance).await {
                Ok(loaded) => loaded,
                Err((status, message)) => return error_response(status, message),
            };
            let mut detail = match adapter.get_tag_detail(&namespace, repository, tag).await {
                Ok(value) => value,
                Err((status, message)) => return error_response(status, message),
            };
            let k8s_references = find_k8s_workloads_using_image(
                &state,
                Some(&headers),
                &format!("/{namespace}/{repository}:{tag}"),
            )
            .await;
            let locked_by_k8s = !k8s_references.is_empty();
            if let Some(object) = detail.as_object_mut() {
                object.insert("k8s_references".to_string(), Value::Array(k8s_references));
                object.insert("locked_by_k8s".to_string(), Value::Bool(locked_by_k8s));
            }
            Json(detail).into_response()
        }
        ServiceRoute::AuthGetAuthorizationToken => {
            let reference = extract_instance_reference(&payload);
            let instance = match fetch_instance_by_reference(&state.pool, &reference).await {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let adapter = match RegistryAdapter::load(&state, &instance).await {
                Ok(loaded) => loaded,
                Err((status, message)) => return error_response(status, message),
            };
            let token_data = match adapter.get_authorization_token().await {
                Ok(result) => result,
                Err((status, message)) => return error_response(status, message),
            };
            Json(json!(token_data)).into_response()
        }
    }
}
