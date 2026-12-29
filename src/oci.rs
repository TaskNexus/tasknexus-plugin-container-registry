use std::collections::{HashMap, HashSet};
use std::time::Duration;

use axum::http::StatusCode;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;

pub const MANIFEST_ACCEPT_HEADER: &str = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BearerChallenge {
    pub realm: String,
    pub service: Option<String>,
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LayerDetail {
    pub index: usize,
    pub instruction: String,
    pub digest: String,
    pub size_bytes: u64,
    pub ratio_percent: f64,
    pub empty_layer: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciManifestDetail {
    pub digest: String,
    pub media_type: String,
    pub size_bytes: u64,
    pub platforms: Vec<String>,
    pub created_at: String,
    pub labels: serde_json::Map<String, Value>,
    pub env: Vec<String>,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub layers: Vec<LayerDetail>,
    pub config: Value,
    pub manifest: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetagOutcome {
    pub source_tag: String,
    pub target_tag: String,
    pub digest: String,
}

pub fn normalize_registry_host(raw_endpoint: &str) -> String {
    let cleaned = raw_endpoint.trim().trim_end_matches('/');
    if let Some(rest) = cleaned.strip_prefix("https://") {
        rest.to_string()
    } else if let Some(rest) = cleaned.strip_prefix("http://") {
        rest.to_string()
    } else {
        cleaned.to_string()
    }
}

pub fn build_registry_scheme_url(raw_endpoint: &str) -> String {
    let cleaned = raw_endpoint.trim().trim_end_matches('/');
    if cleaned.starts_with("http://") || cleaned.starts_with("https://") {
        cleaned.to_string()
    } else {
        format!("https://{cleaned}")
    }
}

pub fn parse_www_authenticate_bearer(header_value: &str) -> Option<BearerChallenge> {
    let trimmed = header_value.trim();
    if trimmed.len() < 7 || !trimmed[..7].eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let rest = &trimmed[7..];
    let bytes = rest.as_bytes();
    let mut cursor = 0usize;
    let mut parameters: HashMap<String, String> = HashMap::new();

    while cursor < bytes.len() {
        while cursor < bytes.len() && (bytes[cursor].is_ascii_whitespace() || bytes[cursor] == b',')
        {
            cursor += 1;
        }
        if cursor >= bytes.len() {
            break;
        }
        let key_start = cursor;
        while cursor < bytes.len() && bytes[cursor] != b'=' && bytes[cursor] != b',' {
            cursor += 1;
        }
        if cursor >= bytes.len() || bytes[cursor] != b'=' {
            break;
        }
        let key = rest[key_start..cursor].trim().to_ascii_lowercase();
        cursor += 1;
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        let value = if cursor < bytes.len() && bytes[cursor] == b'"' {
            cursor += 1;
            let mut parsed = String::new();
            while cursor < bytes.len() {
                if bytes[cursor] == b'\\' && cursor + 1 < bytes.len() {
                    cursor += 1;
                    parsed.push(bytes[cursor] as char);
                    cursor += 1;
                } else if bytes[cursor] == b'"' {
                    cursor += 1;
                    break;
                } else {
                    parsed.push(bytes[cursor] as char);
                    cursor += 1;
                }
            }
            parsed
        } else {
            let value_start = cursor;
            while cursor < bytes.len() && bytes[cursor] != b',' {
                cursor += 1;
            }
            rest[value_start..cursor].trim().to_string()
        };
        if !key.is_empty() {
            parameters.insert(key, value);
        }
    }

    let realm = parameters.remove("realm")?;
    if realm.trim().is_empty() {
        return None;
    }
    let service = parameters
        .remove("service")
        .filter(|value| !value.trim().is_empty());
    let scope = parameters
        .remove("scope")
        .filter(|value| !value.trim().is_empty());
    Some(BearerChallenge {
        realm,
        service,
        scope,
    })
}

pub struct OciV2Client {
    base_url: String,
    host: String,
    username: String,
    password: String,
    http_client: reqwest::Client,
    token_cache: Mutex<HashMap<String, String>>,
}

impl OciV2Client {
    pub fn new(
        endpoint: &str,
        username: String,
        password: String,
        verify_ssl: bool,
    ) -> Result<Self, (StatusCode, String)> {
        let http_client = reqwest::Client::builder()
            .danger_accept_invalid_certs(!verify_ssl)
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("初始化 OCI HTTP 客户端失败：{error}"),
                )
            })?;
        Ok(Self {
            base_url: build_registry_scheme_url(endpoint),
            host: normalize_registry_host(endpoint),
            username,
            password,
            http_client,
            token_cache: Mutex::new(HashMap::new()),
        })
    }

    async fn fetch_bearer_token(
        &self,
        challenge: &BearerChallenge,
    ) -> Result<String, (StatusCode, String)> {
        let cache_key = format!(
            "{}|{}|{}",
            challenge.realm,
            challenge.service.as_deref().unwrap_or(""),
            challenge.scope.as_deref().unwrap_or("")
        );
        {
            let guard = self.token_cache.lock().await;
            if let Some(cached_token) = guard.get(&cache_key) {
                return Ok(cached_token.clone());
            }
        }

        let mut query_pairs: Vec<(&str, &str)> = Vec::new();
        if let Some(service) = challenge.service.as_deref() {
            query_pairs.push(("service", service));
        }
        if let Some(scope) = challenge.scope.as_deref() {
            query_pairs.push(("scope", scope));
        }

        let mut request = self.http_client.get(&challenge.realm).query(&query_pairs);
        if !self.username.is_empty() {
            let encoded = STANDARD.encode(format!("{}:{}", self.username, self.password));
            request = request.header("Authorization", format!("Basic {encoded}"));
        }

        let response = request.send().await.map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("获取镜像仓库认证令牌失败：{error}"),
            )
        })?;
        let status = response.status();
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            let mapped = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::UNAUTHORIZED);
            return Err((
                mapped,
                "镜像仓库账号或令牌认证失败，请检查凭据配置。".to_string(),
            ));
        }
        if !status.is_success() {
            return Err((
                StatusCode::BAD_GATEWAY,
                format!("获取镜像仓库认证令牌失败（HTTP {}）。", status.as_u16()),
            ));
        }

        let payload: Value = response.json().await.map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("解析镜像仓库认证令牌响应失败：{error}"),
            )
        })?;
        let token = payload
            .get("token")
            .or_else(|| payload.get("access_token"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        if token.is_empty() {
            return Err((
                StatusCode::UNAUTHORIZED,
                "镜像仓库未返回有效认证令牌。".to_string(),
            ));
        }

        let mut guard = self.token_cache.lock().await;
        guard.insert(cache_key, token.clone());
        Ok(token)
    }

    pub async fn request(
        &self,
        method: Method,
        path: &str,
        extra_headers: &[(&str, &str)],
        query_params: &[(&str, String)],
        body_bytes: Option<Vec<u8>>,
    ) -> Result<reqwest::Response, (StatusCode, String)> {
        let url = format!("{}{}", self.base_url, path);

        let build_request = |authorization: Option<String>| {
            let mut builder = self.http_client.request(method.clone(), &url);
            if !query_params.is_empty() {
                builder = builder.query(query_params);
            }
            for (header_name, header_value) in extra_headers {
                builder = builder.header(*header_name, *header_value);
            }
            if let Some(auth_value) = authorization {
                builder = builder.header("Authorization", auth_value);
            }
            if let Some(bytes) = &body_bytes {
                builder = builder.body(bytes.clone());
            }
            builder
        };

        let response = build_request(None).send().await.map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("连接镜像仓库 {} 失败：{error}", self.host),
            )
        })?;

        if response.status() != reqwest::StatusCode::UNAUTHORIZED {
            return Ok(response);
        }

        let challenge_header = response
            .headers()
            .get("www-authenticate")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_string();

        if let Some(challenge) = parse_www_authenticate_bearer(&challenge_header) {
            let token = self.fetch_bearer_token(&challenge).await?;
            return build_request(Some(format!("Bearer {token}")))
                .send()
                .await
                .map_err(|error| {
                    (
                        StatusCode::BAD_GATEWAY,
                        format!("连接镜像仓库 {} 失败：{error}", self.host),
                    )
                });
        }

        if challenge_header.to_ascii_lowercase().starts_with("basic ") && !self.username.is_empty()
        {
            let encoded = STANDARD.encode(format!("{}:{}", self.username, self.password));
            return build_request(Some(format!("Basic {encoded}")))
                .send()
                .await
                .map_err(|error| {
                    (
                        StatusCode::BAD_GATEWAY,
                        format!("连接镜像仓库 {} 失败：{error}", self.host),
                    )
                });
        }

        Ok(response)
    }

    pub async fn ping(&self) -> Result<(), (StatusCode, String)> {
        let response = self.request(Method::GET, "/v2/", &[], &[], None).await?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            let mapped = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::UNAUTHORIZED);
            return Err((
                mapped,
                "镜像仓库账号或令牌认证失败，请检查凭据配置。".to_string(),
            ));
        }
        Err((
            StatusCode::BAD_GATEWAY,
            format!("镜像仓库连通性检测失败（HTTP {}）。", status.as_u16()),
        ))
    }

    pub async fn list_catalog(&self, limit: usize) -> Result<Vec<String>, (StatusCode, String)> {
        let response = self
            .request(
                Method::GET,
                "/v2/_catalog",
                &[],
                &[("n", limit.to_string())],
                None,
            )
            .await?;
        let status = response.status();
        if !status.is_success() {
            let mapped = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            return Err((
                mapped,
                format!("获取镜像仓库目录失败（HTTP {}）。", status.as_u16()),
            ));
        }
        let payload: Value = response.json().await.map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("解析镜像仓库目录失败：{error}"),
            )
        })?;
        let repositories = payload
            .get("repositories")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        Ok(repositories)
    }

    pub async fn list_tags(
        &self,
        repository_full_name: &str,
    ) -> Result<Vec<String>, (StatusCode, String)> {
        let response = self
            .request(
                Method::GET,
                &format!("/v2/{repository_full_name}/tags/list"),
                &[],
                &[],
                None,
            )
            .await?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(Vec::new());
        }
        if !status.is_success() {
            let mapped = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            return Err((
                mapped,
                format!("获取镜像 Tag 列表失败（HTTP {}）。", status.as_u16()),
            ));
        }
        let payload: Value = response.json().await.map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("解析镜像 Tag 列表失败：{error}"),
            )
        })?;
        let tags = payload
            .get("tags")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        Ok(tags)
    }

    pub async fn get_manifest_and_config(
        &self,
        repository_full_name: &str,
        reference: &str,
    ) -> Result<OciManifestDetail, (StatusCode, String)> {
        let response = self
            .request(
                Method::GET,
                &format!("/v2/{repository_full_name}/manifests/{reference}"),
                &[("Accept", MANIFEST_ACCEPT_HEADER)],
                &[],
                None,
            )
            .await?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err((
                StatusCode::NOT_FOUND,
                format!("未找到目标镜像 {repository_full_name}:{reference}。"),
            ));
        }
        if !status.is_success() {
            let mapped = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            return Err((
                mapped,
                format!("获取镜像 Manifest 失败（HTTP {}）。", status.as_u16()),
            ));
        }

        let manifest_digest = response
            .headers()
            .get("docker-content-digest")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_string();
        let media_type = response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_string();
        let manifest_body: Value = response.json().await.map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("解析镜像 Manifest 失败：{error}"),
            )
        })?;

        let mut platforms: Vec<String> = Vec::new();
        let mut selected_manifest = manifest_body.clone();

        if let Some(manifests) = manifest_body.get("manifests").and_then(Value::as_array) {
            for entry in manifests {
                if let Some(platform) = entry.get("platform").and_then(Value::as_object) {
                    let os_name = platform.get("os").and_then(Value::as_str).unwrap_or("");
                    let architecture = platform
                        .get("architecture")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if !os_name.is_empty() && !architecture.is_empty() && os_name != "unknown" {
                        platforms.push(format!("{os_name}/{architecture}"));
                    }
                }
            }
            let preferred_entry = manifests
                .iter()
                .find(|entry| {
                    entry
                        .get("platform")
                        .and_then(|platform| platform.get("architecture"))
                        .and_then(Value::as_str)
                        == Some("amd64")
                })
                .or_else(|| manifests.first());
            if let Some(child_digest) = preferred_entry
                .and_then(|entry| entry.get("digest"))
                .and_then(Value::as_str)
            {
                let child_response = self
                    .request(
                        Method::GET,
                        &format!("/v2/{repository_full_name}/manifests/{child_digest}"),
                        &[("Accept", MANIFEST_ACCEPT_HEADER)],
                        &[],
                        None,
                    )
                    .await?;
                if child_response.status().is_success()
                    && let Ok(parsed_child) = child_response.json::<Value>().await
                {
                    selected_manifest = parsed_child;
                }
            }
        }

        let raw_layers = selected_manifest
            .get("layers")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let total_size_bytes: u64 = raw_layers
            .iter()
            .filter_map(|layer| layer.get("size").and_then(Value::as_u64))
            .sum();
        let config_digest = selected_manifest
            .get("config")
            .and_then(|config| config.get("digest"))
            .and_then(Value::as_str)
            .unwrap_or("");

        let mut config_payload = json!({});
        if !config_digest.is_empty() {
            let blob_response = self
                .request(
                    Method::GET,
                    &format!("/v2/{repository_full_name}/blobs/{config_digest}"),
                    &[],
                    &[],
                    None,
                )
                .await?;
            if blob_response.status().is_success()
                && let Ok(parsed_config) = blob_response.json::<Value>().await
            {
                config_payload = parsed_config;
            }
        }

        let os_name = config_payload
            .get("os")
            .and_then(Value::as_str)
            .unwrap_or("");
        let architecture = config_payload
            .get("architecture")
            .and_then(Value::as_str)
            .unwrap_or("");
        if platforms.is_empty() && !os_name.is_empty() && !architecture.is_empty() {
            platforms.push(format!("{os_name}/{architecture}"));
        }

        let mut unique_platforms = Vec::new();
        let mut seen_platforms = HashSet::new();
        for platform in platforms {
            if seen_platforms.insert(platform.clone()) {
                unique_platforms.push(platform);
            }
        }

        let layers = build_layer_details(&raw_layers, &config_payload, total_size_bytes);
        let container_config = config_payload
            .get("config")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let labels = container_config
            .get("Labels")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let env = extract_string_array(container_config.get("Env"));
        let entrypoint = extract_string_array(container_config.get("Entrypoint"));
        let cmd = extract_string_array(container_config.get("Cmd"));
        let created_at = config_payload
            .get("created")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        Ok(OciManifestDetail {
            digest: manifest_digest,
            media_type,
            size_bytes: total_size_bytes,
            platforms: unique_platforms,
            created_at,
            labels,
            env,
            entrypoint,
            cmd,
            layers,
            config: config_payload,
            manifest: manifest_body,
        })
    }

    pub async fn retag(
        &self,
        repository_full_name: &str,
        source_tag: &str,
        target_tag: &str,
    ) -> Result<RetagOutcome, (StatusCode, String)> {
        let get_response = self
            .request(
                Method::GET,
                &format!("/v2/{repository_full_name}/manifests/{source_tag}"),
                &[("Accept", MANIFEST_ACCEPT_HEADER)],
                &[],
                None,
            )
            .await?;
        let get_status = get_response.status();
        if get_status == reqwest::StatusCode::NOT_FOUND {
            return Err((
                StatusCode::NOT_FOUND,
                format!("源镜像 Tag 不存在：{repository_full_name}:{source_tag}"),
            ));
        }
        if !get_status.is_success() {
            let mapped =
                StatusCode::from_u16(get_status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            return Err((
                mapped,
                format!("读取源镜像 Manifest 失败（HTTP {}）。", get_status.as_u16()),
            ));
        }

        let media_type = get_response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.trim().is_empty())
            .unwrap_or("application/vnd.docker.distribution.manifest.v2+json")
            .to_string();
        let source_digest = get_response
            .headers()
            .get("docker-content-digest")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_string();
        let manifest_bytes = get_response.bytes().await.map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("读取源镜像 Manifest 内容失败：{error}"),
            )
        })?;

        let put_response = self
            .request(
                Method::PUT,
                &format!("/v2/{repository_full_name}/manifests/{target_tag}"),
                &[("Content-Type", media_type.as_str())],
                &[],
                Some(manifest_bytes.to_vec()),
            )
            .await?;
        let put_status = put_response.status();
        if !matches!(
            put_status,
            reqwest::StatusCode::OK
                | reqwest::StatusCode::CREATED
                | reqwest::StatusCode::ACCEPTED
        ) {
            let mapped =
                StatusCode::from_u16(put_status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            let error_text = put_response.text().await.unwrap_or_default();
            let snippet: String = error_text.chars().take(240).collect();
            return Err((
                mapped,
                format!(
                    "服务端 Retag 失败（HTTP {}）：{snippet}",
                    put_status.as_u16()
                ),
            ));
        }

        let digest = put_response
            .headers()
            .get("docker-content-digest")
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.trim().is_empty())
            .map(str::to_string)
            .unwrap_or(source_digest);

        Ok(RetagOutcome {
            source_tag: source_tag.to_string(),
            target_tag: target_tag.to_string(),
            digest,
        })
    }

    pub async fn delete_tag(
        &self,
        repository_full_name: &str,
        tag: &str,
    ) -> Result<(), (StatusCode, String)> {
        let head_response = self
            .request(
                Method::HEAD,
                &format!("/v2/{repository_full_name}/manifests/{tag}"),
                &[("Accept", MANIFEST_ACCEPT_HEADER)],
                &[],
                None,
            )
            .await?;
        let head_status = head_response.status();
        if head_status == reqwest::StatusCode::NOT_FOUND {
            return Err((
                StatusCode::NOT_FOUND,
                format!("镜像 Tag 不存在：{repository_full_name}:{tag}"),
            ));
        }
        if !head_status.is_success() {
            let mapped =
                StatusCode::from_u16(head_status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            return Err((
                mapped,
                format!("查询镜像 Digest 失败（HTTP {}）。", head_status.as_u16()),
            ));
        }

        let digest = head_response
            .headers()
            .get("docker-content-digest")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .trim()
            .to_string();
        if digest.is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                "无法解析镜像 Digest，无法执行 OCI V2 删除。".to_string(),
            ));
        }

        let delete_response = self
            .request(
                Method::DELETE,
                &format!("/v2/{repository_full_name}/manifests/{digest}"),
                &[],
                &[],
                None,
            )
            .await?;
        let delete_status = delete_response.status();
        if !matches!(
            delete_status,
            reqwest::StatusCode::OK
                | reqwest::StatusCode::ACCEPTED
                | reqwest::StatusCode::NO_CONTENT
        ) {
            let mapped =
                StatusCode::from_u16(delete_status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            return Err((
                mapped,
                format!(
                    "删除镜像 Manifest 失败（HTTP {}）。",
                    delete_status.as_u16()
                ),
            ));
        }
        Ok(())
    }
}

fn extract_string_array(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn build_layer_details(
    raw_layers: &[Value],
    config_payload: &Value,
    total_size_bytes: u64,
) -> Vec<LayerDetail> {
    let history = config_payload
        .get("history")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    if history.is_empty() {
        return raw_layers
            .iter()
            .enumerate()
            .map(|(index, layer)| {
                let size_bytes = layer.get("size").and_then(Value::as_u64).unwrap_or(0);
                let digest = layer
                    .get("digest")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let ratio_percent = if total_size_bytes > 0 {
                    ((size_bytes as f64 / total_size_bytes as f64) * 1000.0).round() / 10.0
                } else {
                    0.0
                };
                LayerDetail {
                    index: index + 1,
                    instruction: "(layer)".to_string(),
                    digest,
                    size_bytes,
                    ratio_percent,
                    empty_layer: false,
                }
            })
            .collect();
    }

    let mut details = Vec::with_capacity(history.len());
    let mut layer_cursor = 0usize;
    for (index, entry) in history.iter().enumerate() {
        let is_empty = entry
            .get("empty_layer")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut layer_size = 0u64;
        let mut layer_digest = String::new();
        if !is_empty && layer_cursor < raw_layers.len() {
            layer_size = raw_layers[layer_cursor]
                .get("size")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            layer_digest = raw_layers[layer_cursor]
                .get("digest")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            layer_cursor += 1;
        }
        let created_by = entry
            .get("created_by")
            .and_then(Value::as_str)
            .unwrap_or("");
        let cleaned_instruction = created_by
            .replace("/bin/sh -c #(nop) ", "")
            .replace("/bin/sh -c ", "RUN ")
            .trim()
            .to_string();
        let ratio_percent = if total_size_bytes > 0 {
            ((layer_size as f64 / total_size_bytes as f64) * 1000.0).round() / 10.0
        } else {
            0.0
        };
        details.push(LayerDetail {
            index: index + 1,
            instruction: if cleaned_instruction.is_empty() {
                "(layer)".to_string()
            } else {
                cleaned_instruction
            },
            digest: layer_digest,
            size_bytes: layer_size,
            ratio_percent,
            empty_layer: is_empty,
        });
    }
    details
}
