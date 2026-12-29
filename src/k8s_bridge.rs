use axum::http::{HeaderMap, StatusCode};
use serde_json::{Value, json};

use crate::adapters::RegistryAdapter;
use crate::oci::normalize_registry_host;
use crate::{RegistryInstanceRow, RegistryPluginState};

async fn call_k8s_clusters_service(
    state: &RegistryPluginState,
    caller_headers: Option<&HeaderMap>,
    method: &str,
    payload: Value,
) -> Result<Value, (StatusCode, String)> {
    if state.host_url.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "未配置宿主服务地址 TASKNEXUS_HOST_URL，无法调用 Kubernetes 插件服务。".to_string(),
        ));
    }
    let endpoint = format!(
        "{}/_internal/host/services/k8s.clusters/call",
        state.host_url
    );
    let mut request = state.http_client.post(&endpoint).json(&json!({
        "method": method,
        "payload": payload
    }));
    if !state.internal_token.trim().is_empty() {
        request = request.header("x-tasknexus-plugin-token", state.internal_token.trim());
    }
    if let Some(headers) = caller_headers {
        for header_name in [
            "x-tasknexus-user-id",
            "x-tasknexus-username",
            "x-tasknexus-role",
        ] {
            if let Some(value) = headers.get(header_name).and_then(|v| v.to_str().ok()) {
                request = request.header(header_name, value);
            }
        }
    }

    let response = request.send().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("调用 Kubernetes 插件服务失败：{error}"),
        )
    })?;
    let status = response.status();
    let response_text = response.text().await.unwrap_or_default();
    let parsed: Value =
        serde_json::from_str(&response_text).unwrap_or_else(|_| json!({ "detail": response_text }));
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err((
            StatusCode::NOT_FOUND,
            "未检测到已启用的 Kubernetes 插件。".to_string(),
        ));
    }
    if !status.is_success() {
        let message = parsed
            .get("detail")
            .or_else(|| parsed.get("error"))
            .and_then(Value::as_str)
            .unwrap_or("调用 Kubernetes 插件服务返回异常")
            .to_string();
        let mapped = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
        return Err((mapped, message));
    }
    Ok(parsed)
}

pub async fn get_k8s_clusters_status(
    state: &RegistryPluginState,
    caller_headers: Option<&HeaderMap>,
) -> (bool, Vec<Value>) {
    if state.host_url.is_empty() {
        return (false, Vec::new());
    }
    match call_k8s_clusters_service(state, caller_headers, "list_clusters", json!({})).await {
        Ok(Value::Array(items)) => (true, items),
        Ok(Value::Object(map)) => {
            let items = map
                .get("clusters")
                .or_else(|| map.get("items"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            (true, items)
        }
        Ok(_) => (true, Vec::new()),
        Err(_) => (false, Vec::new()),
    }
}

pub async fn find_k8s_workloads_using_image(
    state: &RegistryPluginState,
    caller_headers: Option<&HeaderMap>,
    image_query: &str,
) -> Vec<Value> {
    let trimmed = image_query.trim();
    if trimmed.is_empty() || state.host_url.is_empty() {
        return Vec::new();
    }
    match call_k8s_clusters_service(
        state,
        caller_headers,
        "find_workloads_using_image",
        json!({
            "image_query": trimmed,
            "query": trimmed
        }),
    )
    .await
    {
        Ok(Value::Array(items)) => items,
        Ok(Value::Object(map)) => map
            .get("workloads")
            .or_else(|| map.get("items"))
            .or_else(|| map.get("references"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

pub async fn sync_k8s_image_pull_secret(
    state: &RegistryPluginState,
    caller_headers: Option<&HeaderMap>,
    instance: &RegistryInstanceRow,
    cluster_reference: &str,
    namespace: &str,
    secret_name: &str,
    use_vpc: bool,
) -> Result<Value, (StatusCode, String)> {
    let adapter = RegistryAdapter::load(state, instance).await?;
    let (username, password) = if !adapter.credentials.registry_username.is_empty()
        && !adapter.credentials.registry_password.is_empty()
    {
        (
            adapter.credentials.registry_username.clone(),
            adapter.credentials.registry_password.clone(),
        )
    } else {
        let token_data = adapter.get_authorization_token().await?;
        (token_data.username, token_data.token)
    };
    let registry_host = normalize_registry_host(
        if use_vpc && !instance.vpc_endpoint.trim().is_empty() {
            &instance.vpc_endpoint
        } else {
            &instance.endpoint
        },
    );
    match call_k8s_clusters_service(
        state,
        caller_headers,
        "upsert_image_pull_secret",
        json!({
            "cluster": cluster_reference,
            "cluster_reference": cluster_reference,
            "namespace": namespace,
            "secret_name": secret_name,
            "registry_host": registry_host,
            "username": username,
            "password": password
        }),
    )
    .await
    {
        Ok(mut result) => {
            if let Some(object) = result.as_object_mut() {
                object
                    .entry("cluster".to_string())
                    .or_insert_with(|| json!(cluster_reference));
                object
                    .entry("namespace".to_string())
                    .or_insert_with(|| json!(namespace));
                object
                    .entry("secret_name".to_string())
                    .or_insert_with(|| json!(secret_name));
                object
                    .entry("registry_host".to_string())
                    .or_insert_with(|| json!(registry_host));
            }
            Ok(result)
        }
        Err((StatusCode::NOT_FOUND, _)) => Err((
            StatusCode::BAD_REQUEST,
            "未检测到已启用的 Kubernetes 插件，无法同步 imagePullSecret。".to_string(),
        )),
        Err(error) => Err(error),
    }
}
