use std::collections::BTreeMap;

use axum::http::{HeaderMap, StatusCode};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::auth::{constant_time_equals, match_glob_pattern};
use crate::oci::normalize_registry_host;
use crate::RegistryPluginState;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedPushEvent {
    pub namespace: String,
    pub repository: String,
    pub tag: String,
    pub digest: String,
    pub resource_url: String,
}

fn split_full_repository_name(full_name: &str) -> (String, String) {
    let trimmed = full_name.trim().trim_matches('/');
    if let Some((namespace, repository)) = trimmed.split_once('/') {
        (namespace.to_string(), repository.to_string())
    } else {
        (String::new(), trimmed.to_string())
    }
}

pub fn parse_push_webhook_payload(payload: &Value, default_namespace: &str) -> ParsedPushEvent {
    let mut namespace = String::new();
    let mut repository = String::new();
    let mut tag = String::new();
    let mut digest = String::new();
    let mut resource_url = String::new();

    if let Some(event_data) = payload.get("event_data").and_then(Value::as_object) {
        if let Some(first_resource) = event_data
            .get("resources")
            .and_then(Value::as_array)
            .and_then(|items| items.first())
            .and_then(Value::as_object)
        {
            tag = first_resource
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            digest = first_resource
                .get("digest")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            resource_url = first_resource
                .get("resource_url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
        }
        if let Some(repo_object) = event_data.get("repository").and_then(Value::as_object) {
            namespace = repo_object
                .get("namespace")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            repository = repo_object
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if repository.is_empty()
                && let Some(full_name) = repo_object.get("repo_full_name").and_then(Value::as_str)
            {
                let (parsed_namespace, parsed_repository) = split_full_repository_name(full_name);
                if namespace.is_empty() {
                    namespace = parsed_namespace;
                }
                repository = parsed_repository;
            }
        }
    }

    if let Some(push_data) = payload.get("push_data").and_then(Value::as_object) {
        if tag.is_empty() {
            tag = push_data
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
        }
        if digest.is_empty() {
            digest = push_data
                .get("digest")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
        }
    }

    if let Some(repo_object) = payload.get("repository").and_then(Value::as_object) {
        if namespace.is_empty() {
            namespace = repo_object
                .get("namespace")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
        }
        if repository.is_empty() {
            repository = repo_object
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
        }
        if repository.is_empty()
            && let Some(full_name) = repo_object
                .get("repo_full_name")
                .or_else(|| repo_object.get("repo_name"))
                .and_then(Value::as_str)
        {
            let (parsed_namespace, parsed_repository) = split_full_repository_name(full_name);
            if namespace.is_empty() {
                namespace = parsed_namespace;
            }
            repository = parsed_repository;
        }
    } else if let Some(repo_text) = payload.get("repository").and_then(Value::as_str)
        && repository.is_empty()
    {
        let (parsed_namespace, parsed_repository) = split_full_repository_name(repo_text);
        if namespace.is_empty() {
            namespace = parsed_namespace;
        }
        repository = parsed_repository;
    }

    if tag.is_empty() {
        tag = payload
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
    }
    if digest.is_empty() {
        digest = payload
            .get("digest")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
    }
    if namespace.is_empty() {
        namespace = payload
            .get("namespace")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
    }
    if repository.is_empty() {
        repository = payload
            .get("repository_name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
    }
    if namespace.is_empty() {
        namespace = default_namespace.trim().to_string();
    }

    ParsedPushEvent {
        namespace,
        repository,
        tag,
        digest,
        resource_url,
    }
}

pub fn extract_webhook_token(headers: &HeaderMap, query_token: Option<&str>) -> String {
    for header_name in ["x-webhook-token", "x-registry-token", "x-harbor-token"] {
        if let Some(value) = headers
            .get(header_name)
            .and_then(|item| item.to_str().ok())
            .map(str::trim)
            .filter(|item| !item.is_empty())
        {
            return value.to_string();
        }
    }
    if let Some(authorization) = headers
        .get("authorization")
        .and_then(|item| item.to_str().ok())
        .map(str::trim)
    {
        if let Some(bearer) = authorization.strip_prefix("Bearer ").or_else(|| authorization.strip_prefix("bearer ")) {
            let trimmed = bearer.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        } else if !authorization.is_empty() {
            return authorization.to_string();
        }
    }
    query_token.map(str::trim).unwrap_or("").to_string()
}

pub fn extract_webhook_token_from_map(headers: &BTreeMap<String, String>) -> String {
    let find_header = |target_name: &str| -> Option<String> {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(target_name))
            .map(|(_, value)| value.trim().to_string())
            .filter(|value| !value.is_empty())
    };
    for header_name in ["x-webhook-token", "x-registry-token", "x-harbor-token"] {
        if let Some(value) = find_header(header_name) {
            return value;
        }
    }
    if let Some(authorization) = find_header("authorization") {
        if let Some(bearer) = authorization
            .strip_prefix("Bearer ")
            .or_else(|| authorization.strip_prefix("bearer "))
        {
            return bearer.trim().to_string();
        }
        return authorization;
    }
    String::new()
}

pub fn check_push_filters(
    expected_namespace: &str,
    repository_pattern: &str,
    tag_pattern: &str,
    event: &ParsedPushEvent,
) -> Result<Option<String>, (StatusCode, String)> {
    let cleaned_namespace = expected_namespace.trim();
    if !cleaned_namespace.is_empty()
        && !event.namespace.is_empty()
        && cleaned_namespace != event.namespace
    {
        return Ok(Some("命名空间不匹配".to_string()));
    }
    let cleaned_repository_pattern = repository_pattern.trim();
    if !cleaned_repository_pattern.is_empty()
        && cleaned_repository_pattern != "*"
        && !match_glob_pattern(&event.repository, cleaned_repository_pattern)
    {
        return Ok(Some("仓库名不匹配".to_string()));
    }
    let cleaned_tag_pattern = tag_pattern.trim();
    if !cleaned_tag_pattern.is_empty() {
        let regex = Regex::new(cleaned_tag_pattern).map_err(|error| {
            (
                StatusCode::BAD_REQUEST,
                format!("Tag 匹配正则「{cleaned_tag_pattern}」无效：{error}"),
            )
        })?;
        if !regex.is_match(&event.tag) {
            return Ok(Some("Tag 正则不匹配".to_string()));
        }
    }
    Ok(None)
}

pub fn map_event_params(event_vars: &Map<String, Value>, param_mapping: &Value) -> Value {
    if let Some(mapping) = param_mapping.as_object()
        && !mapping.is_empty()
    {
        let mut mapped = Map::new();
        for (source_key, target_value) in mapping {
            if let Some(target_param) = target_value
                .as_str()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                && let Some(event_value) = event_vars.get(source_key)
            {
                mapped.insert(target_param.to_string(), event_value.clone());
            }
        }
        return Value::Object(mapped);
    }
    Value::Object(event_vars.clone())
}

pub fn evaluate_push_trigger(
    headers: &BTreeMap<String, String>,
    body: &Value,
    config: &Value,
) -> Result<Value, (StatusCode, String)> {
    let expected_secret = config
        .get("secret")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if !expected_secret.is_empty() {
        let provided = extract_webhook_token_from_map(headers);
        if provided.is_empty() || !constant_time_equals(&provided, expected_secret) {
            return Err((StatusCode::UNAUTHORIZED, "Webhook 校验令牌无效。".to_string()));
        }
    }

    let expected_namespace = config
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or("");
    let repository_pattern = config
        .get("repository_pattern")
        .and_then(Value::as_str)
        .unwrap_or("*");
    let tag_pattern = config
        .get("tag_pattern")
        .and_then(Value::as_str)
        .unwrap_or(".*");
    let endpoint = config
        .get("registry_endpoint")
        .and_then(Value::as_str)
        .unwrap_or("");

    let event = parse_push_webhook_payload(body, expected_namespace);
    let image_ref = if !event.resource_url.is_empty() {
        event.resource_url.clone()
    } else if !endpoint.trim().is_empty() {
        let host = normalize_registry_host(endpoint);
        if event.namespace.is_empty() {
            format!("{host}/{}:{}", event.repository, event.tag)
        } else {
            format!("{host}/{}/{}:{}", event.namespace, event.repository, event.tag)
        }
    } else if event.namespace.is_empty() {
        format!("{}:{}", event.repository, event.tag)
    } else {
        format!("{}/{}:{}", event.namespace, event.repository, event.tag)
    };

    if let Some(reason) =
        check_push_filters(expected_namespace, repository_pattern, tag_pattern, &event)?
    {
        return Ok(json!({
            "matched": false,
            "reason": reason,
            "outputs": {
                "image_ref": image_ref,
                "namespace": event.namespace,
                "repository": event.repository,
                "tag": event.tag,
                "digest": event.digest
            }
        }));
    }

    let outputs = json!({
        "image_ref": image_ref,
        "namespace": event.namespace,
        "repository": event.repository,
        "tag": event.tag,
        "digest": event.digest
    });
    Ok(json!({
        "matched": true,
        "image_ref": outputs["image_ref"],
        "namespace": outputs["namespace"],
        "repository": outputs["repository"],
        "tag": outputs["tag"],
        "digest": outputs["digest"],
        "outputs": outputs
    }))
}

const MAX_TASK_NAME_CHARS: usize = 255;

fn truncate_task_name(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut prefix: String = text.chars().take(max_chars - 1).collect();
    while prefix.ends_with([' ', '·', '-', '_', '/']) {
        prefix.pop();
    }
    if prefix.is_empty() {
        prefix = text.chars().take(max_chars - 1).collect();
    }
    prefix.push('…');
    prefix
}

pub fn format_push_webhook_task_name(
    repository: &str,
    tag: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> String {
    let shanghai = chrono::FixedOffset::east_opt(8 * 3600).unwrap();
    let timestamp = now
        .with_timezone(&shanghai)
        .format("%Y-%m-%d %H:%M")
        .to_string();
    let target = format!("{}:{}", repository.trim(), tag.trim());
    let tail = format!(" · {timestamp}");
    let prefix = "镜像推送 · ";
    let budget = MAX_TASK_NAME_CHARS
        .saturating_sub(prefix.chars().count() + tail.chars().count())
        .max(1);
    let bounded_target = truncate_task_name(&target, budget);
    truncate_task_name(&format!("{prefix}{bounded_target}{tail}"), MAX_TASK_NAME_CHARS)
}

pub fn build_push_webhook_workflow_payload(
    event: &ParsedPushEvent,
    image_ref: &str,
    param_mapping: &Value,
    now: chrono::DateTime<chrono::Utc>,
) -> (Value, String) {
    let mut event_vars = Map::new();
    event_vars.insert("image_ref".to_string(), json!(image_ref));
    event_vars.insert("namespace".to_string(), json!(event.namespace));
    event_vars.insert("repository".to_string(), json!(event.repository));
    event_vars.insert("tag".to_string(), json!(event.tag));
    event_vars.insert("digest".to_string(), json!(event.digest));
    let workflow_params = map_event_params(&event_vars, param_mapping);
    let task_name = format_push_webhook_task_name(&event.repository, &event.tag, now);
    (workflow_params, task_name)
}

pub async fn start_host_workflow_task(
    state: &RegistryPluginState,
    workflow_id: i64,
    operator_id: Option<i64>,
    task_name: &str,
    workflow_params: Value,
    rule_slug: &str,
    image_ref: &str,
) -> Result<i64, String> {
    if state.host_url.is_empty() {
        return Err("未配置宿主服务地址 TASKNEXUS_HOST_URL，无法触发工作流任务。".to_string());
    }
    let endpoint = format!("{}/_internal/host/tasks/start", state.host_url);
    let mut request = state.http_client.post(&endpoint).json(&json!({
        "workflow_id": workflow_id,
        "name": task_name,
        "source": "镜像推送",
        "context": workflow_params,
        "execution_metadata": {
            "registry_webhook_rule": rule_slug,
            "image_ref": image_ref
        }
    }));
    if !state.internal_token.trim().is_empty() {
        request = request.header("x-tasknexus-plugin-token", state.internal_token.trim());
    }
    if let Some(user_id) = operator_id {
        request = request.header("x-tasknexus-user-id", user_id.to_string());
    }
    let response = request
        .send()
        .await
        .map_err(|error| format!("调用宿主工作流启动接口失败：{error}"))?;
    let status = response.status();
    let response_text = response.text().await.unwrap_or_default();
    let parsed: Value =
        serde_json::from_str(&response_text).unwrap_or_else(|_| json!({ "detail": response_text }));
    if !status.is_success() {
        let reason = parsed
            .get("detail")
            .or_else(|| parsed.get("error"))
            .and_then(Value::as_str)
            .unwrap_or("宿主启动工作流任务失败");
        return Err(format!("HTTP {}：{reason}", status.as_u16()));
    }
    let task_id = parsed
        .get("id")
        .or_else(|| parsed.get("task_id"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    Ok(task_id)
}

#[cfg(test)]
mod naming_tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn formats_push_webhook_task_name_with_unified_style() {
        let now = chrono::Utc.with_ymd_and_hms(2026, 1, 2, 13, 30, 0).unwrap();
        assert_eq!(
            format_push_webhook_task_name("app/api", "v1.2.0", now),
            "镜像推送 · app/api:v1.2.0 · 2026-01-02 21:30"
        );
    }
}
