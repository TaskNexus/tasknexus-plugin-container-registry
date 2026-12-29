use std::collections::HashMap;

use axum::http::{HeaderMap, StatusCode};
use percent_encoding::percent_decode_str;
use serde_json::Value;
use sqlx::{PgPool, Row};
use subtle::ConstantTimeEq;

pub const PERMISSION_VIEW: &str = "container_registry.view";
pub const PERMISSION_PULL_TOKEN: &str = "container_registry.pull_token";
pub const PERMISSION_OPERATE: &str = "container_registry.operate";
pub const PERMISSION_DELETE: &str = "container_registry.delete";
pub const PERMISSION_MANAGE: &str = "container_registry.manage";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RoleLevel {
    Reporter = 0,
    Developer = 1,
    Maintainer = 2,
    Owner = 3,
}

impl RoleLevel {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "REPORTER" => Some(Self::Reporter),
            "DEVELOPER" => Some(Self::Developer),
            "MAINTAINER" | "ADMIN" => Some(Self::Maintainer),
            "OWNER" | "SUPER_ADMIN" | "SUPERADMIN" => Some(Self::Owner),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reporter => "REPORTER",
            Self::Developer => "DEVELOPER",
            Self::Maintainer => "MAINTAINER",
            Self::Owner => "OWNER",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerIdentity {
    pub user_id: i64,
    pub username: String,
    pub role: String,
}

impl CallerIdentity {
    pub fn platform_role_level(&self) -> Option<RoleLevel> {
        RoleLevel::parse(&self.role)
    }

    pub fn is_platform_owner(&self) -> bool {
        self.platform_role_level() == Some(RoleLevel::Owner)
    }
}

#[derive(Debug, Clone, Default)]
pub struct ActionOverrideRule {
    pub allowed_roles: Vec<String>,
    pub allowed_user_ids: Vec<i64>,
}

impl ActionOverrideRule {
    pub fn is_configured(&self) -> bool {
        !self.allowed_roles.is_empty() || !self.allowed_user_ids.is_empty()
    }
}

#[derive(Debug, Clone, Default)]
pub struct PluginAccessOverrides {
    pub allowed_roles: Vec<String>,
    pub allowed_user_ids: Vec<i64>,
    pub action_rules: HashMap<String, ActionOverrideRule>,
    pub permission_matrix: HashMap<String, String>,
}

pub fn decode_header_value(raw: &str) -> String {
    percent_decode_str(raw.trim())
        .decode_utf8_lossy()
        .trim()
        .to_string()
}

pub fn constant_time_equals(left: &str, right: &str) -> bool {
    let left_bytes = left.as_bytes();
    let right_bytes = right.as_bytes();
    left_bytes.len() == right_bytes.len() && bool::from(left_bytes.ct_eq(right_bytes))
}

pub fn verify_internal_token(
    headers: &HeaderMap,
    expected_token: &str,
) -> Result<(), (StatusCode, String)> {
    let expected = expected_token.trim();
    if expected.is_empty() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "未配置插件内部鉴权令牌，拒绝访问内部接口。".to_string(),
        ));
    }
    let provided = headers
        .get("x-tasknexus-plugin-token")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if provided.is_empty() || !constant_time_equals(provided, expected) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "无效的插件内部鉴权令牌。".to_string(),
        ));
    }
    Ok(())
}

pub fn verify_proxy_token_if_configured(
    headers: &HeaderMap,
    expected_token: &str,
) -> Result<(), (StatusCode, String)> {
    let expected = expected_token.trim();
    if expected.is_empty() {
        return Ok(());
    }
    let provided = headers
        .get("x-tasknexus-plugin-token")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if provided.is_empty() || !constant_time_equals(provided, expected) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "无效的插件内部鉴权令牌。".to_string(),
        ));
    }
    Ok(())
}

pub fn parse_caller_headers(headers: &HeaderMap) -> Result<CallerIdentity, (StatusCode, String)> {
    let user_id = headers
        .get("x-tasknexus-user-id")
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.trim().parse::<i64>().ok())
        .filter(|value| *value > 0)
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                "未登录或缺少用户身份凭据，请先登录。".to_string(),
            )
        })?;
    let username = headers
        .get("x-tasknexus-username")
        .and_then(|value| value.to_str().ok())
        .map(decode_header_value)
        .unwrap_or_default();
    let role = headers
        .get("x-tasknexus-role")
        .and_then(|value| value.to_str().ok())
        .map(decode_header_value)
        .unwrap_or_default()
        .to_ascii_uppercase();
    Ok(CallerIdentity {
        user_id,
        username,
        role,
    })
}

pub fn authenticate_caller(
    headers: &HeaderMap,
    expected_token: &str,
) -> Result<CallerIdentity, (StatusCode, String)> {
    verify_proxy_token_if_configured(headers, expected_token)?;
    parse_caller_headers(headers)
}

pub fn authenticate_internal_caller(
    headers: &HeaderMap,
    expected_token: &str,
) -> Result<CallerIdentity, (StatusCode, String)> {
    verify_internal_token(headers, expected_token)?;
    parse_caller_headers(headers)
}

pub fn default_required_role(action: &str) -> Option<RoleLevel> {
    match action {
        PERMISSION_VIEW => Some(RoleLevel::Reporter),
        PERMISSION_PULL_TOKEN => Some(RoleLevel::Developer),
        PERMISSION_OPERATE => Some(RoleLevel::Developer),
        PERMISSION_DELETE => Some(RoleLevel::Maintainer),
        PERMISSION_MANAGE => Some(RoleLevel::Owner),
        _ => None,
    }
}

pub fn evaluate_permission(
    caller: &CallerIdentity,
    effective_role: Option<RoleLevel>,
    action: &str,
    overrides: &PluginAccessOverrides,
) -> Result<(), (StatusCode, String)> {
    if caller.is_platform_owner() {
        return Ok(());
    }

    if !overrides.allowed_roles.is_empty() || !overrides.allowed_user_ids.is_empty() {
        let user_allowed = overrides.allowed_user_ids.contains(&caller.user_id);
        let role_allowed = overrides
            .allowed_roles
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&caller.role));
        if !user_allowed && !role_allowed {
            return Err((
                StatusCode::FORBIDDEN,
                "当前账号无权访问容器镜像中心插件。".to_string(),
            ));
        }
    }

    if let Some(rule) = overrides.action_rules.get(action)
        && rule.is_configured()
    {
        let user_allowed = rule.allowed_user_ids.contains(&caller.user_id);
        let role_allowed = effective_role.is_some_and(|role| {
            rule.allowed_roles
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(role.as_str()))
        });
        if user_allowed || role_allowed {
            return Ok(());
        }
        return Err((
            StatusCode::FORBIDDEN,
            format!("无权执行操作：{action}。"),
        ));
    }

    let required_role = overrides
        .permission_matrix
        .get(action)
        .and_then(|raw| RoleLevel::parse(raw))
        .or_else(|| default_required_role(action))
        .ok_or_else(|| {
            (
                StatusCode::FORBIDDEN,
                format!("未知的镜像中心权限标识：{action}。"),
            )
        })?;

    match effective_role {
        Some(role) if role >= required_role => Ok(()),
        _ => Err((
            StatusCode::FORBIDDEN,
            format!(
                "权限不足，执行操作 {action} 需要至少 {} 角色。",
                required_role.as_str()
            ),
        )),
    }
}

fn parse_string_list(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(|item| item.trim().to_ascii_uppercase())
                .filter(|item| !item.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn parse_i64_list(value: &Value) -> Vec<i64> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    item.as_i64()
                        .or_else(|| item.as_str().and_then(|text| text.trim().parse::<i64>().ok()))
                })
                .collect()
        })
        .unwrap_or_default()
}

async fn load_access_overrides(pool: &PgPool) -> PluginAccessOverrides {
    let mut overrides = PluginAccessOverrides::default();
    if let Ok(Some(row)) = sqlx::query(
        "SELECT allowed_roles, allowed_user_ids, action_permissions
         FROM public.plugin_system_installedplugin
         WHERE plugin_id = 'container_registry'
         LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    {
        if let Ok(value) = row.try_get::<Value, _>("allowed_roles") {
            overrides.allowed_roles = parse_string_list(&value);
        }
        if let Ok(value) = row.try_get::<Value, _>("allowed_user_ids") {
            overrides.allowed_user_ids = parse_i64_list(&value);
        }
        if let Ok(Value::Object(map)) = row.try_get::<Value, _>("action_permissions") {
            for (action_key, entry) in map {
                if let Some(entry_object) = entry.as_object() {
                    let allowed_roles = entry_object
                        .get("allowed_roles")
                        .map(parse_string_list)
                        .unwrap_or_default();
                    let allowed_user_ids = entry_object
                        .get("allowed_user_ids")
                        .map(parse_i64_list)
                        .unwrap_or_default();
                    overrides.action_rules.insert(
                        action_key,
                        ActionOverrideRule {
                            allowed_roles,
                            allowed_user_ids,
                        },
                    );
                }
            }
        }
    }

    if let Ok(Some(row)) = sqlx::query(
        "SELECT config FROM public.platform_config_platformconfig ORDER BY id ASC LIMIT 1",
    )
    .fetch_optional(pool)
    .await
        && let Ok(config_value) = row.try_get::<Value, _>("config")
        && let Some(matrix) = config_value
            .get("permission_matrix")
            .and_then(Value::as_object)
    {
        for (key, value) in matrix {
            if let Some(role_text) = value.as_str() {
                overrides
                    .permission_matrix
                    .insert(key.clone(), role_text.to_string());
            }
        }
    }

    overrides
}

async fn resolve_db_platform_role(pool: &PgPool, user_id: i64) -> Option<RoleLevel> {
    let row = sqlx::query(
        "SELECT platform_role, is_superuser, is_active FROM public.users_user WHERE id = $1 LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()?;
    let is_active: bool = row.try_get("is_active").unwrap_or(true);
    if !is_active {
        return None;
    }
    let is_superuser: bool = row.try_get("is_superuser").unwrap_or(false);
    if is_superuser {
        return Some(RoleLevel::Owner);
    }
    let platform_role: String = row.try_get("platform_role").unwrap_or_default();
    RoleLevel::parse(&platform_role)
}

pub async fn verify_project_exists(
    pool: &PgPool,
    project_id: i64,
) -> Result<(), (StatusCode, String)> {
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM public.projects_project WHERE id = $1)")
            .bind(project_id)
            .fetch_one(pool)
            .await
            .map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("查询项目信息失败：{error}"),
                )
            })?;
    if !exists {
        return Err((StatusCode::NOT_FOUND, "指定的项目不存在。".to_string()));
    }
    Ok(())
}

pub async fn require_registry_permission(
    pool: &PgPool,
    caller: &CallerIdentity,
    action: &str,
    project_id: Option<i64>,
) -> Result<(), (StatusCode, String)> {
    let mut normalized_caller = caller.clone();
    if normalized_caller.platform_role_level().is_none()
        && let Some(db_role) = resolve_db_platform_role(pool, caller.user_id).await
    {
        normalized_caller.role = db_role.as_str().to_string();
    }

    let effective_role = match project_id {
        Some(resolved_project_id) => {
            verify_project_exists(pool, resolved_project_id).await?;
            if normalized_caller.is_platform_owner() {
                Some(RoleLevel::Owner)
            } else {
                let member_role: Option<String> = sqlx::query_scalar(
                    "SELECT role FROM public.projects_projectmember
                     WHERE project_id = $1 AND user_id = $2
                     LIMIT 1",
                )
                .bind(resolved_project_id)
                .bind(normalized_caller.user_id)
                .fetch_optional(pool)
                .await
                .map_err(|error| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("查询项目成员角色失败：{error}"),
                    )
                })?;
                match member_role {
                    Some(raw_role) => RoleLevel::parse(&raw_role),
                    None => {
                        return Err((
                            StatusCode::FORBIDDEN,
                            "您不是该项目的成员，无权访问该项目镜像资源。".to_string(),
                        ));
                    }
                }
            }
        }
        None => normalized_caller.platform_role_level(),
    };

    let overrides = load_access_overrides(pool).await;
    evaluate_permission(&normalized_caller, effective_role, action, &overrides)
}

pub fn parse_optional_project_id(raw_value: Option<&Value>) -> Result<Option<i64>, (StatusCode, String)> {
    match raw_value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number
            .as_i64()
            .filter(|id| *id > 0)
            .map(Some)
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "项目 ID 格式无效。".to_string())),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                trimmed
                    .parse::<i64>()
                    .ok()
                    .filter(|id| *id > 0)
                    .map(Some)
                    .ok_or_else(|| (StatusCode::BAD_REQUEST, "项目 ID 格式无效。".to_string()))
            }
        }
        _ => Err((StatusCode::BAD_REQUEST, "项目 ID 格式无效。".to_string())),
    }
}

pub fn parse_optional_project_id_str(
    raw_text: Option<&str>,
) -> Result<Option<i64>, (StatusCode, String)> {
    let Some(text) = raw_text else {
        return Ok(None);
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    trimmed
        .parse::<i64>()
        .ok()
        .filter(|id| *id > 0)
        .map(Some)
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "项目 ID 格式无效。".to_string()))
}

pub fn match_glob_pattern(value: &str, pattern: &str) -> bool {
    let value_chars: Vec<char> = value.chars().collect();
    let pattern_chars: Vec<char> = pattern.chars().collect();
    let mut value_index = 0usize;
    let mut pattern_index = 0usize;
    let mut star_pattern_index: Option<usize> = None;
    let mut star_value_index = 0usize;

    while value_index < value_chars.len() {
        if pattern_index < pattern_chars.len()
            && (pattern_chars[pattern_index] == '?'
                || pattern_chars[pattern_index] == value_chars[value_index])
        {
            value_index += 1;
            pattern_index += 1;
        } else if pattern_index < pattern_chars.len() && pattern_chars[pattern_index] == '*' {
            star_pattern_index = Some(pattern_index);
            star_value_index = value_index;
            pattern_index += 1;
        } else if let Some(saved_pattern_index) = star_pattern_index {
            pattern_index = saved_pattern_index + 1;
            star_value_index += 1;
            value_index = star_value_index;
        } else {
            return false;
        }
    }

    while pattern_index < pattern_chars.len() && pattern_chars[pattern_index] == '*' {
        pattern_index += 1;
    }
    pattern_index == pattern_chars.len()
}

pub fn match_namespace_pattern(namespace: &str, patterns: &[String]) -> bool {
    for pattern in patterns {
        let cleaned = pattern.trim();
        if cleaned.is_empty() {
            continue;
        }
        if cleaned == "*" || cleaned == namespace || match_glob_pattern(namespace, cleaned) {
            return true;
        }
    }
    false
}

pub fn filter_namespaces_with_binding(
    is_owner: bool,
    namespaces: Vec<String>,
    project_id: Option<i64>,
    binding_patterns: Option<&[String]>,
) -> Vec<String> {
    if project_id.is_none() {
        return namespaces;
    }
    match binding_patterns {
        Some(patterns) => namespaces
            .into_iter()
            .filter(|namespace| match_namespace_pattern(namespace, patterns))
            .collect(),
        None => {
            if is_owner {
                namespaces
            } else {
                Vec::new()
            }
        }
    }
}

pub fn check_namespace_access(
    instance_enabled: bool,
    instance_name: &str,
    is_owner: bool,
    namespace: &str,
    project_id: Option<i64>,
    binding_patterns: Option<&[String]>,
) -> Result<(), (StatusCode, String)> {
    if !instance_enabled {
        return Err((
            StatusCode::FORBIDDEN,
            "目标容器镜像源实例已停用。".to_string(),
        ));
    }
    if project_id.is_none() {
        return Ok(());
    }
    match binding_patterns {
        None => {
            if is_owner {
                Ok(())
            } else {
                Err((
                    StatusCode::FORBIDDEN,
                    format!("当前项目未获得镜像源 {instance_name} 的访问授权。"),
                ))
            }
        }
        Some(patterns) => {
            if !namespace.is_empty() && !match_namespace_pattern(namespace, patterns) {
                return Err((
                    StatusCode::FORBIDDEN,
                    format!("命名空间 {namespace} 不在当前项目授权白名单内。"),
                ));
            }
            Ok(())
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProjectNamespaceBindingRecord {
    pub allowed_namespaces: Vec<String>,
    pub default_namespace: String,
}

pub async fn fetch_project_binding(
    pool: &PgPool,
    project_id: i64,
    instance_id: i64,
) -> Result<Option<ProjectNamespaceBindingRecord>, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT allowed_namespaces, default_namespace
         FROM public.container_registry_registryprojectnamespacebinding
         WHERE project_id = $1 AND instance_id = $2
         LIMIT 1",
    )
    .bind(project_id)
    .bind(instance_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询项目命名空间授权失败：{error}"),
        )
    })?;
    let Some(record) = row else {
        return Ok(None);
    };
    let allowed_value: Value = record
        .try_get("allowed_namespaces")
        .unwrap_or_else(|_| Value::Array(Vec::new()));
    let allowed_namespaces = allowed_value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(|item| item.trim().to_string())
                .filter(|item| !item.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let default_namespace: String = record.try_get("default_namespace").unwrap_or_default();
    Ok(Some(ProjectNamespaceBindingRecord {
        allowed_namespaces,
        default_namespace,
    }))
}

pub async fn filter_allowed_namespaces(
    pool: &PgPool,
    is_owner: bool,
    instance_id: i64,
    namespaces: Vec<String>,
    project_id: Option<i64>,
) -> Result<Vec<String>, (StatusCode, String)> {
    let binding = match project_id {
        Some(resolved_project_id) => fetch_project_binding(pool, resolved_project_id, instance_id).await?,
        None => None,
    };
    Ok(filter_namespaces_with_binding(
        is_owner,
        namespaces,
        project_id,
        binding.as_ref().map(|record| record.allowed_namespaces.as_slice()),
    ))
}

pub async fn assert_namespace_allowed(
    pool: &PgPool,
    is_owner: bool,
    instance_id: i64,
    instance_name: &str,
    instance_enabled: bool,
    namespace: &str,
    project_id: Option<i64>,
) -> Result<(), (StatusCode, String)> {
    let binding = match project_id {
        Some(resolved_project_id) => fetch_project_binding(pool, resolved_project_id, instance_id).await?,
        None => None,
    };
    check_namespace_access(
        instance_enabled,
        instance_name,
        is_owner,
        namespace,
        project_id,
        binding.as_ref().map(|record| record.allowed_namespaces.as_slice()),
    )
}
