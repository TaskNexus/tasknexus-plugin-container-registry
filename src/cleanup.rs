use axum::http::StatusCode;
use chrono::{Duration, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;

pub const CLEANUP_PROVIDER_AUDIT_LOGS: &str = "audit_logs";

pub const REGISTRY_WORKFLOW_SPEC_MARKDOWN: &str = "## 容器镜像中心工作流组件规范

容器镜像中心插件（首批支持阿里云 ACR 个人版与企业版及标准 OCI Registry）提供以下原子组件：

- `registry_get_auth_token`：动态签发阿里云 ACR 1 小时短期登录凭据（输出 `endpoint`、`vpc_endpoint`、`username`、`token`、`expires_at`）。
- `registry_verify_image`：校验镜像存在性、架构（如 `linux/amd64`）及企业版高危漏洞门禁，输出 `image_uri` 与不可变 `digest`。
- `registry_retag_image`：通过 OCI Manifest API 零下载服务端打新 Tag（如 `rc` 晋升为正式 `release`）。
- `registry_cleanup_tags`：执行安全清理策略（默认 `dry_run=true`），自动跳过受保护正则与 K8s 线上在用镜像。
- `registry_sync_k8s_secret`：将镜像源拉取凭据同步或轮转为指定 K8s 集群命名空间下的 `imagePullSecret`。
";

pub fn cleanup_providers_json() -> Value {
    json!({
        "providers": [
            {
                "key": CLEANUP_PROVIDER_AUDIT_LOGS,
                "name_zh": "容器镜像中心操作审计日志",
                "name_en": "Container Registry Audit Logs",
                "description_zh": "清理超过保留天数的镜像 Retag、Tag 删除、Webhook 触发与凭据签发审计日志。",
                "description_en": "Delete container registry operation audit logs past retention.",
                "default_enabled": true,
                "default_retention_days": 90,
                "min_retention_days": 7,
                "max_retention_days": 3650,
                "guard_note_zh": "仅清理历史操作审计日志，不会删除远端容器镜像 Tag 或保留策略配置。",
                "guard_note_en": "Only deletes historical audit logs; remote image tags and policies remain untouched."
            }
        ]
    })
}

pub fn workflow_spec_docs_json() -> Value {
    json!({
        "docs": [
            {
                "title": "容器镜像中心与阿里云 ACR 组件",
                "markdown": REGISTRY_WORKFLOW_SPEC_MARKDOWN,
                "order": 62
            }
        ]
    })
}

async fn select_expired_audit_log_ids(
    pool: &PgPool,
    retention_days: i64,
    keep_min: i64,
    max_items: i64,
) -> Result<Vec<i64>, (StatusCode, String)> {
    let clamped_days = retention_days.clamp(1, 3650);
    let clamped_max = max_items.clamp(1, 100_000);
    let clamped_keep_min = keep_min.max(0);
    let cutoff = Utc::now() - Duration::days(clamped_days);

    let total_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM public.container_registry_registryauditlog")
            .fetch_one(pool)
            .await
            .map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("统计容器镜像中心审计日志总数失败：{error}"),
                )
            })?;
    let max_deletable = (total_count - clamped_keep_min).max(0).min(clamped_max);
    if max_deletable == 0 {
        return Ok(Vec::new());
    }

    sqlx::query_scalar(
        "SELECT id::bigint
         FROM public.container_registry_registryauditlog
         WHERE created_at < $1
         ORDER BY created_at ASC, id ASC
         LIMIT $2",
    )
    .bind(cutoff)
    .bind(max_deletable)
    .fetch_all(pool)
    .await
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询待清理审计日志失败：{error}"),
        )
    })
}

pub async fn preview_audit_logs_cleanup(
    pool: &PgPool,
    retention_days: i64,
    keep_min: i64,
    max_items: i64,
) -> Result<i64, (StatusCode, String)> {
    let candidate_ids =
        select_expired_audit_log_ids(pool, retention_days, keep_min, max_items).await?;
    Ok(candidate_ids.len() as i64)
}

pub async fn execute_audit_logs_cleanup(
    pool: &PgPool,
    retention_days: i64,
    keep_min: i64,
    batch_size: i64,
    max_items: i64,
) -> Result<i64, (StatusCode, String)> {
    let candidate_ids =
        select_expired_audit_log_ids(pool, retention_days, keep_min, max_items).await?;
    let chunk_size = batch_size.clamp(1, 5000) as usize;
    let mut deleted_count = 0i64;
    for chunk in candidate_ids.chunks(chunk_size) {
        let result = sqlx::query(
            "DELETE FROM public.container_registry_registryauditlog WHERE id = ANY($1)",
        )
        .bind(chunk)
        .execute(pool)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("批量删除容器镜像中心审计日志失败：{error}"),
            )
        })?;
        deleted_count += result.rows_affected() as i64;
    }
    Ok(deleted_count)
}
