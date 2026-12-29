use std::collections::HashMap;

use axum::http::{HeaderMap, StatusCode};
use chrono::{DateTime, Duration, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;

use crate::adapters::{RegistryAdapter, RegistryTagItem};
use crate::auth::match_glob_pattern;
use crate::k8s_bridge::find_k8s_workloads_using_image;
use crate::{RegistryInstanceRow, RegistryPluginState, fetch_instance_by_id};

#[derive(Debug, Clone)]
pub struct RetentionPolicyRecord {
    pub id: i64,
    pub name: String,
    pub instance_id: i64,
    pub namespace: String,
    pub repository_pattern: String,
    pub keep_last_count: i32,
    pub keep_days: i32,
    pub protected_tag_patterns: Vec<String>,
    pub skip_k8s_active: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetentionCandidate {
    pub repository: String,
    pub tag: String,
    pub size_bytes: u64,
    pub pushed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetentionSkippedK8s {
    pub repository: String,
    pub tag: String,
    pub workloads: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetentionSkippedProtected {
    pub repository: String,
    pub tag: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepositoryRetentionEvaluation {
    pub candidates: Vec<RetentionCandidate>,
    pub skipped_k8s: Vec<RetentionSkippedK8s>,
    pub skipped_protected: Vec<RetentionSkippedProtected>,
    pub reclaimable_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct RetentionRuleSpec {
    pub keep_last_count: usize,
    pub max_age_days: i64,
    pub include_tag_patterns: Vec<String>,
    pub protected_tag_patterns: Vec<String>,
    pub skip_k8s_active: bool,
}

pub fn parse_iso_datetime(raw_value: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw_value.trim();
    if trimmed.is_empty() {
        return None;
    }
    DateTime::parse_from_rfc3339(trimmed)
        .ok()
        .map(|parsed| parsed.with_timezone(&Utc))
}

fn compile_regex_list(patterns: &[String], field_label: &str) -> Result<Vec<Regex>, (StatusCode, String)> {
    let mut compiled = Vec::new();
    for pattern in patterns {
        let cleaned = pattern.trim();
        if cleaned.is_empty() {
            continue;
        }
        let regex = Regex::new(cleaned).map_err(|error| {
            (
                StatusCode::BAD_REQUEST,
                format!("{field_label}正则表达式「{cleaned}」语法无效：{error}"),
            )
        })?;
        compiled.push(regex);
    }
    Ok(compiled)
}

pub fn evaluate_repository_tags(
    repository: &str,
    tags: &[RegistryTagItem],
    rule: &RetentionRuleSpec,
    active_k8s_workloads_by_tag: &HashMap<String, Vec<String>>,
    now: DateTime<Utc>,
) -> Result<RepositoryRetentionEvaluation, (StatusCode, String)> {
    let include_regexes = compile_regex_list(&rule.include_tag_patterns, "匹配规则")?;
    let protected_regexes = compile_regex_list(&rule.protected_tag_patterns, "受保护 Tag ")?;
    let cutoff_time = if rule.max_age_days > 0 {
        Some(now - Duration::days(rule.max_age_days))
    } else {
        None
    };

    let mut candidates = Vec::new();
    let mut skipped_k8s = Vec::new();
    let mut skipped_protected = Vec::new();
    let mut reclaimable_bytes = 0u64;

    for (index, tag_entry) in tags.iter().enumerate() {
        let tag_name = &tag_entry.tag;
        if index < rule.keep_last_count {
            continue;
        }
        if !include_regexes.is_empty()
            && !include_regexes.iter().any(|regex| regex.is_match(tag_name))
        {
            continue;
        }
        if protected_regexes
            .iter()
            .any(|regex| regex.is_match(tag_name))
        {
            skipped_protected.push(RetentionSkippedProtected {
                repository: repository.to_string(),
                tag: tag_name.clone(),
                reason: "受保护正则".to_string(),
            });
            continue;
        }
        if let Some(cutoff) = cutoff_time
            && let Some(pushed_at) = parse_iso_datetime(&tag_entry.pushed_at)
            && pushed_at >= cutoff
        {
            continue;
        }
        if rule.skip_k8s_active
            && let Some(workloads) = active_k8s_workloads_by_tag.get(tag_name)
            && !workloads.is_empty()
        {
            skipped_k8s.push(RetentionSkippedK8s {
                repository: repository.to_string(),
                tag: tag_name.clone(),
                workloads: workloads.clone(),
            });
            continue;
        }

        reclaimable_bytes = reclaimable_bytes.saturating_add(tag_entry.size_bytes);
        candidates.push(RetentionCandidate {
            repository: repository.to_string(),
            tag: tag_name.clone(),
            size_bytes: tag_entry.size_bytes,
            pushed_at: tag_entry.pushed_at.clone(),
        });
    }

    Ok(RepositoryRetentionEvaluation {
        candidates,
        skipped_k8s,
        skipped_protected,
        reclaimable_bytes,
    })
}

pub async fn fetch_retention_policy_by_id(
    state: &RegistryPluginState,
    policy_id: i64,
) -> Result<(RetentionPolicyRecord, RegistryInstanceRow), (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT id::bigint AS id, name, instance_id::bigint AS instance_id, namespace,
                repository_pattern, keep_last_count, keep_days, protected_tag_patterns,
                skip_k8s_active, enabled
         FROM public.container_registry_registryretentionpolicy
         WHERE id = $1
         LIMIT 1",
    )
    .bind(policy_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询镜像清理策略失败：{error}"),
        )
    })?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "镜像清理策略不存在。".to_string()))?;

    let patterns_value: Value = row
        .try_get("protected_tag_patterns")
        .unwrap_or_else(|_| json!([]));
    let protected_tag_patterns = patterns_value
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

    let policy = RetentionPolicyRecord {
        id: row.try_get("id").unwrap_or_default(),
        name: row.try_get("name").unwrap_or_default(),
        instance_id: row.try_get("instance_id").unwrap_or_default(),
        namespace: row.try_get("namespace").unwrap_or_default(),
        repository_pattern: row
            .try_get("repository_pattern")
            .unwrap_or_else(|_| "*".to_string()),
        keep_last_count: row.try_get("keep_last_count").unwrap_or(20),
        keep_days: row.try_get("keep_days").unwrap_or(0),
        protected_tag_patterns,
        skip_k8s_active: row.try_get("skip_k8s_active").unwrap_or(true),
        enabled: row.try_get("enabled").unwrap_or(true),
    };
    let instance = fetch_instance_by_id(&state.pool, policy.instance_id).await?;
    Ok((policy, instance))
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_retention_policy(
    state: &RegistryPluginState,
    policy: &RetentionPolicyRecord,
    instance: &RegistryInstanceRow,
    dry_run: bool,
    operator_id: Option<i64>,
    source: &str,
    task_id: Option<i32>,
    caller_headers: Option<&HeaderMap>,
) -> Result<Value, (StatusCode, String)> {
    let adapter = RegistryAdapter::load(state, instance).await?;
    let repositories = adapter.list_repositories(&policy.namespace, "").await?;
    let repository_pattern = if policy.repository_pattern.trim().is_empty() {
        "*"
    } else {
        policy.repository_pattern.trim()
    };
    let matched_repositories: Vec<_> = repositories
        .into_iter()
        .filter(|repository| {
            repository_pattern == "*" || match_glob_pattern(&repository.name, repository_pattern)
        })
        .collect();

    let rule = RetentionRuleSpec {
        keep_last_count: policy.keep_last_count.max(0) as usize,
        max_age_days: i64::from(policy.keep_days.max(0)),
        include_tag_patterns: Vec::new(),
        protected_tag_patterns: policy.protected_tag_patterns.clone(),
        skip_k8s_active: policy.skip_k8s_active,
    };

    let now = Utc::now();
    let mut all_candidates = Vec::new();
    let mut all_deleted = Vec::new();
    let mut all_skipped_k8s = Vec::new();
    let mut all_skipped_protected = Vec::new();
    let mut total_reclaimable_bytes = 0u64;

    for repository in &matched_repositories {
        let tags = adapter.list_tags(&policy.namespace, &repository.name).await?;
        let mut active_k8s_by_tag: HashMap<String, Vec<String>> = HashMap::new();
        if policy.skip_k8s_active && tags.len() > rule.keep_last_count {
            let image_prefix = format!("/{}/{}:", policy.namespace, repository.name);
            let workloads =
                find_k8s_workloads_using_image(state, caller_headers, &image_prefix).await;
            for workload in workloads {
                let cluster_slug = workload
                    .get("cluster_slug")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let workload_namespace = workload
                    .get("namespace")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let workload_name = workload
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let label = format!("{cluster_slug}/{workload_namespace}/{workload_name}");
                if let Some(images) = workload.get("images").and_then(Value::as_array) {
                    for image_value in images {
                        if let Some(image_text) = image_value.as_str()
                            && image_text.contains(&image_prefix)
                            && let Some((_, raw_tag)) = image_text.rsplit_once(':')
                        {
                            let matched_tag = raw_tag.split('@').next().unwrap_or("").to_string();
                            if !matched_tag.is_empty() {
                                active_k8s_by_tag
                                    .entry(matched_tag)
                                    .or_default()
                                    .push(label.clone());
                            }
                        }
                    }
                }
            }
        }

        let evaluation = evaluate_repository_tags(
            &repository.name,
            &tags,
            &rule,
            &active_k8s_by_tag,
            now,
        )?;
        total_reclaimable_bytes =
            total_reclaimable_bytes.saturating_add(evaluation.reclaimable_bytes);
        all_skipped_k8s.extend(evaluation.skipped_k8s);
        all_skipped_protected.extend(evaluation.skipped_protected);

        for candidate in evaluation.candidates {
            if !dry_run {
                adapter
                    .delete_tag(&policy.namespace, &candidate.repository, &candidate.tag)
                    .await?;
                state
                    .record_audit_with_task(
                        Some(instance),
                        None,
                        operator_id,
                        source,
                        task_id,
                        &policy.namespace,
                        &candidate.repository,
                        &candidate.tag,
                        "retention.delete_tag",
                        &format!(
                            "清理策略 {} 删除过期镜像 {}/{}:{}",
                            policy.name, policy.namespace, candidate.repository, candidate.tag
                        ),
                        true,
                        "",
                    )
                    .await;
                all_deleted.push(candidate.clone());
            }
            all_candidates.push(candidate);
        }
    }

    let reclaimable_mb =
        ((total_reclaimable_bytes as f64 / (1024.0 * 1024.0)) * 100.0).round() / 100.0;
    let summary = format!(
        "{}：{} {} 个过期 Tag，释放 {:.2} MB，跳过 {} 个 K8s 在用镜像、{} 个受保护 Tag。",
        if dry_run { "Dry-Run 预演" } else { "清理完成" },
        if dry_run { "预计清理" } else { "已删除" },
        all_candidates.len(),
        reclaimable_mb,
        all_skipped_k8s.len(),
        all_skipped_protected.len()
    );
    let truncated_summary: String = summary.chars().take(512).collect();

    sqlx::query(
        "UPDATE public.container_registry_registryretentionpolicy
         SET last_run_at = NOW(), last_run_summary = $2, updated_at = NOW()
         WHERE id = $1",
    )
    .bind(policy.id)
    .bind(&truncated_summary)
    .execute(&state.pool)
    .await
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("更新清理策略执行状态失败：{error}"),
        )
    })?;

    Ok(json!({
        "dry_run": dry_run,
        "policy_id": policy.id,
        "policy_name": policy.name,
        "scanned_repositories": matched_repositories.len(),
        "candidates": all_candidates,
        "deleted": all_deleted,
        "skipped_k8s": all_skipped_k8s,
        "skipped_protected": all_skipped_protected,
        "reclaimable_bytes": total_reclaimable_bytes,
        "summary": summary
    }))
}
