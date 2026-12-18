from __future__ import annotations

import fnmatch
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from django.utils import timezone as django_timezone

from .adapters import build_registry_adapter
from .k8s_bridge import find_k8s_workloads_using_image
from .models import RegistryAuditLog, RegistryRetentionPolicy
from .permissions import record_audit_log


def _parse_iso_datetime(raw_value: str) -> datetime | None:
    if not raw_value:
        return None
    cleaned = raw_value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(cleaned)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _matches_any_regex(value: str, patterns: list[str]) -> bool:
    for pattern in patterns:
        cleaned = str(pattern).strip()
        if not cleaned:
            continue
        if re.search(cleaned, value):
            return True
    return False


def execute_retention_policy(
    policy: RegistryRetentionPolicy,
    *,
    dry_run: bool = True,
    operator=None,
    source: str = RegistryAuditLog.Sources.CONSOLE,
    task_id: int | None = None,
) -> dict[str, Any]:
    adapter = build_registry_adapter(policy.instance)
    repositories = adapter.list_repositories(policy.namespace)
    repo_pattern = policy.repository_pattern.strip() or "*"
    matched_repos = [
        repo
        for repo in repositories
        if repo_pattern == "*" or fnmatch.fnmatchcase(repo["name"], repo_pattern)
    ]

    cutoff_time = (
        datetime.now(timezone.utc) - timedelta(days=policy.keep_days)
        if policy.keep_days > 0
        else None
    )
    protected_patterns = list(policy.protected_tag_patterns or [])

    candidates: list[dict[str, Any]] = []
    skipped_k8s: list[dict[str, Any]] = []
    skipped_protected: list[dict[str, Any]] = []
    deleted_items: list[dict[str, Any]] = []
    reclaimable_bytes = 0

    for repo in matched_repos:
        repo_name = repo["name"]
        tags = adapter.list_tags(policy.namespace, repo_name)
        for index, tag_entry in enumerate(tags):
            tag_name = tag_entry["tag"]
            if index < policy.keep_last_count:
                continue
            if _matches_any_regex(tag_name, protected_patterns):
                skipped_protected.append({"repository": repo_name, "tag": tag_name, "reason": "受保护正则"})
                continue
            pushed_at = _parse_iso_datetime(tag_entry.get("pushed_at") or "")
            if cutoff_time is not None and pushed_at is not None and pushed_at >= cutoff_time:
                continue

            if policy.skip_k8s_active:
                active_refs = find_k8s_workloads_using_image(f"/{policy.namespace}/{repo_name}:{tag_name}")
                if active_refs:
                    skipped_k8s.append(
                        {
                            "repository": repo_name,
                            "tag": tag_name,
                            "workloads": [f"{ref['cluster_slug']}/{ref['namespace']}/{ref['name']}" for ref in active_refs],
                        }
                    )
                    continue

            size_bytes = int(tag_entry.get("size_bytes") or 0)
            reclaimable_bytes += size_bytes
            item_record = {
                "repository": repo_name,
                "tag": tag_name,
                "size_bytes": size_bytes,
                "pushed_at": tag_entry.get("pushed_at") or "",
            }
            candidates.append(item_record)
            if not dry_run:
                adapter.delete_tag(policy.namespace, repo_name, tag_name)
                deleted_items.append(item_record)
                record_audit_log(
                    instance=policy.instance,
                    operator=operator,
                    source=source,
                    task_id=task_id,
                    namespace=policy.namespace,
                    repository=repo_name,
                    tag=tag_name,
                    action="retention.delete_tag",
                    summary=f"清理策略 {policy.name} 删除过期镜像 {policy.namespace}/{repo_name}:{tag_name}",
                )

    summary = (
        f"{'Dry-Run 预演' if dry_run else '清理完成'}："
        f"{'预计清理' if dry_run else '已删除'} {len(candidates)} 个过期 Tag，"
        f"释放 {round(reclaimable_bytes / (1024 * 1024), 2)} MB，"
        f"跳过 {len(skipped_k8s)} 个 K8s 在用镜像、{len(skipped_protected)} 个受保护 Tag。"
    )
    policy.last_run_at = django_timezone.now()
    policy.last_run_summary = summary[:512]
    policy.save(update_fields=["last_run_at", "last_run_summary", "updated_at"])

    return {
        "dry_run": dry_run,
        "policy_id": policy.id,
        "policy_name": policy.name,
        "scanned_repositories": len(matched_repos),
        "candidates": candidates,
        "deleted": deleted_items,
        "skipped_k8s": skipped_k8s,
        "skipped_protected": skipped_protected,
        "reclaimable_bytes": reclaimable_bytes,
        "summary": summary,
    }
