from __future__ import annotations

import fnmatch

from config.permissions import check_platform_permission, check_project_permission
from projects.models import Project

from .exceptions import RegistryPluginError
from .models import RegistryAuditLog, RegistryInstance, RegistryProjectNamespaceBinding


def resolve_project(project_id: int | str | None) -> Project | None:
    if project_id in (None, ""):
        return None
    try:
        parsed = int(project_id)
    except (TypeError, ValueError) as error:
        raise RegistryPluginError("项目 ID 格式无效。", 400) from error
    project = Project.objects.filter(id=parsed).first()
    if project is None:
        raise RegistryPluginError("指定的项目不存在。", 404)
    return project


def require_registry_permission(user, action: str, project: Project | None = None) -> None:
    if project is not None:
        check_project_permission(user, project, action)
        return
    check_platform_permission(user, action)


def is_platform_owner(user) -> bool:
    return getattr(user, "platform_role", None) == "OWNER"


def match_namespace_pattern(namespace: str, patterns: list[str]) -> bool:
    for pattern in patterns:
        cleaned = str(pattern).strip()
        if not cleaned:
            continue
        if cleaned == "*" or cleaned == namespace or fnmatch.fnmatchcase(namespace, cleaned):
            return True
    return False


def filter_allowed_namespaces(
    user,
    instance: RegistryInstance,
    namespaces: list[str],
    project: Project | None = None,
) -> list[str]:
    if project is None:
        return namespaces
    binding = RegistryProjectNamespaceBinding.objects.filter(project=project, instance=instance).first()
    if binding is None:
        return namespaces if is_platform_owner(user) else []
    patterns = list(binding.allowed_namespaces or [])
    return [namespace for namespace in namespaces if match_namespace_pattern(namespace, patterns)]


def assert_namespace_allowed(
    user,
    instance: RegistryInstance,
    namespace: str,
    project: Project | None = None,
) -> None:
    if not instance.enabled:
        raise RegistryPluginError("目标容器镜像源实例已停用。", 403)
    if project is None:
        return
    binding = RegistryProjectNamespaceBinding.objects.filter(project=project, instance=instance).first()
    if binding is None:
        if is_platform_owner(user):
            return
        raise RegistryPluginError(f"当前项目未获得镜像源 {instance.name} 的访问授权。", 403)
    if namespace and not match_namespace_pattern(namespace, list(binding.allowed_namespaces or [])):
        raise RegistryPluginError(f"命名空间 {namespace} 不在当前项目授权白名单内。", 403)


def record_audit_log(
    *,
    instance: RegistryInstance | None,
    operator,
    action: str,
    namespace: str = "",
    repository: str = "",
    tag: str = "",
    summary: str = "",
    succeeded: bool = True,
    error_message: str = "",
    project: Project | None = None,
    source: str = RegistryAuditLog.Sources.CONSOLE,
    task_id: int | None = None,
) -> RegistryAuditLog:
    return RegistryAuditLog.objects.create(
        instance=instance,
        instance_slug=instance.slug if instance else "",
        project=project,
        operator=operator if getattr(operator, "is_authenticated", False) else None,
        source=source,
        task_id=task_id,
        namespace=namespace,
        repository=repository,
        tag=tag,
        action=action,
        summary=summary[:512],
        succeeded=succeeded,
        error_message=error_message[:4096],
    )
