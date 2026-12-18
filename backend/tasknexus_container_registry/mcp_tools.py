from __future__ import annotations

from typing import Any

from plugin_system.base import PluginMcpTool

from .adapters import build_registry_adapter
from .exceptions import RegistryPluginError
from .k8s_bridge import find_k8s_workloads_using_image
from .models import RegistryInstance
from .permissions import assert_namespace_allowed, require_registry_permission, resolve_project


def _resolve_instance(instance_ref: str) -> RegistryInstance:
    cleaned = str(instance_ref or "").strip()
    if not cleaned:
        instance = (
            RegistryInstance.objects.filter(enabled=True, is_default=True).first()
            or RegistryInstance.objects.filter(enabled=True).first()
        )
    elif cleaned.isdigit():
        instance = RegistryInstance.objects.filter(id=int(cleaned), enabled=True).first()
    else:
        instance = RegistryInstance.objects.filter(slug=cleaned, enabled=True).first()
    if instance is None:
        raise RegistryPluginError(f"未找到可用的容器镜像源：{cleaned or '默认实例'}", 404)
    return instance


def build_registry_mcp_tools() -> list[PluginMcpTool]:
    def tool_list_instances(user, arguments: dict[str, Any]):
        project = resolve_project(arguments.get("project_id"))
        require_registry_permission(user, "container_registry.view", project)
        return {
            "instances": [
                {
                    "id": item.id,
                    "slug": item.slug,
                    "name": item.name,
                    "provider": item.provider,
                    "region_id": item.region_id,
                    "endpoint": item.endpoint,
                    "vpc_endpoint": item.vpc_endpoint,
                    "default_namespace": item.default_namespace,
                }
                for item in RegistryInstance.objects.filter(enabled=True)
            ]
        }

    def tool_list_repositories(user, arguments: dict[str, Any]):
        project = resolve_project(arguments.get("project_id"))
        require_registry_permission(user, "container_registry.view", project)
        instance = _resolve_instance(str(arguments.get("instance") or ""))
        namespace = str(arguments.get("namespace") or instance.default_namespace).strip()
        assert_namespace_allowed(user, instance, namespace, project)
        items = build_registry_adapter(instance).list_repositories(namespace, search=str(arguments.get("search") or ""))
        return {"instance": instance.slug, "namespace": namespace, "items": items}

    def tool_list_tags(user, arguments: dict[str, Any]):
        project = resolve_project(arguments.get("project_id"))
        require_registry_permission(user, "container_registry.view", project)
        instance = _resolve_instance(str(arguments.get("instance") or ""))
        namespace = str(arguments.get("namespace") or instance.default_namespace).strip()
        repository = str(arguments.get("repository") or "").strip()
        if not repository:
            raise RegistryPluginError("必须提供仓库名称 repository。", 400)
        assert_namespace_allowed(user, instance, namespace, project)
        tags = build_registry_adapter(instance).list_tags(namespace, repository)
        limit = max(1, min(int(arguments.get("limit") or 30), 100))
        return {"instance": instance.slug, "namespace": namespace, "repository": repository, "items": tags[:limit]}

    def tool_get_image_detail(user, arguments: dict[str, Any]):
        project = resolve_project(arguments.get("project_id"))
        require_registry_permission(user, "container_registry.view", project)
        instance = _resolve_instance(str(arguments.get("instance") or ""))
        namespace = str(arguments.get("namespace") or instance.default_namespace).strip()
        repository = str(arguments.get("repository") or "").strip()
        tag = str(arguments.get("tag") or "").strip()
        if not repository or not tag:
            raise RegistryPluginError("必须提供 repository 与 tag。", 400)
        assert_namespace_allowed(user, instance, namespace, project)
        detail = build_registry_adapter(instance).get_tag_detail(namespace, repository, tag)
        detail["k8s_references"] = find_k8s_workloads_using_image(f"/{namespace}/{repository}:{tag}")
        return detail

    def tool_check_image_exists(user, arguments: dict[str, Any]):
        project = resolve_project(arguments.get("project_id"))
        require_registry_permission(user, "container_registry.view", project)
        instance = _resolve_instance(str(arguments.get("instance") or ""))
        namespace = str(arguments.get("namespace") or instance.default_namespace).strip()
        repository = str(arguments.get("repository") or "").strip()
        tag = str(arguments.get("tag") or "").strip()
        if not repository or not tag:
            raise RegistryPluginError("必须提供 repository 与 tag。", 400)
        assert_namespace_allowed(user, instance, namespace, project)
        try:
            detail = build_registry_adapter(instance).get_tag_detail(namespace, repository, tag)
            return {
                "exists": True,
                "image_uri": detail["image_uri"],
                "digest": detail.get("digest") or "",
                "platforms": detail.get("platforms") or [],
                "size_bytes": detail.get("size_bytes") or 0,
            }
        except RegistryPluginError as error:
            if error.status_code == 404:
                return {"exists": False, "detail": error.message}
            raise

    return [
        PluginMcpTool(
            name="registry_list_instances",
            description="列出已启用的容器镜像源实例（阿里云 ACR 个人版/企业版及标准 OCI Registry）。",
            input_schema={
                "type": "object",
                "properties": {"project_id": {"type": "integer", "description": "可选项目 ID"}},
            },
            handler=tool_list_instances,
        ),
        PluginMcpTool(
            name="registry_list_repositories",
            description="列出指定镜像源与命名空间下的容器镜像仓库列表。",
            input_schema={
                "type": "object",
                "properties": {
                    "instance": {"type": "string", "description": "实例 slug 或 ID，留空使用默认实例"},
                    "namespace": {"type": "string", "description": "命名空间"},
                    "search": {"type": "string", "description": "可选仓库名关键词"},
                    "project_id": {"type": "integer", "description": "可选项目 ID"},
                },
            },
            handler=tool_list_repositories,
        ),
        PluginMcpTool(
            name="registry_list_tags",
            description="按推送时间倒序列出指定镜像仓库的 Tag 版本、Digest、体积与推送时间。",
            input_schema={
                "type": "object",
                "properties": {
                    "instance": {"type": "string", "description": "实例 slug 或 ID"},
                    "namespace": {"type": "string", "description": "命名空间"},
                    "repository": {"type": "string", "description": "仓库名"},
                    "limit": {"type": "integer", "description": "返回条数上限，默认 30"},
                    "project_id": {"type": "integer", "description": "可选项目 ID"},
                },
                "required": ["repository"],
            },
            handler=tool_list_tags,
        ),
        PluginMcpTool(
            name="registry_get_image_detail",
            description="获取指定镜像 Tag 的架构列表、Layers 体积拆解、企业版安全漏洞扫描摘要及 K8s 线上引用列表。",
            input_schema={
                "type": "object",
                "properties": {
                    "instance": {"type": "string", "description": "实例 slug 或 ID"},
                    "namespace": {"type": "string", "description": "命名空间"},
                    "repository": {"type": "string", "description": "仓库名"},
                    "tag": {"type": "string", "description": "镜像 Tag"},
                    "project_id": {"type": "integer", "description": "可选项目 ID"},
                },
                "required": ["repository", "tag"],
            },
            handler=tool_get_image_detail,
        ),
        PluginMcpTool(
            name="registry_check_image_exists",
            description="排查 K8s ImagePullBackOff 时核实目标镜像 Tag 是否存在以及支持的 CPU 架构（amd64/arm64）。",
            input_schema={
                "type": "object",
                "properties": {
                    "instance": {"type": "string", "description": "实例 slug 或 ID"},
                    "namespace": {"type": "string", "description": "命名空间"},
                    "repository": {"type": "string", "description": "仓库名"},
                    "tag": {"type": "string", "description": "镜像 Tag"},
                    "project_id": {"type": "integer", "description": "可选项目 ID"},
                },
                "required": ["repository", "tag"],
            },
            handler=tool_check_image_exists,
        ),
    ]
