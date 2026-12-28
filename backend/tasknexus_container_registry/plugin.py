from plugin_system.base import (
    PluginCleanupProvider,
    PluginMcpTool,
    PluginParamControlType,
    PluginPermissionGroup,
    PluginUrlMount,
    PluginWorkflowSpecDoc,
    TaskNexusPlugin,
)

from .constants import PLUGIN_ID, REGISTRY_PERMISSIONS


class ContainerRegistryPlugin(TaskNexusPlugin):
    plugin_id = PLUGIN_ID
    name = "容器镜像中心"
    version = "0.1.0"
    description = "通用容器镜像存储管理底座（Adapter 架构），首批支持阿里云 ACR 个人版与企业版（EE）及标准 OCI Registry。"

    def get_django_apps(self) -> list[str]:
        return ["tasknexus_container_registry.apps.ContainerRegistryConfig"]

    def get_component_paths(self) -> list[str]:
        return ["tasknexus_container_registry.components"]

    def get_url_mounts(self) -> list[PluginUrlMount]:
        return [
            PluginUrlMount(prefix="api/container-registry/", urlconf="tasknexus_container_registry.urls"),
        ]

    def get_param_control_types(self) -> list[PluginParamControlType]:
        return [
            PluginParamControlType(
                key="registry_image_tag",
                supported_value_types=("string",),
                multi_value_default=False,
                label_zh="容器镜像版本（Tag）",
                label_en="Container Image Tag",
            ),
        ]

    def get_permissions(self) -> dict[str, str]:
        return dict(REGISTRY_PERMISSIONS)

    def get_permission_groups(self) -> list[PluginPermissionGroup]:
        return [
            PluginPermissionGroup(
                key="container_registry",
                label_zh="容器镜像中心",
                label_en="Container Registry",
                permissions=(
                    {"key": "container_registry.view", "default_role": "REPORTER", "label_zh": "浏览镜像源、仓库、Tag、层分析与安全扫描", "label_en": "Browse registries, repositories, tags, layers, and scans"},
                    {"key": "container_registry.pull_token", "default_role": "DEVELOPER", "label_zh": "签发临时拉取/推送登录凭据", "label_en": "Issue temporary pull/push credentials"},
                    {"key": "container_registry.operate", "default_role": "DEVELOPER", "label_zh": "执行零下载 Retag 晋升与同步 K8s PullSecret", "label_en": "Retag images and sync K8s imagePullSecrets"},
                    {"key": "container_registry.delete", "default_role": "MAINTAINER", "label_zh": "删除镜像 Tag 与执行保留清理策略", "label_en": "Delete image tags and execute retention cleanup"},
                    {"key": "container_registry.manage", "default_role": "OWNER", "label_zh": "管理镜像源实例、项目命名空间授权、清理策略与 Push Webhook", "label_en": "Manage registry instances, namespace bindings, retention policies, and webhooks"},
                ),
            )
        ]

    def get_services(self) -> dict:
        from .services import registry_auth_service, registry_images_service

        return {
            "registry.images": registry_images_service,
            "registry.auth": registry_auth_service,
        }

    def get_workflow_spec_docs(self) -> list[PluginWorkflowSpecDoc]:
        from .workflow_docs import build_registry_workflow_spec_docs

        return build_registry_workflow_spec_docs()

    def get_mcp_tools(self) -> list[PluginMcpTool]:
        from .mcp_tools import build_registry_mcp_tools

        return build_registry_mcp_tools()

    def get_cleanup_providers(self) -> list[PluginCleanupProvider]:
        from .cleanup import build_container_registry_cleanup_providers

        return build_container_registry_cleanup_providers()
