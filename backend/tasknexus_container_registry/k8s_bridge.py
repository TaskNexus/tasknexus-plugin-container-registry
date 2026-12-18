from __future__ import annotations

from typing import Any

from plugin_system.sdk.services import get_service

from .adapters import build_registry_adapter
from .adapters.base import normalize_registry_host
from .exceptions import RegistryPluginError
from .models import RegistryInstance


def _get_k8s_cluster_service():
    return get_service("k8s.clusters")


def is_k8s_plugin_available() -> bool:
    return _get_k8s_cluster_service() is not None


def list_k8s_clusters() -> list[dict[str, Any]]:
    service = _get_k8s_cluster_service()
    if service is None:
        return []
    return list(service.list_clusters())


def find_k8s_workloads_using_image(image_query: str) -> list[dict[str, Any]]:
    service = _get_k8s_cluster_service()
    if service is None or not image_query.strip():
        return []
    return list(service.find_workloads_using_image(image_query.strip()))


def sync_k8s_image_pull_secret(
    instance: RegistryInstance,
    *,
    cluster_ref: int | str,
    namespace: str,
    secret_name: str,
    use_vpc: bool = False,
) -> dict[str, Any]:
    service = _get_k8s_cluster_service()
    if service is None:
        raise RegistryPluginError("未检测到已启用的 Kubernetes 插件，无法同步 imagePullSecret。", 400)
    adapter = build_registry_adapter(instance)
    username = instance.registry_username.strip()
    password = adapter._decrypt_registry_password()
    if not username or not password:
        token_info = adapter.get_authorization_token()
        username = token_info["username"]
        password = token_info["token"]
    registry_host = normalize_registry_host(
        instance.vpc_endpoint if use_vpc and instance.vpc_endpoint else instance.endpoint
    )
    return service.upsert_image_pull_secret(
        cluster_ref,
        namespace,
        secret_name,
        registry_host,
        username,
        password,
    )
