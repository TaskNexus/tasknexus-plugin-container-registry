from __future__ import annotations

from typing import Any

from .adapters import build_registry_adapter
from .exceptions import RegistryPluginError
from .models import RegistryInstance


def _resolve_instance(instance_ref: int | str = "") -> RegistryInstance:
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
        raise RegistryPluginError(f"未找到已启用的容器镜像源：{cleaned or '默认实例'}", 404)
    return instance


class RegistryImagesService:
    def list_instances(self) -> list[dict[str, Any]]:
        return [
            {
                "id": item.id,
                "name": item.name,
                "slug": item.slug,
                "provider": item.provider,
                "endpoint": item.endpoint,
                "vpc_endpoint": item.vpc_endpoint,
                "default_namespace": item.default_namespace,
            }
            for item in RegistryInstance.objects.filter(enabled=True)
        ]

    def list_repositories(self, instance_ref: int | str, namespace: str, search: str = "") -> list[dict[str, Any]]:
        instance = _resolve_instance(instance_ref)
        return build_registry_adapter(instance).list_repositories(namespace, search=search)

    def list_tags(self, instance_ref: int | str, namespace: str, repository: str) -> list[dict[str, Any]]:
        instance = _resolve_instance(instance_ref)
        return build_registry_adapter(instance).list_tags(namespace, repository)

    def get_tag_detail(self, instance_ref: int | str, namespace: str, repository: str, tag: str) -> dict[str, Any]:
        instance = _resolve_instance(instance_ref)
        return build_registry_adapter(instance).get_tag_detail(namespace, repository, tag)


class RegistryAuthService:
    def get_authorization_token(self, instance_ref: int | str = "") -> dict[str, Any]:
        instance = _resolve_instance(instance_ref)
        return build_registry_adapter(instance).get_authorization_token()


registry_images_service = RegistryImagesService()
registry_auth_service = RegistryAuthService()
