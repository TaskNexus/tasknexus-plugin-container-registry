from __future__ import annotations

import time
from typing import Any

from .base import RegistryAdapter


class OciV2Adapter(RegistryAdapter):
    def test_connection(self) -> dict[str, Any]:
        started = time.monotonic()
        oci_client = self._build_oci_client(use_temporary_token=False)
        oci_client.ping()
        latency_ms = int((time.monotonic() - started) * 1000)
        return {
            "connected": True,
            "provider": self.instance.provider,
            "latency_ms": latency_ms,
            "message": "标准 OCI Registry V2 连接成功",
        }

    def list_namespaces(self) -> list[str]:
        oci_client = self._build_oci_client(use_temporary_token=False)
        try:
            catalog = oci_client.list_catalog()
        except Exception:
            return [self.instance.default_namespace] if self.instance.default_namespace else []
        namespaces = sorted({item.split("/", 1)[0] for item in catalog if "/" in item})
        if not namespaces and self.instance.default_namespace:
            return [self.instance.default_namespace]
        return namespaces

    def list_repositories(self, namespace: str, search: str = "") -> list[dict[str, Any]]:
        oci_client = self._build_oci_client(use_temporary_token=False)
        catalog = oci_client.list_catalog()
        prefix = f"{namespace}/" if namespace else ""
        keyword = search.strip().lower()
        items: list[dict[str, Any]] = []
        for full_name in catalog:
            if prefix and not full_name.startswith(prefix):
                continue
            repo_name = full_name[len(prefix) :] if prefix else full_name
            if keyword and keyword not in repo_name.lower():
                continue
            items.append(
                {
                    "namespace": namespace,
                    "name": repo_name,
                    "full_name": full_name,
                    "summary": "",
                    "repo_type": "PRIVATE",
                    "updated_at": "",
                }
            )
        return items

    def list_tags(self, namespace: str, repository: str) -> list[dict[str, Any]]:
        oci_client = self._build_oci_client(use_temporary_token=False)
        full_repo = f"{namespace}/{repository}" if namespace else repository
        tags = oci_client.list_tags(full_repo)
        return [
            {
                "tag": tag_name,
                "digest": "",
                "image_id": "",
                "size_bytes": 0,
                "status": "NORMAL",
                "pushed_at": "",
                "image_uri": self.build_image_uri(namespace, repository, tag_name),
                "vpc_image_uri": self.build_image_uri(namespace, repository, tag_name, use_vpc=True)
                if self.instance.vpc_endpoint
                else "",
            }
            for tag_name in tags
        ]
