from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

from ..exceptions import RegistryPluginError
from .aliyun_signer import call_aliyun_roa_api
from .base import RegistryAdapter, normalize_registry_host

PERSONAL_API_VERSION = "2016-06-07"


def _ms_to_iso(raw_value: Any) -> str:
    if not raw_value:
        return ""
    try:
        timestamp = int(raw_value) / 1000.0
        return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()
    except (TypeError, ValueError):
        return str(raw_value)


class AliyunPersonalAdapter(RegistryAdapter):
    def _api_host(self) -> str:
        region_id = self.instance.region_id.strip() or "cn-hangzhou"
        return f"cr.{region_id}.aliyuncs.com"

    def _call_personal(
        self,
        method: str,
        path: str,
        query_params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        access_key_id, access_key_secret = self._decrypt_ak_sk()
        if not access_key_id or not access_key_secret:
            raise RegistryPluginError("请配置阿里云 RAM AccessKeyId 与 AccessKeySecret。", 400)
        return call_aliyun_roa_api(
            access_key_id=access_key_id,
            access_key_secret=access_key_secret,
            host=self._api_host(),
            api_version=PERSONAL_API_VERSION,
            method=method,
            path=path,
            query_params=query_params,
            verify_ssl=self.instance.verify_ssl,
        )

    def _has_ak_sk(self) -> bool:
        ak, sk = self._decrypt_ak_sk()
        return bool(ak and sk)

    def test_connection(self) -> dict[str, Any]:
        started = time.monotonic()
        if self._has_ak_sk():
            namespaces = self.list_namespaces()
            latency_ms = int((time.monotonic() - started) * 1000)
            return {
                "connected": True,
                "provider": self.instance.provider,
                "latency_ms": latency_ms,
                "namespace_count": len(namespaces),
                "message": f"阿里云 ACR 个人版连接成功（{len(namespaces)} 个命名空间）",
            }
        oci_client = self._build_oci_client(use_temporary_token=False)
        oci_client.ping()
        latency_ms = int((time.monotonic() - started) * 1000)
        return {
            "connected": True,
            "provider": self.instance.provider,
            "latency_ms": latency_ms,
            "namespace_count": 0,
            "message": "Registry V2 凭据连接成功",
        }

    def list_namespaces(self) -> list[str]:
        if not self._has_ak_sk():
            return [self.instance.default_namespace] if self.instance.default_namespace else []
        payload = self._call_personal("GET", "/namespace")
        raw_items = (payload.get("data") or {}).get("namespaces") or []
        return sorted(str(item.get("namespace") or "") for item in raw_items if item.get("namespace"))

    def list_repositories(self, namespace: str, search: str = "") -> list[dict[str, Any]]:
        if not self._has_ak_sk():
            oci_client = self._build_oci_client(use_temporary_token=False)
            catalog = oci_client.list_catalog()
            prefix = f"{namespace}/"
            items = []
            for full_name in catalog:
                if not full_name.startswith(prefix):
                    continue
                repo_name = full_name[len(prefix) :]
                if search and search.lower() not in repo_name.lower():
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

        payload = self._call_personal(
            "GET",
            f"/repos/{namespace}",
            query_params={"page": 1, "pageSize": 100},
        )
        raw_repos = (payload.get("data") or {}).get("repos") or []
        keyword = search.strip().lower()
        result: list[dict[str, Any]] = []
        for repo in raw_repos:
            repo_name = str(repo.get("repoName") or "")
            if not repo_name:
                continue
            if keyword and keyword not in repo_name.lower():
                continue
            result.append(
                {
                    "namespace": str(repo.get("repoNamespace") or namespace),
                    "name": repo_name,
                    "full_name": f"{namespace}/{repo_name}",
                    "summary": str(repo.get("summary") or ""),
                    "repo_type": str(repo.get("repoType") or "PRIVATE"),
                    "updated_at": _ms_to_iso(repo.get("gmtModified")),
                }
            )
        result.sort(key=lambda item: item["updated_at"], reverse=True)
        return result

    def list_tags(self, namespace: str, repository: str) -> list[dict[str, Any]]:
        if not self._has_ak_sk():
            oci_client = self._build_oci_client(use_temporary_token=False)
            tags = oci_client.list_tags(f"{namespace}/{repository}")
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

        payload = self._call_personal(
            "GET",
            f"/repos/{namespace}/{repository}/tags",
            query_params={"page": 1, "pageSize": 100},
        )
        raw_tags = (payload.get("data") or {}).get("tags") or []
        items: list[dict[str, Any]] = []
        for entry in raw_tags:
            tag_name = str(entry.get("tag") or "")
            if not tag_name:
                continue
            items.append(
                {
                    "tag": tag_name,
                    "digest": str(entry.get("digest") or ""),
                    "image_id": str(entry.get("imageId") or ""),
                    "size_bytes": int(entry.get("imageSize") or 0),
                    "status": str(entry.get("status") or "NORMAL"),
                    "pushed_at": _ms_to_iso(entry.get("imageUpdate") or entry.get("imageCreate")),
                    "image_uri": self.build_image_uri(namespace, repository, tag_name),
                    "vpc_image_uri": self.build_image_uri(namespace, repository, tag_name, use_vpc=True)
                    if self.instance.vpc_endpoint
                    else "",
                }
            )
        items.sort(key=lambda item: item["pushed_at"], reverse=True)
        return items

    def get_authorization_token(self) -> dict[str, Any]:
        if not self._has_ak_sk():
            return super().get_authorization_token()
        payload = self._call_personal("GET", "/tokens")
        data = payload.get("data") or {}
        username = str(data.get("tempUserName") or "")
        token = str(data.get("authorizationToken") or "")
        if not username or not token:
            raise RegistryPluginError("阿里云 ACR 个人版未返回有效的临时登录凭据。", 502)
        return {
            "endpoint": normalize_registry_host(self.instance.endpoint),
            "vpc_endpoint": normalize_registry_host(self.instance.vpc_endpoint) if self.instance.vpc_endpoint else "",
            "username": username,
            "token": token,
            "temporary": True,
            "expires_at": _ms_to_iso(data.get("expireDate")),
        }

    def delete_tag(self, namespace: str, repository: str, tag: str) -> None:
        if self._has_ak_sk():
            self._call_personal("DELETE", f"/repos/{namespace}/{repository}/tags/{tag}")
            return
        super().delete_tag(namespace, repository, tag)
