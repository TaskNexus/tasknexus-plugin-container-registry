from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

from ..exceptions import RegistryPluginError
from .aliyun_signer import call_aliyun_rpc_api
from .base import RegistryAdapter, normalize_registry_host

ENTERPRISE_API_VERSION = "2018-12-01"


def _ms_to_iso(raw_value: Any) -> str:
    if not raw_value:
        return ""
    try:
        timestamp = int(raw_value) / 1000.0
        return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()
    except (TypeError, ValueError):
        return str(raw_value)


class AliyunEnterpriseAdapter(RegistryAdapter):
    def _api_host(self) -> str:
        region_id = self.instance.region_id.strip() or "cn-hangzhou"
        return f"cr.{region_id}.aliyuncs.com"

    def _require_instance_id(self) -> str:
        instance_id = self.instance.instance_id.strip()
        if not instance_id:
            raise RegistryPluginError("阿里云 ACR 企业版必须填写实例 ID（InstanceId，例如 cri-xxxx）。", 400)
        return instance_id

    def _call_enterprise(self, action: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        access_key_id, access_key_secret = self._decrypt_ak_sk()
        if not access_key_id or not access_key_secret:
            raise RegistryPluginError("阿里云 ACR 企业版必须配置 RAM AccessKeyId 与 AccessKeySecret。", 400)
        merged = {"InstanceId": self._require_instance_id(), **(params or {})}
        return call_aliyun_rpc_api(
            access_key_id=access_key_id,
            access_key_secret=access_key_secret,
            host=self._api_host(),
            api_version=ENTERPRISE_API_VERSION,
            action=action,
            params=merged,
            verify_ssl=self.instance.verify_ssl,
        )

    def _resolve_repo_id(self, namespace: str, repository: str) -> str:
        payload = self._call_enterprise(
            "GetRepository",
            {"RepoNamespaceName": namespace, "RepoName": repository},
        )
        repo_id = str(payload.get("RepoId") or "")
        if not repo_id:
            raise RegistryPluginError(f"未在阿里云 ACR 企业版中找到仓库 {namespace}/{repository}。", 404)
        return repo_id

    def test_connection(self) -> dict[str, Any]:
        started = time.monotonic()
        payload = self._call_enterprise("GetInstance")
        latency_ms = int((time.monotonic() - started) * 1000)
        instance_name = str(payload.get("InstanceName") or self.instance.instance_id)
        spec = str(payload.get("InstanceSpecification") or "Enterprise")
        return {
            "connected": True,
            "provider": self.instance.provider,
            "latency_ms": latency_ms,
            "instance_name": instance_name,
            "specification": spec,
            "message": f"阿里云 ACR 企业版连接成功（{instance_name} · {spec}）",
        }

    def list_namespaces(self) -> list[str]:
        payload = self._call_enterprise("ListNamespace", {"PageNo": 1, "PageSize": 100})
        raw_items = payload.get("Namespaces") or []
        return sorted(str(item.get("NamespaceName") or "") for item in raw_items if item.get("NamespaceName"))

    def list_repositories(self, namespace: str, search: str = "") -> list[dict[str, Any]]:
        params: dict[str, Any] = {
            "RepoNamespaceName": namespace,
            "PageNo": 1,
            "PageSize": 100,
        }
        if search.strip():
            params["RepoName"] = search.strip()
        payload = self._call_enterprise("ListRepository", params)
        raw_repos = payload.get("Repositories") or []
        items: list[dict[str, Any]] = []
        for repo in raw_repos:
            repo_name = str(repo.get("RepoName") or "")
            if not repo_name:
                continue
            items.append(
                {
                    "repo_id": str(repo.get("RepoId") or ""),
                    "namespace": str(repo.get("RepoNamespaceName") or namespace),
                    "name": repo_name,
                    "full_name": f"{namespace}/{repo_name}",
                    "summary": str(repo.get("Summary") or ""),
                    "repo_type": str(repo.get("RepoType") or "PRIVATE"),
                    "tag_immutability": bool(repo.get("TagImmutability", False)),
                    "updated_at": _ms_to_iso(repo.get("ModifiedTime")),
                }
            )
        items.sort(key=lambda item: item["updated_at"], reverse=True)
        return items

    def list_tags(self, namespace: str, repository: str) -> list[dict[str, Any]]:
        repo_id = self._resolve_repo_id(namespace, repository)
        payload = self._call_enterprise(
            "ListRepoTag",
            {"RepoId": repo_id, "PageNo": 1, "PageSize": 100},
        )
        raw_tags = payload.get("Images") or []
        items: list[dict[str, Any]] = []
        for entry in raw_tags:
            tag_name = str(entry.get("Tag") or "")
            if not tag_name:
                continue
            items.append(
                {
                    "tag": tag_name,
                    "digest": str(entry.get("Digest") or ""),
                    "image_id": str(entry.get("ImageId") or ""),
                    "size_bytes": int(entry.get("ImageSize") or 0),
                    "status": str(entry.get("Status") or "NORMAL"),
                    "pushed_at": _ms_to_iso(entry.get("ImageUpdate") or entry.get("ImageCreate")),
                    "image_uri": self.build_image_uri(namespace, repository, tag_name),
                    "vpc_image_uri": self.build_image_uri(namespace, repository, tag_name, use_vpc=True)
                    if self.instance.vpc_endpoint
                    else "",
                }
            )
        items.sort(key=lambda item: item["pushed_at"], reverse=True)
        return items

    def get_scan_summary(self, namespace: str, repository: str, tag: str) -> dict[str, Any] | None:
        try:
            repo_id = self._resolve_repo_id(namespace, repository)
            payload = self._call_enterprise(
                "GetRepoTagScanSummary",
                {"RepoId": repo_id, "Tag": tag},
            )
            return {
                "high": int(payload.get("HighSeverity") or 0),
                "medium": int(payload.get("MediumSeverity") or 0),
                "low": int(payload.get("LowSeverity") or 0),
                "unknown": int(payload.get("UnknownSeverity") or 0),
                "total": int(payload.get("TotalSeverity") or 0),
            }
        except RegistryPluginError:
            return None

    def get_authorization_token(self) -> dict[str, Any]:
        payload = self._call_enterprise("GetAuthorizationToken")
        username = str(payload.get("TempUsername") or "")
        token = str(payload.get("AuthorizationToken") or "")
        if not username or not token:
            raise RegistryPluginError("阿里云 ACR 企业版未返回有效的临时登录凭据。", 502)
        return {
            "endpoint": normalize_registry_host(self.instance.endpoint),
            "vpc_endpoint": normalize_registry_host(self.instance.vpc_endpoint) if self.instance.vpc_endpoint else "",
            "username": username,
            "token": token,
            "temporary": True,
            "expires_at": _ms_to_iso(payload.get("ExpireTime")),
        }

    def delete_tag(self, namespace: str, repository: str, tag: str) -> None:
        repo_id = self._resolve_repo_id(namespace, repository)
        self._call_enterprise("DeleteRepoTag", {"RepoId": repo_id, "Tag": tag})
