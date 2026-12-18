from __future__ import annotations

import json
import re
from typing import Any

import requests

from plugin_system.crypto import decrypt_secret

from ..exceptions import RegistryPluginError
from ..models import RegistryInstance

MANIFEST_ACCEPT_HEADER = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)
WWW_AUTH_PARAM_PATTERN = re.compile(r'([a-zA-Z0-9_]+)="([^"]*)"')


def normalize_registry_host(raw_endpoint: str) -> str:
    cleaned = str(raw_endpoint or "").strip().rstrip("/")
    if cleaned.startswith("https://"):
        return cleaned[8:]
    if cleaned.startswith("http://"):
        return cleaned[7:]
    return cleaned


def build_registry_scheme_url(raw_endpoint: str) -> str:
    cleaned = str(raw_endpoint or "").strip().rstrip("/")
    if cleaned.startswith(("http://", "https://")):
        return cleaned
    return f"https://{cleaned}"


class OciV2Client:
    def __init__(
        self,
        endpoint: str,
        *,
        username: str = "",
        password: str = "",
        verify_ssl: bool = True,
        timeout: int = 15,
    ):
        self.base_url = build_registry_scheme_url(endpoint)
        self.host = normalize_registry_host(endpoint)
        self.username = username
        self.password = password
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.token_cache: dict[str, str] = {}

    def _fetch_bearer_token(self, www_authenticate: str) -> str:
        params = dict(WWW_AUTH_PARAM_PATTERN.findall(www_authenticate))
        realm = params.get("realm")
        if not realm:
            raise RegistryPluginError("容器镜像仓库认证响应缺少 realm 参数。", 401)
        query: dict[str, str] = {}
        if params.get("service"):
            query["service"] = params["service"]
        if params.get("scope"):
            query["scope"] = params["scope"]
        cache_key = f"{realm}|{query.get('service', '')}|{query.get('scope', '')}"
        if cache_key in self.token_cache:
            return self.token_cache[cache_key]

        auth = (self.username, self.password) if self.username else None
        try:
            response = requests.get(
                realm,
                params=query,
                auth=auth,
                timeout=self.timeout,
                verify=self.verify_ssl,
            )
        except requests.RequestException as error:
            raise RegistryPluginError(f"获取镜像仓库认证令牌失败：{error}", 502) from error
        if response.status_code in (401, 403):
            raise RegistryPluginError("镜像仓库账号或令牌认证失败，请检查凭据配置。", response.status_code)
        if response.status_code != 200:
            raise RegistryPluginError(f"获取镜像仓库认证令牌失败（HTTP {response.status_code}）。", 502)
        payload = response.json()
        token = str(payload.get("token") or payload.get("access_token") or "")
        if not token:
            raise RegistryPluginError("镜像仓库未返回有效认证令牌。", 401)
        self.token_cache[cache_key] = token
        return token

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        data: bytes | None = None,
    ) -> requests.Response:
        url = f"{self.base_url}{path}"
        request_headers = dict(headers or {})
        try:
            response = requests.request(
                method,
                url,
                headers=request_headers,
                params=params,
                data=data,
                timeout=self.timeout,
                verify=self.verify_ssl,
            )
        except requests.RequestException as error:
            raise RegistryPluginError(f"连接镜像仓库 {self.host} 失败：{error}", 502) from error

        if response.status_code == 401:
            challenge = response.headers.get("WWW-Authenticate") or ""
            if challenge.lower().startswith("bearer "):
                token = self._fetch_bearer_token(challenge)
                request_headers["Authorization"] = f"Bearer {token}"
                response = requests.request(
                    method,
                    url,
                    headers=request_headers,
                    params=params,
                    data=data,
                    timeout=self.timeout,
                    verify=self.verify_ssl,
                )
            elif challenge.lower().startswith("basic ") and self.username:
                response = requests.request(
                    method,
                    url,
                    headers=request_headers,
                    params=params,
                    data=data,
                    auth=(self.username, self.password),
                    timeout=self.timeout,
                    verify=self.verify_ssl,
                )
        return response

    def ping(self) -> bool:
        response = self.request("GET", "/v2/")
        if response.status_code != 200:
            raise RegistryPluginError(f"镜像仓库连通性检测失败（HTTP {response.status_code}）。", 502)
        return True

    def list_catalog(self, limit: int = 200) -> list[str]:
        response = self.request("GET", "/v2/_catalog", params={"n": limit})
        if response.status_code != 200:
            raise RegistryPluginError(f"获取镜像仓库目录失败（HTTP {response.status_code}）。", response.status_code)
        payload = response.json()
        return list(payload.get("repositories") or [])

    def list_tags(self, repository_full_name: str) -> list[str]:
        response = self.request("GET", f"/v2/{repository_full_name}/tags/list")
        if response.status_code == 404:
            return []
        if response.status_code != 200:
            raise RegistryPluginError(f"获取镜像 Tag 列表失败（HTTP {response.status_code}）。", response.status_code)
        payload = response.json()
        return list(payload.get("tags") or [])

    def get_manifest_and_config(self, repository_full_name: str, reference: str) -> dict[str, Any]:
        response = self.request(
            "GET",
            f"/v2/{repository_full_name}/manifests/{reference}",
            headers={"Accept": MANIFEST_ACCEPT_HEADER},
        )
        if response.status_code == 404:
            raise RegistryPluginError(f"未找到目标镜像 {repository_full_name}:{reference}。", 404)
        if response.status_code != 200:
            raise RegistryPluginError(f"获取镜像 Manifest 失败（HTTP {response.status_code}）。", response.status_code)

        manifest_digest = str(response.headers.get("Docker-Content-Digest") or "")
        media_type = str(response.headers.get("Content-Type") or "")
        manifest_body = response.json()
        platforms: list[str] = []

        selected_manifest = manifest_body
        if isinstance(manifest_body.get("manifests"), list):
            for entry in manifest_body["manifests"]:
                platform_obj = entry.get("platform") or {}
                os_name = platform_obj.get("os") or ""
                arch_name = platform_obj.get("architecture") or ""
                if os_name and arch_name and os_name != "unknown":
                    platforms.append(f"{os_name}/{arch_name}")
            first_amd64 = next(
                (
                    entry
                    for entry in manifest_body["manifests"]
                    if (entry.get("platform") or {}).get("architecture") == "amd64"
                ),
                manifest_body["manifests"][0] if manifest_body["manifests"] else None,
            )
            if first_amd64 and first_amd64.get("digest"):
                child_resp = self.request(
                    "GET",
                    f"/v2/{repository_full_name}/manifests/{first_amd64['digest']}",
                    headers={"Accept": MANIFEST_ACCEPT_HEADER},
                )
                if child_resp.status_code == 200:
                    selected_manifest = child_resp.json()

        raw_layers = list(selected_manifest.get("layers") or [])
        total_size_bytes = sum(int(layer.get("size") or 0) for layer in raw_layers)
        config_digest = str((selected_manifest.get("config") or {}).get("digest") or "")

        config_payload: dict[str, Any] = {}
        if config_digest:
            blob_response = self.request("GET", f"/v2/{repository_full_name}/blobs/{config_digest}")
            if blob_response.status_code == 200:
                config_payload = blob_response.json()

        os_name = str(config_payload.get("os") or "")
        arch_name = str(config_payload.get("architecture") or "")
        if not platforms and os_name and arch_name:
            platforms.append(f"{os_name}/{arch_name}")

        history = list(config_payload.get("history") or [])
        layers_detail: list[dict[str, Any]] = []
        layer_cursor = 0
        for index, history_entry in enumerate(history):
            is_empty = bool(history_entry.get("empty_layer", False))
            layer_size = 0
            layer_digest = ""
            if not is_empty and layer_cursor < len(raw_layers):
                layer_size = int(raw_layers[layer_cursor].get("size") or 0)
                layer_digest = str(raw_layers[layer_cursor].get("digest") or "")
                layer_cursor += 1
            created_by = str(history_entry.get("created_by") or "")
            cleaned_instruction = created_by.replace("/bin/sh -c #(nop) ", "").replace("/bin/sh -c ", "RUN ").strip()
            layers_detail.append(
                {
                    "index": index + 1,
                    "instruction": cleaned_instruction or "(layer)",
                    "digest": layer_digest,
                    "size_bytes": layer_size,
                    "ratio_percent": round((layer_size / total_size_bytes) * 100, 1) if total_size_bytes > 0 else 0.0,
                    "empty_layer": is_empty,
                }
            )

        container_config = config_payload.get("config") or {}
        return {
            "digest": manifest_digest,
            "media_type": media_type,
            "size_bytes": total_size_bytes,
            "platforms": list(dict.fromkeys(platforms)),
            "created_at": str(config_payload.get("created") or ""),
            "labels": dict(container_config.get("Labels") or {}),
            "env": list(container_config.get("Env") or []),
            "entrypoint": list(container_config.get("Entrypoint") or []),
            "cmd": list(container_config.get("Cmd") or []),
            "layers": layers_detail,
            "manifest": manifest_body,
        }

    def retag(self, repository_full_name: str, source_tag: str, target_tag: str) -> dict[str, str]:
        get_resp = self.request(
            "GET",
            f"/v2/{repository_full_name}/manifests/{source_tag}",
            headers={"Accept": MANIFEST_ACCEPT_HEADER},
        )
        if get_resp.status_code == 404:
            raise RegistryPluginError(f"源镜像 Tag 不存在：{repository_full_name}:{source_tag}", 404)
        if get_resp.status_code != 200:
            raise RegistryPluginError(f"读取源镜像 Manifest 失败（HTTP {get_resp.status_code}）。", get_resp.status_code)

        media_type = str(
            get_resp.headers.get("Content-Type")
            or "application/vnd.docker.distribution.manifest.v2+json"
        )
        put_resp = self.request(
            "PUT",
            f"/v2/{repository_full_name}/manifests/{target_tag}",
            headers={"Content-Type": media_type},
            data=get_resp.content,
        )
        if put_resp.status_code not in (200, 201, 202):
            raise RegistryPluginError(
                f"服务端 Retag 失败（HTTP {put_resp.status_code}）：{put_resp.text[:240]}",
                put_resp.status_code,
            )
        digest = str(
            put_resp.headers.get("Docker-Content-Digest")
            or get_resp.headers.get("Docker-Content-Digest")
            or ""
        )
        return {
            "source_tag": source_tag,
            "target_tag": target_tag,
            "digest": digest,
        }

    def delete_tag(self, repository_full_name: str, tag: str) -> None:
        head_resp = self.request(
            "HEAD",
            f"/v2/{repository_full_name}/manifests/{tag}",
            headers={"Accept": MANIFEST_ACCEPT_HEADER},
        )
        if head_resp.status_code == 404:
            raise RegistryPluginError(f"镜像 Tag 不存在：{repository_full_name}:{tag}", 404)
        digest = str(head_resp.headers.get("Docker-Content-Digest") or "")
        if not digest:
            raise RegistryPluginError("无法解析镜像 Digest，无法执行 OCI V2 删除。", 400)
        delete_resp = self.request("DELETE", f"/v2/{repository_full_name}/manifests/{digest}")
        if delete_resp.status_code not in (200, 202):
            raise RegistryPluginError(
                f"删除镜像 Manifest 失败（HTTP {delete_resp.status_code}）。",
                delete_resp.status_code,
            )


class RegistryAdapter:
    def __init__(self, instance: RegistryInstance):
        self.instance = instance

    def _decrypt_ak_sk(self) -> tuple[str, str]:
        ak = decrypt_secret(self.instance.encrypted_access_key_id).strip() if self.instance.encrypted_access_key_id else ""
        sk = (
            decrypt_secret(self.instance.encrypted_access_key_secret).strip()
            if self.instance.encrypted_access_key_secret
            else ""
        )
        return ak, sk

    def _decrypt_registry_password(self) -> str:
        return (
            decrypt_secret(self.instance.encrypted_registry_password).strip()
            if self.instance.encrypted_registry_password
            else ""
        )

    def _build_oci_client(self, *, use_temporary_token: bool = True) -> OciV2Client:
        username = self.instance.registry_username.strip()
        password = self._decrypt_registry_password()
        if (not username or not password) and use_temporary_token:
            token_data = self.get_authorization_token()
            username = token_data["username"]
            password = token_data["token"]
        return OciV2Client(
            self.instance.endpoint,
            username=username,
            password=password,
            verify_ssl=self.instance.verify_ssl,
        )

    def build_image_uri(self, namespace: str, repository: str, tag: str, *, use_vpc: bool = False) -> str:
        endpoint = self.instance.vpc_endpoint if use_vpc and self.instance.vpc_endpoint else self.instance.endpoint
        host = normalize_registry_host(endpoint)
        return f"{host}/{namespace}/{repository}:{tag}"

    def test_connection(self) -> dict[str, Any]:
        raise NotImplementedError

    def list_namespaces(self) -> list[str]:
        raise NotImplementedError

    def list_repositories(self, namespace: str, search: str = "") -> list[dict[str, Any]]:
        raise NotImplementedError

    def list_tags(self, namespace: str, repository: str) -> list[dict[str, Any]]:
        raise NotImplementedError

    def get_tag_detail(self, namespace: str, repository: str, tag: str) -> dict[str, Any]:
        oci_client = self._build_oci_client()
        full_repo = f"{namespace}/{repository}"
        manifest_info = oci_client.get_manifest_and_config(full_repo, tag)
        scan_summary = self.get_scan_summary(namespace, repository, tag)
        return {
            "namespace": namespace,
            "repository": repository,
            "tag": tag,
            "image_uri": self.build_image_uri(namespace, repository, tag, use_vpc=False),
            "vpc_image_uri": self.build_image_uri(namespace, repository, tag, use_vpc=True)
            if self.instance.vpc_endpoint
            else "",
            **manifest_info,
            "scan_summary": scan_summary,
        }

    def get_scan_summary(self, namespace: str, repository: str, tag: str) -> dict[str, Any] | None:
        return None

    def get_authorization_token(self) -> dict[str, Any]:
        username = self.instance.registry_username.strip()
        password = self._decrypt_registry_password()
        if not username or not password:
            raise RegistryPluginError("当前镜像源未配置访问凭据，无法签发登录信息。", 400)
        return {
            "endpoint": normalize_registry_host(self.instance.endpoint),
            "vpc_endpoint": normalize_registry_host(self.instance.vpc_endpoint) if self.instance.vpc_endpoint else "",
            "username": username,
            "token": password,
            "temporary": False,
            "expires_at": "",
        }

    def retag_image(self, namespace: str, repository: str, source_tag: str, target_tag: str) -> dict[str, Any]:
        oci_client = self._build_oci_client()
        result = oci_client.retag(f"{namespace}/{repository}", source_tag, target_tag)
        return {
            "namespace": namespace,
            "repository": repository,
            **result,
            "target_image_uri": self.build_image_uri(namespace, repository, target_tag),
        }

    def delete_tag(self, namespace: str, repository: str, tag: str) -> None:
        oci_client = self._build_oci_client()
        oci_client.delete_tag(f"{namespace}/{repository}", tag)
