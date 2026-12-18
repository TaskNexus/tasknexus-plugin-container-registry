from __future__ import annotations

import base64
import email.utils
import hashlib
import hmac
import json
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

import requests

from ..exceptions import RegistryPluginError


def _percent_encode(value: str) -> str:
    return quote(str(value), safe="-_.~")


def call_aliyun_roa_api(
    *,
    access_key_id: str,
    access_key_secret: str,
    host: str,
    api_version: str,
    method: str,
    path: str,
    query_params: dict[str, Any] | None = None,
    body: dict[str, Any] | None = None,
    verify_ssl: bool = True,
    timeout: int = 15,
) -> dict[str, Any]:
    upper_method = method.upper()
    accept = "application/json"
    content_type = "application/json"
    body_bytes = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else b""
    content_md5 = base64.b64encode(hashlib.md5(body_bytes).digest()).decode("ascii") if body_bytes else ""
    date_header = email.utils.formatdate(usegmt=True)
    nonce = str(uuid.uuid4())

    acs_headers = {
        "x-acs-signature-method": "HMAC-SHA1",
        "x-acs-signature-nonce": nonce,
        "x-acs-signature-version": "1.0",
        "x-acs-version": api_version,
    }
    canonical_headers = "".join(f"{key}:{acs_headers[key]}\n" for key in sorted(acs_headers))

    filtered_query = {
        str(key): str(value)
        for key, value in (query_params or {}).items()
        if value is not None and value != ""
    }
    canonical_resource = path
    if filtered_query:
        query_string = "&".join(f"{key}={filtered_query[key]}" for key in sorted(filtered_query))
        canonical_resource = f"{path}?{query_string}"

    string_to_sign = (
        f"{upper_method}\n"
        f"{accept}\n"
        f"{content_md5}\n"
        f"{content_type if body_bytes else ''}\n"
        f"{date_header}\n"
        f"{canonical_headers}"
        f"{canonical_resource}"
    )
    signature = base64.b64encode(
        hmac.new(
            access_key_secret.encode("utf-8"),
            string_to_sign.encode("utf-8"),
            hashlib.sha1,
        ).digest()
    ).decode("ascii")

    request_headers = {
        "Accept": accept,
        "Date": date_header,
        "Authorization": f"acs {access_key_id}:{signature}",
        **acs_headers,
    }
    if body_bytes:
        request_headers["Content-Type"] = content_type
        request_headers["Content-MD5"] = content_md5

    url = f"https://{host}{path}"
    try:
        response = requests.request(
            upper_method,
            url,
            params=filtered_query,
            data=body_bytes if body_bytes else None,
            headers=request_headers,
            timeout=timeout,
            verify=verify_ssl,
        )
    except requests.RequestException as error:
        raise RegistryPluginError(f"请求阿里云 ACR 个人版 OpenAPI 失败：{error}", 502) from error

    try:
        payload = response.json() if response.content else {}
    except ValueError as error:
        raise RegistryPluginError(
            f"阿里云 ACR OpenAPI 响应非 JSON 格式（HTTP {response.status_code}）。",
            502,
        ) from error

    if response.status_code >= 400:
        message = payload.get("Message") or payload.get("message") or payload.get("Code") or f"HTTP {response.status_code}"
        status_code = response.status_code if 400 <= response.status_code < 600 else 502
        raise RegistryPluginError(f"阿里云 ACR 个人版接口调用失败：{message}", status_code)
    return payload


def call_aliyun_rpc_api(
    *,
    access_key_id: str,
    access_key_secret: str,
    host: str,
    api_version: str,
    action: str,
    params: dict[str, Any] | None = None,
    verify_ssl: bool = True,
    timeout: int = 15,
) -> dict[str, Any]:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    all_params: dict[str, str] = {
        "Action": action,
        "Format": "JSON",
        "Version": api_version,
        "AccessKeyId": access_key_id,
        "SignatureMethod": "HMAC-SHA1",
        "Timestamp": timestamp,
        "SignatureVersion": "1.0",
        "SignatureNonce": str(uuid.uuid4()),
    }
    for key, value in (params or {}).items():
        if value is not None and value != "":
            all_params[str(key)] = str(value)

    canonical_query = "&".join(
        f"{_percent_encode(key)}={_percent_encode(all_params[key])}"
        for key in sorted(all_params)
    )
    string_to_sign = f"POST&%2F&{_percent_encode(canonical_query)}"
    signature = base64.b64encode(
        hmac.new(
            f"{access_key_secret}&".encode("utf-8"),
            string_to_sign.encode("utf-8"),
            hashlib.sha1,
        ).digest()
    ).decode("ascii")
    all_params["Signature"] = signature

    url = f"https://{host}/"
    try:
        response = requests.post(
            url,
            data=all_params,
            timeout=timeout,
            verify=verify_ssl,
        )
    except requests.RequestException as error:
        raise RegistryPluginError(f"请求阿里云 ACR 企业版 OpenAPI 失败：{error}", 502) from error

    try:
        payload = response.json() if response.content else {}
    except ValueError as error:
        raise RegistryPluginError(
            f"阿里云 ACR 企业版 OpenAPI 响应非 JSON 格式（HTTP {response.status_code}）。",
            502,
        ) from error

    if response.status_code >= 400 or (payload.get("Code") and str(payload.get("Code")) != "success" and payload.get("Message")):
        message = payload.get("Message") or payload.get("Code") or f"HTTP {response.status_code}"
        status_code = response.status_code if 400 <= response.status_code < 600 else 502
        raise RegistryPluginError(f"阿里云 ACR 企业版接口调用失败：{message}", status_code)
    return payload
