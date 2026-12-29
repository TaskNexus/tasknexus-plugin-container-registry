use std::collections::BTreeMap;
use std::time::Duration;

use axum::http::StatusCode;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use md5::{Digest as _, Md5};
use reqwest::Method;
use serde_json::Value;
use sha1::Sha1;
use uuid::Uuid;

type HmacSha1 = Hmac<Sha1>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliyunRoaSignatureOutput {
    pub authorization: String,
    pub content_md5: String,
    pub string_to_sign: String,
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliyunRpcSignatureOutput {
    pub signed_params: BTreeMap<String, String>,
    pub signature: String,
    pub string_to_sign: String,
}

pub fn percent_encode_aliyun(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        let unreserved = byte.is_ascii_alphanumeric()
            || matches!(*byte, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            encoded.push(*byte as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut encoded, "%{byte:02X}");
        }
    }
    encoded
}

pub fn format_aliyun_gmt_date(timestamp: DateTime<Utc>) -> String {
    timestamp.format("%a, %d %b %Y %H:%M:%S GMT").to_string()
}

#[allow(clippy::too_many_arguments)]
pub fn sign_aliyun_roa_request(
    access_key_id: &str,
    access_key_secret: &str,
    api_version: &str,
    method: &str,
    path: &str,
    query_params: &BTreeMap<String, String>,
    body_bytes: &[u8],
    date_header: &str,
    nonce: &str,
) -> AliyunRoaSignatureOutput {
    let upper_method = method.to_ascii_uppercase();
    let accept = "application/json";
    let content_type = if body_bytes.is_empty() {
        ""
    } else {
        "application/json"
    };
    let content_md5 = if body_bytes.is_empty() {
        String::new()
    } else {
        let mut hasher = Md5::new();
        hasher.update(body_bytes);
        STANDARD.encode(hasher.finalize())
    };

    let mut acs_headers = BTreeMap::new();
    acs_headers.insert(
        "x-acs-signature-method".to_string(),
        "HMAC-SHA1".to_string(),
    );
    acs_headers.insert("x-acs-signature-nonce".to_string(), nonce.to_string());
    acs_headers.insert("x-acs-signature-version".to_string(), "1.0".to_string());
    acs_headers.insert("x-acs-version".to_string(), api_version.to_string());

    let mut canonical_headers = String::new();
    for (key, value) in &acs_headers {
        canonical_headers.push_str(key);
        canonical_headers.push(':');
        canonical_headers.push_str(value);
        canonical_headers.push('\n');
    }

    let filtered_query: BTreeMap<&String, &String> = query_params
        .iter()
        .filter(|(_, value)| !value.is_empty())
        .collect();
    let canonical_resource = if filtered_query.is_empty() {
        path.to_string()
    } else {
        let query_string = filtered_query
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<String>>()
            .join("&");
        format!("{path}?{query_string}")
    };

    let string_to_sign = format!(
        "{upper_method}\n{accept}\n{content_md5}\n{content_type}\n{date_header}\n{canonical_headers}{canonical_resource}"
    );
    let mut mac = HmacSha1::new_from_slice(access_key_secret.as_bytes()).expect("HMAC-SHA1 key");
    mac.update(string_to_sign.as_bytes());
    let signature = STANDARD.encode(mac.finalize().into_bytes());
    let authorization = format!("acs {access_key_id}:{signature}");

    let mut headers = acs_headers;
    headers.insert("Accept".to_string(), accept.to_string());
    headers.insert("Date".to_string(), date_header.to_string());
    headers.insert("Authorization".to_string(), authorization.clone());
    if !body_bytes.is_empty() {
        headers.insert("Content-Type".to_string(), content_type.to_string());
        headers.insert("Content-MD5".to_string(), content_md5.clone());
    }

    AliyunRoaSignatureOutput {
        authorization,
        content_md5,
        string_to_sign,
        headers,
    }
}

pub fn sign_aliyun_rpc_params(
    access_key_id: &str,
    access_key_secret: &str,
    api_version: &str,
    action: &str,
    custom_params: &BTreeMap<String, String>,
    timestamp_iso: &str,
    nonce: &str,
) -> AliyunRpcSignatureOutput {
    let mut all_params = BTreeMap::new();
    all_params.insert("Action".to_string(), action.to_string());
    all_params.insert("Format".to_string(), "JSON".to_string());
    all_params.insert("Version".to_string(), api_version.to_string());
    all_params.insert("AccessKeyId".to_string(), access_key_id.to_string());
    all_params.insert("SignatureMethod".to_string(), "HMAC-SHA1".to_string());
    all_params.insert("Timestamp".to_string(), timestamp_iso.to_string());
    all_params.insert("SignatureVersion".to_string(), "1.0".to_string());
    all_params.insert("SignatureNonce".to_string(), nonce.to_string());

    for (key, value) in custom_params {
        if !value.is_empty() {
            all_params.insert(key.clone(), value.clone());
        }
    }

    let canonical_query = all_params
        .iter()
        .map(|(key, value)| {
            format!(
                "{}={}",
                percent_encode_aliyun(key),
                percent_encode_aliyun(value)
            )
        })
        .collect::<Vec<String>>()
        .join("&");
    let string_to_sign = format!("POST&%2F&{}", percent_encode_aliyun(&canonical_query));
    let signing_key = format!("{access_key_secret}&");
    let mut mac = HmacSha1::new_from_slice(signing_key.as_bytes()).expect("HMAC-SHA1 key");
    mac.update(string_to_sign.as_bytes());
    let signature = STANDARD.encode(mac.finalize().into_bytes());
    all_params.insert("Signature".to_string(), signature.clone());

    AliyunRpcSignatureOutput {
        signed_params: all_params,
        signature,
        string_to_sign,
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn call_aliyun_roa_api(
    access_key_id: &str,
    access_key_secret: &str,
    host: &str,
    api_version: &str,
    method: &str,
    path: &str,
    query_params: &BTreeMap<String, String>,
    body: Option<&Value>,
    verify_ssl: bool,
) -> Result<Value, (StatusCode, String)> {
    let base_url = if host.starts_with("http://") || host.starts_with("https://") {
        host.trim_end_matches('/').to_string()
    } else {
        format!("https://{}", host.trim_end_matches('/'))
    };
    call_aliyun_roa_api_with_base_url(
        access_key_id,
        access_key_secret,
        &base_url,
        api_version,
        method,
        path,
        query_params,
        body,
        verify_ssl,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn call_aliyun_roa_api_with_base_url(
    access_key_id: &str,
    access_key_secret: &str,
    base_url: &str,
    api_version: &str,
    method: &str,
    path: &str,
    query_params: &BTreeMap<String, String>,
    body: Option<&Value>,
    verify_ssl: bool,
) -> Result<Value, (StatusCode, String)> {
    let body_bytes = match body {
        Some(value) => serde_json::to_vec(value).map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("序列化阿里云 ACR 个人版请求体失败：{error}"),
            )
        })?,
        None => Vec::new(),
    };
    let date_header = format_aliyun_gmt_date(Utc::now());
    let nonce = Uuid::now_v7().to_string();
    let signed = sign_aliyun_roa_request(
        access_key_id,
        access_key_secret,
        api_version,
        method,
        path,
        query_params,
        &body_bytes,
        &date_header,
        &nonce,
    );

    let http_client = reqwest::Client::builder()
        .danger_accept_invalid_certs(!verify_ssl)
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("初始化阿里云 HTTP 客户端失败：{error}"),
            )
        })?;
    let reqwest_method = Method::from_bytes(method.to_ascii_uppercase().as_bytes()).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            format!("不支持的 HTTP 请求方法：{method}"),
        )
    })?;
    let url = format!("{}{}", base_url.trim_end_matches('/'), path);
    let filtered_query: Vec<(&str, &str)> = query_params
        .iter()
        .filter(|(_, value)| !value.is_empty())
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();

    let mut request = http_client.request(reqwest_method, &url);
    if !filtered_query.is_empty() {
        request = request.query(&filtered_query);
    }
    for (header_name, header_value) in &signed.headers {
        request = request.header(header_name.as_str(), header_value.as_str());
    }
    if !body_bytes.is_empty() {
        request = request.body(body_bytes);
    }

    let response = request.send().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("请求阿里云 ACR 个人版 OpenAPI 失败：{error}"),
        )
    })?;
    let status = response.status();
    let response_bytes = response.bytes().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("读取阿里云 ACR 个人版响应失败：{error}"),
        )
    })?;
    let payload: Value = if response_bytes.is_empty() {
        Value::Object(serde_json::Map::new())
    } else {
        serde_json::from_slice(&response_bytes).map_err(|_| {
            (
                StatusCode::BAD_GATEWAY,
                format!(
                    "阿里云 ACR OpenAPI 响应非 JSON 格式（HTTP {}）。",
                    status.as_u16()
                ),
            )
        })?
    };

    if status.as_u16() >= 400 {
        let message = payload
            .get("Message")
            .or_else(|| payload.get("message"))
            .or_else(|| payload.get("Code"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
        let mapped = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
        return Err((mapped, format!("阿里云 ACR 个人版接口调用失败：{message}")));
    }

    Ok(payload)
}

pub async fn call_aliyun_rpc_api(
    access_key_id: &str,
    access_key_secret: &str,
    host: &str,
    api_version: &str,
    action: &str,
    custom_params: &BTreeMap<String, String>,
    verify_ssl: bool,
) -> Result<Value, (StatusCode, String)> {
    let base_url = if host.starts_with("http://") || host.starts_with("https://") {
        host.trim_end_matches('/').to_string()
    } else {
        format!("https://{}", host.trim_end_matches('/'))
    };
    call_aliyun_rpc_api_with_base_url(
        access_key_id,
        access_key_secret,
        &base_url,
        api_version,
        action,
        custom_params,
        verify_ssl,
    )
    .await
}

pub async fn call_aliyun_rpc_api_with_base_url(
    access_key_id: &str,
    access_key_secret: &str,
    base_url: &str,
    api_version: &str,
    action: &str,
    custom_params: &BTreeMap<String, String>,
    verify_ssl: bool,
) -> Result<Value, (StatusCode, String)> {
    let timestamp_iso = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let nonce = Uuid::now_v7().to_string();
    let signed = sign_aliyun_rpc_params(
        access_key_id,
        access_key_secret,
        api_version,
        action,
        custom_params,
        &timestamp_iso,
        &nonce,
    );

    let http_client = reqwest::Client::builder()
        .danger_accept_invalid_certs(!verify_ssl)
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("初始化阿里云 HTTP 客户端失败：{error}"),
            )
        })?;
    let url = format!("{}/", base_url.trim_end_matches('/'));
    let form_body = signed
        .signed_params
        .iter()
        .map(|(key, value)| {
            format!(
                "{}={}",
                percent_encode_aliyun(key),
                percent_encode_aliyun(value)
            )
        })
        .collect::<Vec<String>>()
        .join("&");

    let response = http_client
        .post(&url)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(form_body)
        .send()
        .await
        .map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("请求阿里云 ACR 企业版 OpenAPI 失败：{error}"),
            )
        })?;
    let status = response.status();
    let response_bytes = response.bytes().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("读取阿里云 ACR 企业版响应失败：{error}"),
        )
    })?;
    let payload: Value = if response_bytes.is_empty() {
        Value::Object(serde_json::Map::new())
    } else {
        serde_json::from_slice(&response_bytes).map_err(|_| {
            (
                StatusCode::BAD_GATEWAY,
                format!(
                    "阿里云 ACR 企业版 OpenAPI 响应非 JSON 格式（HTTP {}）。",
                    status.as_u16()
                ),
            )
        })?
    };

    let error_code = payload.get("Code").and_then(Value::as_str).unwrap_or("");
    let error_message = payload.get("Message").and_then(Value::as_str).unwrap_or("");
    if status.as_u16() >= 400
        || (!error_code.is_empty() && error_code != "success" && !error_message.is_empty())
    {
        let message = if !error_message.is_empty() {
            error_message.to_string()
        } else if !error_code.is_empty() {
            error_code.to_string()
        } else {
            format!("HTTP {}", status.as_u16())
        };
        let mapped = if status.as_u16() >= 400 {
            StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY)
        } else {
            StatusCode::BAD_GATEWAY
        };
        return Err((mapped, format!("阿里云 ACR 企业版接口调用失败：{message}")));
    }

    Ok(payload)
}
