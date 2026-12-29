use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::aliyun::{call_aliyun_roa_api, call_aliyun_rpc_api};
use crate::oci::{OciV2Client, normalize_registry_host};
use crate::{RegistryInstanceRow, RegistryPluginState};

pub const PROVIDER_ALIYUN_PERSONAL: &str = "aliyun_acr_personal";
pub const PROVIDER_ALIYUN_ENTERPRISE: &str = "aliyun_acr_enterprise";
pub const PROVIDER_OCI_V2: &str = "oci_v2";

const PERSONAL_API_VERSION: &str = "2016-06-07";
const ENTERPRISE_API_VERSION: &str = "2018-12-01";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepositoryItem {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo_id: Option<String>,
    pub namespace: String,
    pub name: String,
    pub full_name: String,
    pub summary: String,
    pub repo_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag_immutability: Option<bool>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RegistryTagItem {
    pub tag: String,
    pub digest: String,
    pub image_id: String,
    pub size_bytes: u64,
    pub status: String,
    pub pushed_at: String,
    pub image_uri: String,
    pub vpc_image_uri: String,
    pub k8s_references: Vec<Value>,
    pub locked_by_k8s: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthTokenResponse {
    pub endpoint: String,
    pub vpc_endpoint: String,
    pub username: String,
    pub token: String,
    pub temporary: bool,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanSummary {
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub unknown: i64,
    pub total: i64,
}

pub fn millis_to_iso8601(raw_value: Option<&Value>) -> String {
    let Some(value) = raw_value else {
        return String::new();
    };
    let millis = match value {
        Value::Number(number) => number.as_i64(),
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return String::new();
            }
            match trimmed.parse::<i64>() {
                Ok(parsed) => Some(parsed),
                Err(_) => return trimmed.to_string(),
            }
        }
        _ => return String::new(),
    };
    let Some(milliseconds) = millis else {
        return String::new();
    };
    if milliseconds <= 0 {
        return String::new();
    }
    DateTime::<Utc>::from_timestamp_millis(milliseconds)
        .map(|timestamp| timestamp.to_rfc3339())
        .unwrap_or_default()
}

pub fn build_image_uri(
    instance: &RegistryInstanceRow,
    namespace: &str,
    repository: &str,
    tag: &str,
    use_vpc: bool,
) -> String {
    let raw_endpoint = if use_vpc && !instance.vpc_endpoint.trim().is_empty() {
        &instance.vpc_endpoint
    } else {
        &instance.endpoint
    };
    let host = normalize_registry_host(raw_endpoint);
    if namespace.is_empty() {
        format!("{host}/{repository}:{tag}")
    } else {
        format!("{host}/{namespace}/{repository}:{tag}")
    }
}

pub struct DecryptedCredentials {
    pub access_key_id: String,
    pub access_key_secret: String,
    pub registry_username: String,
    pub registry_password: String,
}

impl DecryptedCredentials {
    pub fn has_access_key(&self) -> bool {
        !self.access_key_id.is_empty() && !self.access_key_secret.is_empty()
    }
}

pub struct RegistryAdapter<'a> {
    pub instance: &'a RegistryInstanceRow,
    pub credentials: DecryptedCredentials,
}

impl<'a> RegistryAdapter<'a> {
    pub async fn load(
        state: &RegistryPluginState,
        instance: &'a RegistryInstanceRow,
    ) -> Result<Self, (StatusCode, String)> {
        if !matches!(
            instance.provider.as_str(),
            PROVIDER_ALIYUN_PERSONAL | PROVIDER_ALIYUN_ENTERPRISE | PROVIDER_OCI_V2
        ) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("不支持的容器镜像源类型：{}", instance.provider),
            ));
        }
        let access_key_id = state
            .decrypt_secret(&instance.encrypted_access_key_id)
            .await?
            .trim()
            .to_string();
        let access_key_secret = state
            .decrypt_secret(&instance.encrypted_access_key_secret)
            .await?
            .trim()
            .to_string();
        let registry_password = state
            .decrypt_secret(&instance.encrypted_registry_password)
            .await?
            .trim()
            .to_string();
        Ok(Self {
            instance,
            credentials: DecryptedCredentials {
                access_key_id,
                access_key_secret,
                registry_username: instance.registry_username.trim().to_string(),
                registry_password,
            },
        })
    }

    fn aliyun_api_host(&self) -> String {
        let region_id = if self.instance.region_id.trim().is_empty() {
            "cn-hangzhou"
        } else {
            self.instance.region_id.trim()
        };
        format!("cr.{region_id}.aliyuncs.com")
    }

    fn require_enterprise_instance_id(&self) -> Result<String, (StatusCode, String)> {
        let instance_id = self.instance.instance_id.trim();
        if instance_id.is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                "阿里云 ACR 企业版必须填写实例 ID（InstanceId，例如 cri-xxxx）。".to_string(),
            ));
        }
        Ok(instance_id.to_string())
    }

    async fn call_personal(
        &self,
        method: &str,
        path: &str,
        query_params: &BTreeMap<String, String>,
    ) -> Result<Value, (StatusCode, String)> {
        if !self.credentials.has_access_key() {
            return Err((
                StatusCode::BAD_REQUEST,
                "请配置阿里云 RAM AccessKeyId 与 AccessKeySecret。".to_string(),
            ));
        }
        call_aliyun_roa_api(
            &self.credentials.access_key_id,
            &self.credentials.access_key_secret,
            &self.aliyun_api_host(),
            PERSONAL_API_VERSION,
            method,
            path,
            query_params,
            None,
            self.instance.verify_ssl,
        )
        .await
    }

    async fn call_enterprise(
        &self,
        action: &str,
        extra_params: &BTreeMap<String, String>,
    ) -> Result<Value, (StatusCode, String)> {
        if !self.credentials.has_access_key() {
            return Err((
                StatusCode::BAD_REQUEST,
                "阿里云 ACR 企业版必须配置 RAM AccessKeyId 与 AccessKeySecret。".to_string(),
            ));
        }
        let mut merged = extra_params.clone();
        merged.insert(
            "InstanceId".to_string(),
            self.require_enterprise_instance_id()?,
        );
        call_aliyun_rpc_api(
            &self.credentials.access_key_id,
            &self.credentials.access_key_secret,
            &self.aliyun_api_host(),
            ENTERPRISE_API_VERSION,
            action,
            &merged,
            self.instance.verify_ssl,
        )
        .await
    }

    async fn resolve_enterprise_repo_id(
        &self,
        namespace: &str,
        repository: &str,
    ) -> Result<String, (StatusCode, String)> {
        let mut params = BTreeMap::new();
        params.insert("RepoNamespaceName".to_string(), namespace.to_string());
        params.insert("RepoName".to_string(), repository.to_string());
        let payload = self.call_enterprise("GetRepository", &params).await?;
        let repo_id = payload
            .get("RepoId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if repo_id.is_empty() {
            return Err((
                StatusCode::NOT_FOUND,
                format!("未在阿里云 ACR 企业版中找到仓库 {namespace}/{repository}。"),
            ));
        }
        Ok(repo_id)
    }

    async fn build_oci_client(
        &self,
        use_temporary_token: bool,
    ) -> Result<OciV2Client, (StatusCode, String)> {
        let mut username = self.credentials.registry_username.clone();
        let mut password = self.credentials.registry_password.clone();
        if (username.is_empty() || password.is_empty()) && use_temporary_token {
            let token_data = self.get_authorization_token().await?;
            username = token_data.username;
            password = token_data.token;
        }
        OciV2Client::new(
            &self.instance.endpoint,
            username,
            password,
            self.instance.verify_ssl,
        )
    }

    pub async fn test_connection(&self) -> Result<Value, (StatusCode, String)> {
        let started = Instant::now();
        match self.instance.provider.as_str() {
            PROVIDER_ALIYUN_PERSONAL => {
                if self.credentials.has_access_key() {
                    let namespaces = self.list_namespaces().await?;
                    let latency_ms = started.elapsed().as_millis() as i32;
                    return Ok(json!({
                        "ok": true,
                        "connected": true,
                        "provider": self.instance.provider,
                        "latency_ms": latency_ms,
                        "namespace_count": namespaces.len(),
                        "message": format!("阿里云 ACR 个人版连接成功（{} 个命名空间）", namespaces.len())
                    }));
                }
                let oci_client = self.build_oci_client(false).await?;
                oci_client.ping().await?;
                let latency_ms = started.elapsed().as_millis() as i32;
                Ok(json!({
                    "ok": true,
                    "connected": true,
                    "provider": self.instance.provider,
                    "latency_ms": latency_ms,
                    "namespace_count": 0,
                    "message": "Registry V2 凭据连接成功"
                }))
            }
            PROVIDER_ALIYUN_ENTERPRISE => {
                let payload = self
                    .call_enterprise("GetInstance", &BTreeMap::new())
                    .await?;
                let latency_ms = started.elapsed().as_millis() as i32;
                let instance_name = payload
                    .get("InstanceName")
                    .and_then(Value::as_str)
                    .filter(|value| !value.trim().is_empty())
                    .unwrap_or(self.instance.instance_id.as_str());
                let specification = payload
                    .get("InstanceSpecification")
                    .and_then(Value::as_str)
                    .filter(|value| !value.trim().is_empty())
                    .unwrap_or("Enterprise");
                Ok(json!({
                    "ok": true,
                    "connected": true,
                    "provider": self.instance.provider,
                    "latency_ms": latency_ms,
                    "instance_name": instance_name,
                    "specification": specification,
                    "message": format!("阿里云 ACR 企业版连接成功（{instance_name} · {specification}）")
                }))
            }
            _ => {
                let oci_client = self.build_oci_client(false).await?;
                oci_client.ping().await?;
                let latency_ms = started.elapsed().as_millis() as i32;
                Ok(json!({
                    "ok": true,
                    "connected": true,
                    "provider": self.instance.provider,
                    "latency_ms": latency_ms,
                    "message": "标准 OCI Registry V2 连接成功"
                }))
            }
        }
    }

    pub async fn list_namespaces(&self) -> Result<Vec<String>, (StatusCode, String)> {
        match self.instance.provider.as_str() {
            PROVIDER_ALIYUN_PERSONAL => {
                if !self.credentials.has_access_key() {
                    return Ok(default_namespace_fallback(self.instance));
                }
                let payload = self
                    .call_personal("GET", "/namespace", &BTreeMap::new())
                    .await?;
                let mut namespaces: Vec<String> = payload
                    .get("data")
                    .and_then(|data| data.get("namespaces"))
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|item| item.get("namespace").and_then(Value::as_str))
                            .map(str::trim)
                            .filter(|item| !item.is_empty())
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                namespaces.sort();
                namespaces.dedup();
                Ok(namespaces)
            }
            PROVIDER_ALIYUN_ENTERPRISE => {
                let mut params = BTreeMap::new();
                params.insert("PageNo".to_string(), "1".to_string());
                params.insert("PageSize".to_string(), "100".to_string());
                let payload = self.call_enterprise("ListNamespace", &params).await?;
                let mut namespaces: Vec<String> = payload
                    .get("Namespaces")
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|item| item.get("NamespaceName").and_then(Value::as_str))
                            .map(str::trim)
                            .filter(|item| !item.is_empty())
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                namespaces.sort();
                namespaces.dedup();
                Ok(namespaces)
            }
            _ => {
                let oci_client = self.build_oci_client(false).await?;
                match oci_client.list_catalog(200).await {
                    Ok(catalog) => {
                        let namespaces: BTreeSet<String> = catalog
                            .into_iter()
                            .filter_map(|item| {
                                item.split_once('/')
                                    .map(|(prefix, _)| prefix.to_string())
                            })
                            .filter(|item| !item.is_empty())
                            .collect();
                        if namespaces.is_empty() {
                            Ok(default_namespace_fallback(self.instance))
                        } else {
                            Ok(namespaces.into_iter().collect())
                        }
                    }
                    Err(_) => Ok(default_namespace_fallback(self.instance)),
                }
            }
        }
    }

    pub async fn list_repositories(
        &self,
        namespace: &str,
        search: &str,
    ) -> Result<Vec<RepositoryItem>, (StatusCode, String)> {
        let keyword = search.trim().to_ascii_lowercase();
        match self.instance.provider.as_str() {
            PROVIDER_ALIYUN_PERSONAL if self.credentials.has_access_key() => {
                let mut query_params = BTreeMap::new();
                query_params.insert("page".to_string(), "1".to_string());
                query_params.insert("pageSize".to_string(), "100".to_string());
                let payload = self
                    .call_personal("GET", &format!("/repos/{namespace}"), &query_params)
                    .await?;
                let mut items = Vec::new();
                if let Some(raw_repos) = payload
                    .get("data")
                    .and_then(|data| data.get("repos"))
                    .and_then(Value::as_array)
                {
                    for entry in raw_repos {
                        let repository_name = entry
                            .get("repoName")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        if repository_name.is_empty() {
                            continue;
                        }
                        if !keyword.is_empty()
                            && !repository_name.to_ascii_lowercase().contains(&keyword)
                        {
                            continue;
                        }
                        let entry_namespace = entry
                            .get("repoNamespace")
                            .and_then(Value::as_str)
                            .filter(|value| !value.trim().is_empty())
                            .unwrap_or(namespace)
                            .to_string();
                        items.push(RepositoryItem {
                            repo_id: None,
                            namespace: entry_namespace,
                            name: repository_name.clone(),
                            full_name: format!("{namespace}/{repository_name}"),
                            summary: entry
                                .get("summary")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            repo_type: entry
                                .get("repoType")
                                .and_then(Value::as_str)
                                .filter(|value| !value.is_empty())
                                .unwrap_or("PRIVATE")
                                .to_string(),
                            tag_immutability: None,
                            updated_at: millis_to_iso8601(entry.get("gmtModified")),
                        });
                    }
                }
                items.sort_by(|left, right| right.updated_at.cmp(&left.updated_at));
                Ok(items)
            }
            PROVIDER_ALIYUN_ENTERPRISE => {
                let mut params = BTreeMap::new();
                params.insert("RepoNamespaceName".to_string(), namespace.to_string());
                params.insert("PageNo".to_string(), "1".to_string());
                params.insert("PageSize".to_string(), "100".to_string());
                if !search.trim().is_empty() {
                    params.insert("RepoName".to_string(), search.trim().to_string());
                }
                let payload = self.call_enterprise("ListRepository", &params).await?;
                let mut items = Vec::new();
                if let Some(raw_repos) = payload.get("Repositories").and_then(Value::as_array) {
                    for entry in raw_repos {
                        let repository_name = entry
                            .get("RepoName")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        if repository_name.is_empty() {
                            continue;
                        }
                        let entry_namespace = entry
                            .get("RepoNamespaceName")
                            .and_then(Value::as_str)
                            .filter(|value| !value.trim().is_empty())
                            .unwrap_or(namespace)
                            .to_string();
                        items.push(RepositoryItem {
                            repo_id: Some(
                                entry
                                    .get("RepoId")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string(),
                            ),
                            namespace: entry_namespace,
                            name: repository_name.clone(),
                            full_name: format!("{namespace}/{repository_name}"),
                            summary: entry
                                .get("Summary")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            repo_type: entry
                                .get("RepoType")
                                .and_then(Value::as_str)
                                .filter(|value| !value.is_empty())
                                .unwrap_or("PRIVATE")
                                .to_string(),
                            tag_immutability: Some(
                                entry
                                    .get("TagImmutability")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false),
                            ),
                            updated_at: millis_to_iso8601(entry.get("ModifiedTime")),
                        });
                    }
                }
                items.sort_by(|left, right| right.updated_at.cmp(&left.updated_at));
                Ok(items)
            }
            _ => {
                let oci_client = self.build_oci_client(false).await?;
                let catalog = oci_client.list_catalog(200).await?;
                let prefix = if namespace.is_empty() {
                    String::new()
                } else {
                    format!("{namespace}/")
                };
                let mut items = Vec::new();
                for full_name in catalog {
                    if !prefix.is_empty() && !full_name.starts_with(&prefix) {
                        continue;
                    }
                    let repository_name = if prefix.is_empty() {
                        full_name.clone()
                    } else {
                        full_name[prefix.len()..].to_string()
                    };
                    if !keyword.is_empty()
                        && !repository_name.to_ascii_lowercase().contains(&keyword)
                    {
                        continue;
                    }
                    items.push(RepositoryItem {
                        repo_id: None,
                        namespace: namespace.to_string(),
                        name: repository_name,
                        full_name,
                        summary: String::new(),
                        repo_type: "PRIVATE".to_string(),
                        tag_immutability: None,
                        updated_at: String::new(),
                    });
                }
                Ok(items)
            }
        }
    }

    pub async fn list_tags(
        &self,
        namespace: &str,
        repository: &str,
    ) -> Result<Vec<RegistryTagItem>, (StatusCode, String)> {
        let has_vpc = !self.instance.vpc_endpoint.trim().is_empty();
        match self.instance.provider.as_str() {
            PROVIDER_ALIYUN_PERSONAL if self.credentials.has_access_key() => {
                let mut query_params = BTreeMap::new();
                query_params.insert("page".to_string(), "1".to_string());
                query_params.insert("pageSize".to_string(), "100".to_string());
                let payload = self
                    .call_personal(
                        "GET",
                        &format!("/repos/{namespace}/{repository}/tags"),
                        &query_params,
                    )
                    .await?;
                let mut items = Vec::new();
                if let Some(raw_tags) = payload
                    .get("data")
                    .and_then(|data| data.get("tags"))
                    .and_then(Value::as_array)
                {
                    for entry in raw_tags {
                        let tag_name = entry
                            .get("tag")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        if tag_name.is_empty() {
                            continue;
                        }
                        let pushed_at = millis_to_iso8601(
                            entry
                                .get("imageUpdate")
                                .or_else(|| entry.get("imageCreate")),
                        );
                        items.push(RegistryTagItem {
                            tag: tag_name.clone(),
                            digest: entry
                                .get("digest")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            image_id: entry
                                .get("imageId")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            size_bytes: entry
                                .get("imageSize")
                                .and_then(Value::as_u64)
                                .unwrap_or(0),
                            status: entry
                                .get("status")
                                .and_then(Value::as_str)
                                .filter(|value| !value.is_empty())
                                .unwrap_or("NORMAL")
                                .to_string(),
                            pushed_at,
                            image_uri: build_image_uri(
                                self.instance,
                                namespace,
                                repository,
                                &tag_name,
                                false,
                            ),
                            vpc_image_uri: if has_vpc {
                                build_image_uri(self.instance, namespace, repository, &tag_name, true)
                            } else {
                                String::new()
                            },
                            k8s_references: Vec::new(),
                            locked_by_k8s: false,
                        });
                    }
                }
                items.sort_by(|left, right| right.pushed_at.cmp(&left.pushed_at));
                Ok(items)
            }
            PROVIDER_ALIYUN_ENTERPRISE => {
                let repo_id = self
                    .resolve_enterprise_repo_id(namespace, repository)
                    .await?;
                let mut params = BTreeMap::new();
                params.insert("RepoId".to_string(), repo_id);
                params.insert("PageNo".to_string(), "1".to_string());
                params.insert("PageSize".to_string(), "100".to_string());
                let payload = self.call_enterprise("ListRepoTag", &params).await?;
                let mut items = Vec::new();
                if let Some(raw_tags) = payload.get("Images").and_then(Value::as_array) {
                    for entry in raw_tags {
                        let tag_name = entry
                            .get("Tag")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        if tag_name.is_empty() {
                            continue;
                        }
                        let pushed_at = millis_to_iso8601(
                            entry
                                .get("ImageUpdate")
                                .or_else(|| entry.get("ImageCreate")),
                        );
                        items.push(RegistryTagItem {
                            tag: tag_name.clone(),
                            digest: entry
                                .get("Digest")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            image_id: entry
                                .get("ImageId")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            size_bytes: entry
                                .get("ImageSize")
                                .and_then(Value::as_u64)
                                .unwrap_or(0),
                            status: entry
                                .get("Status")
                                .and_then(Value::as_str)
                                .filter(|value| !value.is_empty())
                                .unwrap_or("NORMAL")
                                .to_string(),
                            pushed_at,
                            image_uri: build_image_uri(
                                self.instance,
                                namespace,
                                repository,
                                &tag_name,
                                false,
                            ),
                            vpc_image_uri: if has_vpc {
                                build_image_uri(self.instance, namespace, repository, &tag_name, true)
                            } else {
                                String::new()
                            },
                            k8s_references: Vec::new(),
                            locked_by_k8s: false,
                        });
                    }
                }
                items.sort_by(|left, right| right.pushed_at.cmp(&left.pushed_at));
                Ok(items)
            }
            _ => {
                let oci_client = self.build_oci_client(false).await?;
                let full_repository = if namespace.is_empty() {
                    repository.to_string()
                } else {
                    format!("{namespace}/{repository}")
                };
                let tag_names = oci_client.list_tags(&full_repository).await?;
                Ok(tag_names
                    .into_iter()
                    .map(|tag_name| RegistryTagItem {
                        tag: tag_name.clone(),
                        digest: String::new(),
                        image_id: String::new(),
                        size_bytes: 0,
                        status: "NORMAL".to_string(),
                        pushed_at: String::new(),
                        image_uri: build_image_uri(
                            self.instance,
                            namespace,
                            repository,
                            &tag_name,
                            false,
                        ),
                        vpc_image_uri: if has_vpc {
                            build_image_uri(self.instance, namespace, repository, &tag_name, true)
                        } else {
                            String::new()
                        },
                        k8s_references: Vec::new(),
                        locked_by_k8s: false,
                    })
                    .collect())
            }
        }
    }

    pub async fn get_authorization_token(&self) -> Result<AuthTokenResponse, (StatusCode, String)> {
        let endpoint = normalize_registry_host(&self.instance.endpoint);
        let vpc_endpoint = if self.instance.vpc_endpoint.trim().is_empty() {
            String::new()
        } else {
            normalize_registry_host(&self.instance.vpc_endpoint)
        };

        match self.instance.provider.as_str() {
            PROVIDER_ALIYUN_PERSONAL if self.credentials.has_access_key() => {
                let payload = self
                    .call_personal("GET", "/tokens", &BTreeMap::new())
                    .await?;
                let data = payload.get("data").unwrap_or(&Value::Null);
                let username = data
                    .get("tempUserName")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let token = data
                    .get("authorizationToken")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if username.is_empty() || token.is_empty() {
                    return Err((
                        StatusCode::BAD_GATEWAY,
                        "阿里云 ACR 个人版未返回有效的临时登录凭据。".to_string(),
                    ));
                }
                Ok(AuthTokenResponse {
                    endpoint,
                    vpc_endpoint,
                    username,
                    token,
                    temporary: true,
                    expires_at: millis_to_iso8601(data.get("expireDate")),
                })
            }
            PROVIDER_ALIYUN_ENTERPRISE => {
                let payload = self
                    .call_enterprise("GetAuthorizationToken", &BTreeMap::new())
                    .await?;
                let username = payload
                    .get("TempUsername")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let token = payload
                    .get("AuthorizationToken")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if username.is_empty() || token.is_empty() {
                    return Err((
                        StatusCode::BAD_GATEWAY,
                        "阿里云 ACR 企业版未返回有效的临时登录凭据。".to_string(),
                    ));
                }
                Ok(AuthTokenResponse {
                    endpoint,
                    vpc_endpoint,
                    username,
                    token,
                    temporary: true,
                    expires_at: millis_to_iso8601(payload.get("ExpireTime")),
                })
            }
            _ => {
                if self.credentials.registry_username.is_empty()
                    || self.credentials.registry_password.is_empty()
                {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "当前镜像源未配置访问凭据，无法签发登录信息。".to_string(),
                    ));
                }
                Ok(AuthTokenResponse {
                    endpoint,
                    vpc_endpoint,
                    username: self.credentials.registry_username.clone(),
                    token: self.credentials.registry_password.clone(),
                    temporary: false,
                    expires_at: String::new(),
                })
            }
        }
    }

    pub async fn get_scan_summary(
        &self,
        namespace: &str,
        repository: &str,
        tag: &str,
    ) -> Option<ScanSummary> {
        if self.instance.provider != PROVIDER_ALIYUN_ENTERPRISE {
            return None;
        }
        let repo_id = self
            .resolve_enterprise_repo_id(namespace, repository)
            .await
            .ok()?;
        let mut params = BTreeMap::new();
        params.insert("RepoId".to_string(), repo_id);
        params.insert("Tag".to_string(), tag.to_string());
        let payload = self
            .call_enterprise("GetRepoTagScanSummary", &params)
            .await
            .ok()?;
        Some(ScanSummary {
            high: payload
                .get("HighSeverity")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            medium: payload
                .get("MediumSeverity")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            low: payload
                .get("LowSeverity")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            unknown: payload
                .get("UnknownSeverity")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            total: payload
                .get("TotalSeverity")
                .and_then(Value::as_i64)
                .unwrap_or(0),
        })
    }

    pub async fn get_tag_detail(
        &self,
        namespace: &str,
        repository: &str,
        tag: &str,
    ) -> Result<Value, (StatusCode, String)> {
        let oci_client = self.build_oci_client(true).await?;
        let full_repository = if namespace.is_empty() {
            repository.to_string()
        } else {
            format!("{namespace}/{repository}")
        };
        let manifest_detail = oci_client
            .get_manifest_and_config(&full_repository, tag)
            .await?;
        let scan_summary = self.get_scan_summary(namespace, repository, tag).await;
        let has_vpc = !self.instance.vpc_endpoint.trim().is_empty();
        Ok(json!({
            "namespace": namespace,
            "repository": repository,
            "tag": tag,
            "image_uri": build_image_uri(self.instance, namespace, repository, tag, false),
            "vpc_image_uri": if has_vpc {
                build_image_uri(self.instance, namespace, repository, tag, true)
            } else {
                String::new()
            },
            "digest": manifest_detail.digest,
            "media_type": manifest_detail.media_type,
            "size_bytes": manifest_detail.size_bytes,
            "platforms": manifest_detail.platforms,
            "created_at": manifest_detail.created_at,
            "labels": manifest_detail.labels,
            "env": manifest_detail.env,
            "entrypoint": manifest_detail.entrypoint,
            "cmd": manifest_detail.cmd,
            "layers": manifest_detail.layers,
            "config": manifest_detail.config,
            "manifest": manifest_detail.manifest,
            "scan_summary": scan_summary
        }))
    }

    pub async fn retag_image(
        &self,
        namespace: &str,
        repository: &str,
        source_tag: &str,
        target_tag: &str,
    ) -> Result<Value, (StatusCode, String)> {
        let oci_client = self.build_oci_client(true).await?;
        let full_repository = if namespace.is_empty() {
            repository.to_string()
        } else {
            format!("{namespace}/{repository}")
        };
        let outcome = oci_client
            .retag(&full_repository, source_tag, target_tag)
            .await?;
        Ok(json!({
            "namespace": namespace,
            "repository": repository,
            "source_tag": outcome.source_tag,
            "target_tag": outcome.target_tag,
            "digest": outcome.digest,
            "target_image_uri": build_image_uri(self.instance, namespace, repository, target_tag, false)
        }))
    }

    pub async fn delete_tag(
        &self,
        namespace: &str,
        repository: &str,
        tag: &str,
    ) -> Result<(), (StatusCode, String)> {
        match self.instance.provider.as_str() {
            PROVIDER_ALIYUN_PERSONAL if self.credentials.has_access_key() => {
                self.call_personal(
                    "DELETE",
                    &format!("/repos/{namespace}/{repository}/tags/{tag}"),
                    &BTreeMap::new(),
                )
                .await?;
                Ok(())
            }
            PROVIDER_ALIYUN_ENTERPRISE => {
                let repo_id = self
                    .resolve_enterprise_repo_id(namespace, repository)
                    .await?;
                let mut params = BTreeMap::new();
                params.insert("RepoId".to_string(), repo_id);
                params.insert("Tag".to_string(), tag.to_string());
                self.call_enterprise("DeleteRepoTag", &params).await?;
                Ok(())
            }
            _ => {
                let oci_client = self.build_oci_client(true).await?;
                let full_repository = if namespace.is_empty() {
                    repository.to_string()
                } else {
                    format!("{namespace}/{repository}")
                };
                oci_client.delete_tag(&full_repository, tag).await
            }
        }
    }
}

fn default_namespace_fallback(instance: &RegistryInstanceRow) -> Vec<String> {
    let trimmed = instance.default_namespace.trim();
    if trimmed.is_empty() {
        Vec::new()
    } else {
        vec![trimmed.to_string()]
    }
}
