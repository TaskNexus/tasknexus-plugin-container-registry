use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    body::Body,
    extract::Query,
    http::{HeaderMap, HeaderValue, Request, StatusCode},
    response::IntoResponse,
    routing::{delete, get, post, put},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;

use tasknexus_plugin_container_registry::adapters::{
    RegistryTagItem, RepositoryItem, millis_to_iso8601,
};
use tasknexus_plugin_container_registry::aliyun::{
    call_aliyun_roa_api_with_base_url, call_aliyun_rpc_api_with_base_url, percent_encode_aliyun,
    sign_aliyun_roa_request, sign_aliyun_rpc_params,
};
use tasknexus_plugin_container_registry::auth::{
    ActionOverrideRule, CallerIdentity, PERMISSION_DELETE, PERMISSION_MANAGE, PERMISSION_OPERATE,
    PERMISSION_PULL_TOKEN, PERMISSION_VIEW, PluginAccessOverrides, RoleLevel, authenticate_caller,
    authenticate_internal_caller, check_namespace_access, decode_header_value, evaluate_permission,
    filter_namespaces_with_binding, match_glob_pattern, match_namespace_pattern,
    verify_internal_token,
};
use tasknexus_plugin_container_registry::cleanup::{
    CLEANUP_PROVIDER_AUDIT_LOGS, cleanup_providers_json, workflow_spec_docs_json,
};
use tasknexus_plugin_container_registry::oci::{
    BearerChallenge, OciV2Client, normalize_registry_host, parse_www_authenticate_bearer,
};
use tasknexus_plugin_container_registry::retention::{
    RetentionRuleSpec, evaluate_repository_tags,
};
use tasknexus_plugin_container_registry::webhook::{
    check_push_filters, evaluate_push_trigger, extract_webhook_token, map_event_params,
    parse_push_webhook_payload,
};
use tasknexus_plugin_container_registry::{
    RegistryInstanceRow, RegistryPluginState, RetentionPolicy, ServiceRoute, TagEntry,
    build_router, extract_instance_reference, format_canonical_reference, parse_image_reference,
    resolve_service_route, select_tags_to_delete,
};

fn build_lazy_test_state(host_url: &str, internal_token: &str) -> Arc<RegistryPluginState> {
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://tasknexus:tasknexus@127.0.0.1:5432/tasknexus")
        .expect("lazy pool");
    Arc::new(RegistryPluginState::new(
        pool,
        host_url.to_string(),
        internal_token.to_string(),
    ))
}

async fn spawn_mock_server(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock listener");
    let address = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{address}")
}

#[test]
fn parses_www_authenticate_bearer_challenges() {
    let challenge = parse_www_authenticate_bearer(
        r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull""#,
    )
    .expect("bearer challenge");
    assert_eq!(
        challenge,
        BearerChallenge {
            realm: "https://auth.docker.io/token".to_string(),
            service: Some("registry.docker.io".to_string()),
            scope: Some("repository:library/alpine:pull".to_string()),
        }
    );

    let lowercase = parse_www_authenticate_bearer(
        r#"bearer realm="https://registry.cn-hangzhou.aliyuncs.com/token", service="registry.aliyuncs.com""#,
    )
    .expect("lowercase bearer challenge");
    assert_eq!(
        lowercase.realm,
        "https://registry.cn-hangzhou.aliyuncs.com/token"
    );
    assert_eq!(
        lowercase.service.as_deref(),
        Some("registry.aliyuncs.com")
    );
    assert_eq!(lowercase.scope, None);

    assert!(parse_www_authenticate_bearer(r#"Basic realm="Registry""#).is_none());
    assert!(parse_www_authenticate_bearer("Bearer service=\"only\"").is_none());
}

#[tokio::test]
async fn oci_client_performs_bearer_challenge_response_and_rejects_401_on_ping() {
    let captured_put_content_type = Arc::new(Mutex::new(String::new()));
    let captured_deleted_digest = Arc::new(Mutex::new(String::new()));
    let put_content_type_clone = Arc::clone(&captured_put_content_type);
    let deleted_digest_clone = Arc::clone(&captured_deleted_digest);

    let expected_basic = format!("Basic {}", STANDARD.encode("robot:secret-pass"));
    let expected_basic_clone = expected_basic.clone();
    let token_router = Router::new().route(
        "/token",
        get(move |headers: HeaderMap, Query(params): Query<HashMap<String, String>>| {
            let expected = expected_basic_clone.clone();
            async move {
                let auth_header = headers
                    .get("authorization")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("");
                if auth_header != expected {
                    return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "bad creds" })))
                        .into_response();
                }
                let scope = params.get("scope").cloned().unwrap_or_default();
                let issued_token = format!("tok-{scope}");
                Json(json!({ "token": issued_token })).into_response()
            }
        }),
    );
    let auth_base_url = spawn_mock_server(token_router).await;
    let realm_url = format!("{auth_base_url}/token");

    let realm_for_v2 = realm_url.clone();
    let realm_for_catalog = realm_url.clone();
    let realm_for_tags = realm_url.clone();
    let realm_for_manifest = realm_url.clone();
    let realm_for_config = realm_url.clone();
    let realm_for_retag = realm_url.clone();
    let realm_for_head = realm_url.clone();
    let realm_for_delete = realm_url.clone();

    let registry_router = Router::new()
        .route(
            "/v2/",
            get(move |headers: HeaderMap| {
                let realm = realm_for_v2.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("");
                    if auth == "Bearer tok-" {
                        return (StatusCode::OK, Json(json!({}))).into_response();
                    }
                    let mut response_headers = HeaderMap::new();
                    response_headers.insert(
                        "www-authenticate",
                        HeaderValue::from_str(&format!(
                            r#"Bearer realm="{realm}",service="mock-registry""#
                        ))
                        .unwrap(),
                    );
                    (StatusCode::UNAUTHORIZED, response_headers, Json(json!({}))).into_response()
                }
            }),
        )
        .route(
            "/v2/_catalog",
            get(move |headers: HeaderMap| {
                let realm = realm_for_catalog.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("");
                    if auth == "Bearer tok-registry:catalog:*" {
                        return Json(json!({ "repositories": ["team-a/api", "team-b/worker"] }))
                            .into_response();
                    }
                    let mut response_headers = HeaderMap::new();
                    response_headers.insert(
                        "www-authenticate",
                        HeaderValue::from_str(&format!(
                            r#"Bearer realm="{realm}",service="mock-registry",scope="registry:catalog:*""#
                        ))
                        .unwrap(),
                    );
                    (StatusCode::UNAUTHORIZED, response_headers, Json(json!({}))).into_response()
                }
            }),
        )
        .route(
            "/v2/team-a/api/tags/list",
            get(move |headers: HeaderMap| {
                let realm = realm_for_tags.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("");
                    if auth == "Bearer tok-repository:team-a/api:pull" {
                        return Json(json!({ "name": "team-a/api", "tags": ["v1.0.0", "v1.1.0"] }))
                            .into_response();
                    }
                    let mut response_headers = HeaderMap::new();
                    response_headers.insert(
                        "www-authenticate",
                        HeaderValue::from_str(&format!(
                            r#"Bearer realm="{realm}",service="mock-registry",scope="repository:team-a/api:pull""#
                        ))
                        .unwrap(),
                    );
                    (StatusCode::UNAUTHORIZED, response_headers, Json(json!({}))).into_response()
                }
            }),
        )
        .route(
            "/v2/team-a/api/manifests/v1.0.0",
            get(move |headers: HeaderMap| {
                let realm = realm_for_manifest.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("");
                    if auth != "Bearer tok-repository:team-a/api:pull" {
                        let mut response_headers = HeaderMap::new();
                        response_headers.insert(
                            "www-authenticate",
                            HeaderValue::from_str(&format!(
                                r#"Bearer realm="{realm}",service="mock-registry",scope="repository:team-a/api:pull""#
                            ))
                            .unwrap(),
                        );
                        return (StatusCode::UNAUTHORIZED, response_headers, Json(json!({})))
                            .into_response();
                    }
                    let mut response_headers = HeaderMap::new();
                    response_headers.insert(
                        "content-type",
                        HeaderValue::from_static("application/vnd.oci.image.manifest.v1+json"),
                    );
                    response_headers.insert(
                        "docker-content-digest",
                        HeaderValue::from_static("sha256:1111222233334444"),
                    );
                    (
                        StatusCode::OK,
                        response_headers,
                        Json(json!({
                            "schemaVersion": 2,
                            "config": { "digest": "sha256:cfg001" },
                            "layers": [
                                { "digest": "sha256:layer1", "size": 1024 },
                                { "digest": "sha256:layer2", "size": 3072 }
                            ]
                        })),
                    )
                        .into_response()
                }
            })
            .head(move |headers: HeaderMap| {
                let realm = realm_for_head.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("");
                    if auth != "Bearer tok-repository:team-a/api:pull" {
                        let mut response_headers = HeaderMap::new();
                        response_headers.insert(
                            "www-authenticate",
                            HeaderValue::from_str(&format!(
                                r#"Bearer realm="{realm}",service="mock-registry",scope="repository:team-a/api:pull""#
                            ))
                            .unwrap(),
                        );
                        return (StatusCode::UNAUTHORIZED, response_headers).into_response();
                    }
                    let mut response_headers = HeaderMap::new();
                    response_headers.insert(
                        "docker-content-digest",
                        HeaderValue::from_static("sha256:1111222233334444"),
                    );
                    (StatusCode::OK, response_headers).into_response()
                }
            }),
        )
        .route(
            "/v2/team-a/api/blobs/sha256:cfg001",
            get(move |headers: HeaderMap| {
                let realm = realm_for_config.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("");
                    if auth != "Bearer tok-repository:team-a/api:pull" {
                        let mut response_headers = HeaderMap::new();
                        response_headers.insert(
                            "www-authenticate",
                            HeaderValue::from_str(&format!(
                                r#"Bearer realm="{realm}",service="mock-registry",scope="repository:team-a/api:pull""#
                            ))
                            .unwrap(),
                        );
                        return (StatusCode::UNAUTHORIZED, response_headers, Json(json!({})))
                            .into_response();
                    }
                    Json(json!({
                        "os": "linux",
                        "architecture": "amd64",
                        "created": "2026-12-20T08:00:00Z",
                        "config": {
                            "Labels": { "org.opencontainers.image.version": "1.0.0" },
                            "Env": ["APP_ENV=prod"],
                            "Entrypoint": ["/app/server"],
                            "Cmd": ["--port=8080"]
                        },
                        "history": [
                            { "created_by": "/bin/sh -c #(nop) ADD base.tar.xz /", "empty_layer": false },
                            { "created_by": "/bin/sh -c #(nop) ENV APP_ENV=prod", "empty_layer": true },
                            { "created_by": "/bin/sh -c cp app /app/server", "empty_layer": false }
                        ]
                    }))
                    .into_response()
                }
            }),
        )
        .route(
            "/v2/team-a/api/manifests/release-1.0",
            put(move |headers: HeaderMap| {
                let realm = realm_for_retag.clone();
                let captured = Arc::clone(&put_content_type_clone);
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("");
                    if auth != "Bearer tok-repository:team-a/api:pull,push" {
                        let mut response_headers = HeaderMap::new();
                        response_headers.insert(
                            "www-authenticate",
                            HeaderValue::from_str(&format!(
                                r#"Bearer realm="{realm}",service="mock-registry",scope="repository:team-a/api:pull,push""#
                            ))
                            .unwrap(),
                        );
                        return (StatusCode::UNAUTHORIZED, response_headers).into_response();
                    }
                    let content_type = headers
                        .get("content-type")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    *captured.lock().unwrap() = content_type;
                    let mut response_headers = HeaderMap::new();
                    response_headers.insert(
                        "docker-content-digest",
                        HeaderValue::from_static("sha256:1111222233334444"),
                    );
                    (StatusCode::CREATED, response_headers).into_response()
                }
            }),
        )
        .route(
            "/v2/team-a/api/manifests/sha256:1111222233334444",
            delete(move |headers: HeaderMap| {
                let realm = realm_for_delete.clone();
                let captured = Arc::clone(&deleted_digest_clone);
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("");
                    if auth != "Bearer tok-repository:team-a/api:*" {
                        let mut response_headers = HeaderMap::new();
                        response_headers.insert(
                            "www-authenticate",
                            HeaderValue::from_str(&format!(
                                r#"Bearer realm="{realm}",service="mock-registry",scope="repository:team-a/api:*""#
                            ))
                            .unwrap(),
                        );
                        return (StatusCode::UNAUTHORIZED, response_headers).into_response();
                    }
                    *captured.lock().unwrap() = "sha256:1111222233334444".to_string();
                    StatusCode::ACCEPTED.into_response()
                }
            }),
        );

    let registry_base_url = spawn_mock_server(registry_router).await;

    let invalid_client = OciV2Client::new(
        &registry_base_url,
        "robot".to_string(),
        "wrong-pass".to_string(),
        true,
    )
    .expect("invalid client");
    let ping_error = invalid_client.ping().await.expect_err("must reject 401");
    assert_eq!(ping_error.0, StatusCode::UNAUTHORIZED);

    let valid_client = OciV2Client::new(
        &registry_base_url,
        "robot".to_string(),
        "secret-pass".to_string(),
        true,
    )
    .expect("valid client");
    valid_client.ping().await.expect("valid bearer ping");

    let catalog = valid_client.list_catalog(100).await.expect("catalog");
    assert_eq!(catalog, vec!["team-a/api", "team-b/worker"]);

    let tags = valid_client.list_tags("team-a/api").await.expect("tags");
    assert_eq!(tags, vec!["v1.0.0", "v1.1.0"]);

    let manifest = valid_client
        .get_manifest_and_config("team-a/api", "v1.0.0")
        .await
        .expect("manifest detail");
    assert_eq!(manifest.digest, "sha256:1111222233334444");
    assert_eq!(
        manifest.media_type,
        "application/vnd.oci.image.manifest.v1+json"
    );
    assert_eq!(manifest.size_bytes, 4096);
    assert_eq!(manifest.platforms, vec!["linux/amd64"]);
    assert_eq!(manifest.layers.len(), 3);
    assert_eq!(manifest.layers[0].size_bytes, 1024);
    assert_eq!(manifest.layers[0].ratio_percent, 25.0);
    assert!(manifest.layers[1].empty_layer);
    assert_eq!(manifest.layers[2].instruction, "RUN cp app /app/server");
    assert_eq!(manifest.layers[2].ratio_percent, 75.0);

    let retagged = valid_client
        .retag("team-a/api", "v1.0.0", "release-1.0")
        .await
        .expect("retag");
    assert_eq!(retagged.digest, "sha256:1111222233334444");
    assert_eq!(
        *captured_put_content_type.lock().unwrap(),
        "application/vnd.oci.image.manifest.v1+json"
    );

    valid_client
        .delete_tag("team-a/api", "v1.0.0")
        .await
        .expect("delete tag");
    assert_eq!(
        *captured_deleted_digest.lock().unwrap(),
        "sha256:1111222233334444"
    );
}

#[test]
fn aliyun_roa_and_rpc_signatures_match_python_reference_vectors() {
    let mut query = BTreeMap::new();
    query.insert("page".to_string(), "1".to_string());
    query.insert("pageSize".to_string(), "100".to_string());

    let roa_get = sign_aliyun_roa_request(
        "LTAI_TEST_ID",
        "TEST_SECRET_VALUE",
        "2016-06-07",
        "GET",
        "/repos/gem_private",
        &query,
        &[],
        "Tue, 29 Dec 2026 12:00:00 GMT",
        "fixed-nonce-1234",
    );
    assert_eq!(
        roa_get.authorization,
        "acs LTAI_TEST_ID:PZ/n5V+bGWphunsh97YELjZakyc="
    );
    assert_eq!(roa_get.content_md5, "");
    assert_eq!(
        roa_get.headers.get("x-acs-version").map(String::as_str),
        Some("2016-06-07")
    );

    let roa_post = sign_aliyun_roa_request(
        "LTAI_TEST_ID",
        "TEST_SECRET_VALUE",
        "2016-06-07",
        "POST",
        "/repos",
        &BTreeMap::new(),
        br#"{"repoName":"api"}"#,
        "Tue, 29 Dec 2026 12:00:00 GMT",
        "fixed-nonce-1234",
    );
    assert_eq!(roa_post.content_md5, "1iL7M4qwKWBaw8DBV3aFng==");
    assert_eq!(
        roa_post.authorization,
        "acs LTAI_TEST_ID:FyhBJmg+Nvr1kxcpWOePzTqwYPY="
    );

    let mut rpc_custom = BTreeMap::new();
    rpc_custom.insert("InstanceId".to_string(), "cri-abc123".to_string());
    let rpc_signed = sign_aliyun_rpc_params(
        "LTAI_TEST_ID",
        "TEST_SECRET_VALUE",
        "2018-12-01",
        "GetAuthorizationToken",
        &rpc_custom,
        "2026-12-29T12:00:00Z",
        "fixed-nonce-1234",
    );
    assert_eq!(rpc_signed.signature, "pdtMRUhEghz610jZ3GMNz1ghNMs=");
    assert_eq!(
        percent_encode_aliyun("a b+c~d_e-f.g/h"),
        "a%20b%2Bc~d_e-f.g%2Fh"
    );
}

#[tokio::test]
async fn aliyun_roa_and_rpc_http_callers_send_signed_requests() {
    let roa_router = Router::new().route(
        "/tokens",
        get(|headers: HeaderMap| async move {
            let auth = headers
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("");
            if !auth.starts_with("acs LTAI_AK:") {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "Code": "InvalidAccessKey", "Message": "签名无效" })),
                )
                    .into_response();
            }
            Json(json!({
                "data": {
                    "tempUserName": "cr_temp_user",
                    "authorizationToken": "temp-token-1h",
                    "expireDate": 1800000000000_i64
                }
            }))
            .into_response()
        }),
    );
    let roa_url = spawn_mock_server(roa_router).await;
    let roa_response = call_aliyun_roa_api_with_base_url(
        "LTAI_AK",
        "LTAI_SK",
        &roa_url,
        "2016-06-07",
        "GET",
        "/tokens",
        &BTreeMap::new(),
        None,
        true,
    )
    .await
    .expect("roa call");
    assert_eq!(
        roa_response["data"]["tempUserName"],
        json!("cr_temp_user")
    );

    let rpc_router = Router::new().route(
        "/",
        post(|body: String| async move {
            if !body.contains("Action=GetAuthorizationToken")
                || !body.contains("InstanceId=cri-demo1")
                || !body.contains("Signature=")
            {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "Code": "InvalidParameter", "Message": "缺少签名参数" })),
                )
                    .into_response();
            }
            Json(json!({
                "TempUsername": "cr_ee_temp",
                "AuthorizationToken": "ee-token-1h",
                "ExpireTime": 1800000000000_i64
            }))
            .into_response()
        }),
    );
    let rpc_url = spawn_mock_server(rpc_router).await;
    let mut params = BTreeMap::new();
    params.insert("InstanceId".to_string(), "cri-demo1".to_string());
    let rpc_response = call_aliyun_rpc_api_with_base_url(
        "LTAI_AK",
        "LTAI_SK",
        &rpc_url,
        "2018-12-01",
        "GetAuthorizationToken",
        &params,
        true,
    )
    .await
    .expect("rpc call");
    assert_eq!(rpc_response["TempUsername"], json!("cr_ee_temp"));
}

#[test]
fn retention_evaluation_enforces_keep_last_n_max_age_regex_and_k8s_protection() {
    let now = DateTime::parse_from_rfc3339("2026-12-29T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let build_tag = |tag: &str, size_bytes: u64, pushed_at: &str| RegistryTagItem {
        tag: tag.to_string(),
        digest: format!("sha256:{tag}"),
        image_id: String::new(),
        size_bytes,
        status: "NORMAL".to_string(),
        pushed_at: pushed_at.to_string(),
        image_uri: format!("registry.example.com/gem/api:{tag}"),
        vpc_image_uri: String::new(),
        k8s_references: Vec::new(),
        locked_by_k8s: false,
    };

    let tags = vec![
        build_tag("dev-newest", 100, "2026-12-29T10:00:00Z"),
        build_tag("latest", 100, "2026-12-01T10:00:00Z"),
        build_tag("dev-recent", 150, "2026-12-25T10:00:00Z"),
        build_tag("dev-in-k8s", 200, "2026-11-10T10:00:00Z"),
        build_tag("feature-ignored", 250, "2026-11-01T10:00:00Z"),
        build_tag("dev-expired", 300, "2026-11-01T10:00:00Z"),
    ];

    let mut active_k8s = HashMap::new();
    active_k8s.insert(
        "dev-in-k8s".to_string(),
        vec!["prod/default/api-deploy".to_string()],
    );

    let rule = RetentionRuleSpec {
        keep_last_count: 1,
        max_age_days: 14,
        include_tag_patterns: vec!["^(dev-|latest$)".to_string()],
        protected_tag_patterns: vec!["^latest$".to_string(), "^v\\d+\\.".to_string()],
        skip_k8s_active: true,
    };

    let evaluation =
        evaluate_repository_tags("api", &tags, &rule, &active_k8s, now).expect("evaluate");

    assert_eq!(
        evaluation
            .candidates
            .iter()
            .map(|item| item.tag.as_str())
            .collect::<Vec<_>>(),
        vec!["dev-expired"]
    );
    assert_eq!(evaluation.reclaimable_bytes, 300);
    assert_eq!(evaluation.skipped_protected.len(), 1);
    assert_eq!(evaluation.skipped_protected[0].tag, "latest");
    assert_eq!(evaluation.skipped_k8s.len(), 1);
    assert_eq!(evaluation.skipped_k8s[0].tag, "dev-in-k8s");
}

#[test]
fn dto_shapes_return_structured_objects_and_hide_secrets() {
    let repository = RepositoryItem {
        repo_id: None,
        namespace: "gem_private".to_string(),
        name: "perfsight".to_string(),
        full_name: "gem_private/perfsight".to_string(),
        summary: "PerfSight API".to_string(),
        repo_type: "PRIVATE".to_string(),
        tag_immutability: None,
        updated_at: millis_to_iso8601(Some(&json!(1800000000000_i64))),
    };
    let repo_json = serde_json::to_value(&repository).unwrap();
    assert!(repo_json.is_object());
    assert_eq!(repo_json["name"], json!("perfsight"));
    assert_eq!(repo_json["namespace"], json!("gem_private"));
    assert_eq!(repo_json["full_name"], json!("gem_private/perfsight"));

    let tag_item = RegistryTagItem {
        tag: "v2.1.0".to_string(),
        digest: "sha256:abc123".to_string(),
        image_id: "img-1".to_string(),
        size_bytes: 1234567,
        status: "NORMAL".to_string(),
        pushed_at: "2026-12-29T00:00:00+00:00".to_string(),
        image_uri: "registry.cn-hangzhou.aliyuncs.com/gem_private/perfsight:v2.1.0".to_string(),
        vpc_image_uri: "registry-vpc.cn-hangzhou.aliyuncs.com/gem_private/perfsight:v2.1.0"
            .to_string(),
        k8s_references: Vec::new(),
        locked_by_k8s: false,
    };
    let tag_json = serde_json::to_value(&tag_item).unwrap();
    assert!(tag_json.is_object());
    assert_eq!(tag_json["tag"], json!("v2.1.0"));
    assert_eq!(tag_json["digest"], json!("sha256:abc123"));
    assert_eq!(tag_json["size_bytes"], json!(1234567));
    assert_eq!(tag_json["k8s_references"], json!([]));
    assert_eq!(tag_json["locked_by_k8s"], json!(false));

    let now = Utc::now();
    let instance = RegistryInstanceRow {
        id: 1,
        name: "阿里云 ACR".to_string(),
        slug: "aliyun-acr".to_string(),
        provider: "aliyun_acr_personal".to_string(),
        region_id: "cn-hangzhou".to_string(),
        instance_id: String::new(),
        endpoint: "registry.cn-hangzhou.aliyuncs.com".to_string(),
        vpc_endpoint: String::new(),
        default_namespace: "gem_private".to_string(),
        encrypted_access_key_id: "enc::ak".to_string(),
        encrypted_access_key_secret: "enc::sk".to_string(),
        registry_username: "robot".to_string(),
        encrypted_registry_password: "enc::pwd".to_string(),
        verify_ssl: true,
        is_default: true,
        enabled: true,
        description: String::new(),
        last_latency_ms: Some(42),
        last_checked_at: Some(now),
        last_status_message: "连接成功".to_string(),
        project_binding_count: 2,
        created_at: now,
        updated_at: now,
    };
    let payload = instance.to_api_json();
    assert_eq!(payload["has_access_key"], json!(true));
    assert_eq!(payload["has_registry_password"], json!(true));
    assert!(payload.get("encrypted_registry_password").is_none());
    assert!(payload.get("registry_password").is_none());
    assert!(payload.get("access_key_secret").is_none());
}

#[test]
fn service_routing_and_instance_reference_extraction_match_cross_plugin_contracts() {
    assert_eq!(
        resolve_service_route("registry.images", "list_instances").unwrap(),
        ServiceRoute::ImagesListInstances
    );
    assert_eq!(
        resolve_service_route("registry.images", "list_namespaces").unwrap(),
        ServiceRoute::ImagesListNamespaces
    );
    assert_eq!(
        resolve_service_route("registry.images", "list_repositories").unwrap(),
        ServiceRoute::ImagesListRepositories
    );
    assert_eq!(
        resolve_service_route("registry.images", "list_tags").unwrap(),
        ServiceRoute::ImagesListTags
    );
    assert_eq!(
        resolve_service_route("registry.images", "get_tag_detail").unwrap(),
        ServiceRoute::ImagesGetTagDetail
    );
    assert_eq!(
        resolve_service_route("registry.auth", "get_authorization_token").unwrap(),
        ServiceRoute::AuthGetAuthorizationToken
    );

    assert_eq!(
        resolve_service_route("container_registry.images", "list_tags")
            .unwrap_err()
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        resolve_service_route("container_registry.instances", "list_instances")
            .unwrap_err()
            .0,
        StatusCode::NOT_FOUND
    );

    assert_eq!(
        extract_instance_reference(&json!({ "instance_reference": "aliyun-hz" })),
        "aliyun-hz"
    );
    assert_eq!(
        extract_instance_reference(&json!({ "instance_id": 7 })),
        "7"
    );
    assert_eq!(
        extract_instance_reference(&json!({ "instance": "prod-ee" })),
        "prod-ee"
    );
    assert_eq!(extract_instance_reference(&json!({})), "");
}

#[test]
fn rbac_fail_closed_auth_username_decoding_and_namespace_isolation() {
    assert_eq!(decode_header_value("%E6%9E%97%E7%BA%AF%E6%9D%B0"), "林纯杰");
    assert_eq!(decode_header_value("admin"), "admin");

    let empty_headers = HeaderMap::new();
    assert_eq!(
        authenticate_caller(&empty_headers, "secret-tok").unwrap_err().0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        verify_internal_token(&empty_headers, "secret-tok").unwrap_err().0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        verify_internal_token(&empty_headers, "").unwrap_err().0,
        StatusCode::UNAUTHORIZED
    );

    let mut authed_headers = HeaderMap::new();
    authed_headers.insert("x-tasknexus-plugin-token", HeaderValue::from_static("secret-tok"));
    authed_headers.insert("x-tasknexus-user-id", HeaderValue::from_static("42"));
    authed_headers.insert(
        "x-tasknexus-username",
        HeaderValue::from_static("%E6%9E%97%E7%BA%AF%E6%9D%B0"),
    );
    authed_headers.insert("x-tasknexus-role", HeaderValue::from_static("DEVELOPER"));

    let identity = authenticate_internal_caller(&authed_headers, "secret-tok").unwrap();
    assert_eq!(identity.user_id, 42);
    assert_eq!(identity.username, "林纯杰");
    assert_eq!(identity.role, "DEVELOPER");

    let reporter = CallerIdentity {
        user_id: 10,
        username: "viewer".to_string(),
        role: "REPORTER".to_string(),
    };
    let developer = CallerIdentity {
        user_id: 11,
        username: "dev".to_string(),
        role: "DEVELOPER".to_string(),
    };
    let maintainer = CallerIdentity {
        user_id: 12,
        username: "ops".to_string(),
        role: "MAINTAINER".to_string(),
    };
    let owner = CallerIdentity {
        user_id: 13,
        username: "boss".to_string(),
        role: "OWNER".to_string(),
    };
    let overrides = PluginAccessOverrides::default();

    assert!(evaluate_permission(&reporter, Some(RoleLevel::Reporter), PERMISSION_VIEW, &overrides).is_ok());
    assert_eq!(
        evaluate_permission(&reporter, Some(RoleLevel::Reporter), PERMISSION_PULL_TOKEN, &overrides)
            .unwrap_err()
            .0,
        StatusCode::FORBIDDEN
    );
    assert!(evaluate_permission(&developer, Some(RoleLevel::Developer), PERMISSION_PULL_TOKEN, &overrides).is_ok());
    assert!(evaluate_permission(&developer, Some(RoleLevel::Developer), PERMISSION_OPERATE, &overrides).is_ok());
    assert_eq!(
        evaluate_permission(&developer, Some(RoleLevel::Developer), PERMISSION_DELETE, &overrides)
            .unwrap_err()
            .0,
        StatusCode::FORBIDDEN
    );
    assert!(evaluate_permission(&maintainer, Some(RoleLevel::Maintainer), PERMISSION_DELETE, &overrides).is_ok());
    assert_eq!(
        evaluate_permission(&maintainer, Some(RoleLevel::Maintainer), PERMISSION_MANAGE, &overrides)
            .unwrap_err()
            .0,
        StatusCode::FORBIDDEN
    );
    assert!(evaluate_permission(&owner, Some(RoleLevel::Owner), PERMISSION_MANAGE, &overrides).is_ok());
    assert_eq!(
        evaluate_permission(&developer, None, PERMISSION_VIEW, &overrides)
            .unwrap_err()
            .0,
        StatusCode::FORBIDDEN
    );

    let mut custom_overrides = PluginAccessOverrides::default();
    custom_overrides.action_rules.insert(
        PERMISSION_DELETE.to_string(),
        ActionOverrideRule {
            allowed_roles: vec!["OWNER".to_string()],
            allowed_user_ids: vec![11],
        },
    );
    assert!(evaluate_permission(&developer, Some(RoleLevel::Developer), PERMISSION_DELETE, &custom_overrides).is_ok());
    assert_eq!(
        evaluate_permission(&maintainer, Some(RoleLevel::Maintainer), PERMISSION_DELETE, &custom_overrides)
            .unwrap_err()
            .0,
        StatusCode::FORBIDDEN
    );

    assert!(match_glob_pattern("gem_private", "gem_*"));
    assert!(!match_glob_pattern("other_private", "gem_*"));
    assert!(match_namespace_pattern(
        "gem_private",
        &["gem_*".to_string(), "shared".to_string()]
    ));
    assert_eq!(
        filter_namespaces_with_binding(
            false,
            vec!["gem_private".to_string(), "other".to_string(), "shared".to_string()],
            Some(1),
            Some(&["gem_*".to_string(), "shared".to_string()]),
        ),
        vec!["gem_private".to_string(), "shared".to_string()]
    );
    assert_eq!(
        check_namespace_access(true, "阿里云 ACR", false, "other", Some(1), Some(&["gem_*".to_string()]))
            .unwrap_err()
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        check_namespace_access(true, "阿里云 ACR", false, "", Some(1), None)
            .unwrap_err()
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        check_namespace_access(false, "阿里云 ACR", true, "gem_private", None, None)
            .unwrap_err()
            .0,
        StatusCode::FORBIDDEN
    );
}

#[test]
fn webhook_payload_parsing_and_trigger_evaluation_support_acr_harbor_and_dockerhub() {
    let acr_payload = json!({
        "push_data": { "tag": "release-v1.2.3", "digest": "sha256:acr001" },
        "repository": { "namespace": "gem_private", "name": "game-server" }
    });
    let acr_event = parse_push_webhook_payload(&acr_payload, "");
    assert_eq!(acr_event.namespace, "gem_private");
    assert_eq!(acr_event.repository, "game-server");
    assert_eq!(acr_event.tag, "release-v1.2.3");
    assert_eq!(acr_event.digest, "sha256:acr001");

    let harbor_payload = json!({
        "type": "PUSH_ARTIFACT",
        "event_data": {
            "resources": [{
                "tag": "v3.0.0",
                "digest": "sha256:harbor001",
                "resource_url": "harbor.example.com/prod/api:v3.0.0"
            }],
            "repository": {
                "namespace": "prod",
                "name": "api",
                "repo_full_name": "prod/api"
            }
        }
    });
    let harbor_event = parse_push_webhook_payload(&harbor_payload, "");
    assert_eq!(harbor_event.namespace, "prod");
    assert_eq!(harbor_event.repository, "api");
    assert_eq!(harbor_event.tag, "v3.0.0");
    assert_eq!(harbor_event.resource_url, "harbor.example.com/prod/api:v3.0.0");

    let dockerhub_payload = json!({
        "push_data": { "tag": "latest" },
        "repository": { "repo_name": "myorg/webapp" }
    });
    let dockerhub_event = parse_push_webhook_payload(&dockerhub_payload, "");
    assert_eq!(dockerhub_event.namespace, "myorg");
    assert_eq!(dockerhub_event.repository, "webapp");
    assert_eq!(dockerhub_event.tag, "latest");

    assert!(check_push_filters("gem_private", "game-*", "^release-", &acr_event).unwrap().is_none());
    assert!(check_push_filters("gem_private", "game-*", "^dev-", &acr_event).unwrap().is_some());

    let mut trigger_headers = BTreeMap::new();
    trigger_headers.insert("X-Webhook-Token".to_string(), "hook-secret".to_string());
    let trigger_config = json!({
        "secret": "hook-secret",
        "namespace": "gem_private",
        "repository_pattern": "game-*",
        "tag_pattern": "^release-",
        "registry_endpoint": "https://registry.cn-hangzhou.aliyuncs.com"
    });
    let matched = evaluate_push_trigger(&trigger_headers, &acr_payload, &trigger_config).unwrap();
    assert_eq!(matched["matched"], json!(true));
    assert_eq!(
        matched["outputs"]["image_ref"],
        json!("registry.cn-hangzhou.aliyuncs.com/gem_private/game-server:release-v1.2.3")
    );

    let wrong_headers = BTreeMap::new();
    assert_eq!(
        evaluate_push_trigger(&wrong_headers, &acr_payload, &trigger_config)
            .unwrap_err()
            .0,
        StatusCode::UNAUTHORIZED
    );

    let mut header_map = HeaderMap::new();
    header_map.insert("authorization", HeaderValue::from_static("Bearer secret-123"));
    assert_eq!(extract_webhook_token(&header_map, None), "secret-123");

    let mut event_vars = serde_json::Map::new();
    event_vars.insert("image_ref".to_string(), json!("reg/ns/app:v1"));
    event_vars.insert("tag".to_string(), json!("v1"));
    let mapped = map_event_params(&event_vars, &json!({ "image_ref": "target_image" }));
    assert_eq!(mapped, json!({ "target_image": "reg/ns/app:v1" }));
}

#[tokio::test]
async fn router_enforces_fail_closed_auth_and_exposes_internal_endpoints() {
    let state = build_lazy_test_state("", "internal-secret-xyz");
    let app = build_router(state);

    let unauthed_token_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/container-registry/instances/1/auth-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauthed_token_response.status(), StatusCode::UNAUTHORIZED);

    let unauthed_service_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/_internal/services/registry.images/call")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"method":"list_instances","payload":{}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauthed_service_response.status(), StatusCode::UNAUTHORIZED);

    let unauthed_mcp_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/_internal/mcp/registry_list_instances/call")
                .header("x-tasknexus-plugin-token", "internal-secret-xyz")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"arguments":{}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauthed_mcp_response.status(), StatusCode::UNAUTHORIZED);

    let trigger_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/_internal/triggers/push/handle")
                .header("x-tasknexus-plugin-token", "internal-secret-xyz")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "headers": { "X-Webhook-Token": "tok-1" },
                        "body": {
                            "push_data": { "tag": "v1.0.0", "digest": "sha256:999" },
                            "repository": { "namespace": "ops", "name": "portal" }
                        },
                        "config": {
                            "secret": "tok-1",
                            "namespace": "ops",
                            "repository_pattern": "portal",
                            "tag_pattern": "^v\\d+",
                            "registry_endpoint": "registry.example.com"
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(trigger_response.status(), StatusCode::OK);
    let trigger_bytes = axum::body::to_bytes(trigger_response.into_body(), 1024 * 64)
        .await
        .unwrap();
    let trigger_json: Value = serde_json::from_slice(&trigger_bytes).unwrap();
    assert_eq!(trigger_json["matched"], json!(true));
    assert_eq!(
        trigger_json["outputs"]["image_ref"],
        json!("registry.example.com/ops/portal:v1.0.0")
    );

    let cleanup_providers_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/_internal/cleanup/providers")
                .header("x-tasknexus-plugin-token", "internal-secret-xyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cleanup_providers_response.status(), StatusCode::OK);
    let providers_bytes = axum::body::to_bytes(cleanup_providers_response.into_body(), 1024 * 64)
        .await
        .unwrap();
    let providers_json: Value = serde_json::from_slice(&providers_bytes).unwrap();
    assert_eq!(
        providers_json["providers"][0]["key"],
        json!(CLEANUP_PROVIDER_AUDIT_LOGS)
    );

    let docs_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/_internal/workflow_spec_docs")
                .header("x-tasknexus-plugin-token", "internal-secret-xyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(docs_response.status(), StatusCode::OK);

    let health_response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/_internal/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_response.status(), StatusCode::OK);

    assert_eq!(cleanup_providers_json()["providers"][0]["key"], json!("audit_logs"));
    assert_eq!(workflow_spec_docs_json()["docs"][0]["order"], json!(62));

    let app_checks = build_router(build_lazy_test_state("", "internal-secret-xyz"));
    for (method, path) in [
        ("GET", "/_internal/manifest"),
        ("POST", "/_internal/hooks/on_install"),
        ("POST", "/_internal/components/registry_get_auth_token/execute"),
        ("POST", "/_internal/mcp/registry_list_instances/call"),
        ("POST", "/_internal/services/registry.images/call"),
        ("POST", "/_internal/triggers/push/handle"),
        ("GET", "/_internal/cleanup/providers"),
        ("POST", "/_internal/cleanup/preview"),
        ("POST", "/_internal/cleanup/run"),
        ("GET", "/_internal/workflow_spec_docs"),
    ] {
        let response = app_checks
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("x-tasknexus-plugin-token", "wrong-token")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "internal route {method} {path} must reject wrong token"
        );
    }

    for (method, path) in [
        ("GET", "/api/container-registry/instances"),
        ("POST", "/api/container-registry/instances/1/test"),
        ("POST", "/api/container-registry/instances/1/auth-token"),
        ("GET", "/api/container-registry/instances/1/namespaces"),
        ("GET", "/api/container-registry/instances/1/repositories"),
        ("GET", "/api/container-registry/instances/1/repositories/ns/repo/tags"),
        ("GET", "/api/container-registry/instances/1/repositories/ns/repo/tags/v1"),
        ("DELETE", "/api/container-registry/instances/1/repositories/ns/repo/tags/v1"),
        ("POST", "/api/container-registry/instances/1/repositories/ns/repo/tags/v1/retag"),
        ("POST", "/api/container-registry/instances/1/sync-k8s-secret"),
        ("GET", "/api/container-registry/k8s-integration"),
        ("GET", "/api/container-registry/bindings"),
        ("GET", "/api/container-registry/retention-policies"),
        ("POST", "/api/container-registry/retention-policies/1/run"),
        ("GET", "/api/container-registry/webhook-rules"),
        ("GET", "/api/container-registry/audit-logs"),
    ] {
        let response = app_checks
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("x-tasknexus-plugin-token", "internal-secret-xyz")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "api route {method} {path} must fail closed without x-tasknexus-user-id"
        );
    }
}

#[tokio::test]
async fn oci_client_resolves_multi_arch_index_and_rejects_bare_401() {
    let bare_401_router = Router::new().route(
        "/v2/",
        get(|| async { StatusCode::UNAUTHORIZED }),
    );
    let bare_401_url = spawn_mock_server(bare_401_router).await;
    let bare_client = OciV2Client::new(&bare_401_url, String::new(), String::new(), true).unwrap();
    assert_eq!(bare_client.ping().await.unwrap_err().0, StatusCode::UNAUTHORIZED);

    let index_router = Router::new()
        .route(
            "/v2/org/multi/manifests/v2.0",
            get(|| async {
                let mut headers = HeaderMap::new();
                headers.insert(
                    "content-type",
                    HeaderValue::from_static("application/vnd.oci.image.index.v1+json"),
                );
                headers.insert(
                    "docker-content-digest",
                    HeaderValue::from_static("sha256:indexdigest"),
                );
                (
                    StatusCode::OK,
                    headers,
                    Json(json!({
                        "schemaVersion": 2,
                        "manifests": [
                            {
                                "digest": "sha256:arm64child",
                                "platform": { "os": "linux", "architecture": "arm64" }
                            },
                            {
                                "digest": "sha256:amd64child",
                                "platform": { "os": "linux", "architecture": "amd64" }
                            }
                        ]
                    })),
                )
            }),
        )
        .route(
            "/v2/org/multi/manifests/sha256:amd64child",
            get(|| async {
                Json(json!({
                    "schemaVersion": 2,
                    "config": { "digest": "sha256:amd64cfg" },
                    "layers": [
                        { "digest": "sha256:l1", "size": 2048 }
                    ]
                }))
            }),
        )
        .route(
            "/v2/org/multi/blobs/sha256:amd64cfg",
            get(|| async {
                Json(json!({
                    "os": "linux",
                    "architecture": "amd64",
                    "created": "2026-12-28T00:00:00Z",
                    "config": { "Labels": { "tier": "backend" } },
                    "history": []
                }))
            }),
        );
    let index_url = spawn_mock_server(index_router).await;
    let index_client = OciV2Client::new(&index_url, String::new(), String::new(), true).unwrap();
    let detail = index_client
        .get_manifest_and_config("org/multi", "v2.0")
        .await
        .expect("multi-arch manifest");
    assert_eq!(detail.digest, "sha256:indexdigest");
    assert_eq!(detail.platforms, vec!["linux/arm64", "linux/amd64"]);
    assert_eq!(detail.size_bytes, 2048);
    assert_eq!(detail.layers.len(), 1);
    assert_eq!(detail.layers[0].ratio_percent, 100.0);
    assert_eq!(detail.labels.get("tier"), Some(&json!("backend")));
}

#[test]
fn parses_oci_references_and_plugin_manifest_completeness() {
    let parsed = parse_image_reference("ghcr.io/tasknexus-ai/api:v1.2.0@sha256:abcdef0123456789")
        .unwrap();
    assert_eq!(parsed.registry, "ghcr.io");
    assert_eq!(
        format_canonical_reference(&parsed),
        "ghcr.io/tasknexus-ai/api:v1.2.0@sha256:abcdef0123456789"
    );
    assert_eq!(
        normalize_registry_host("https://registry.cn-hangzhou.aliyuncs.com/"),
        "registry.cn-hangzhou.aliyuncs.com"
    );

    let tags = vec![
        TagEntry {
            tag: "v1.0.0".to_string(),
            digest: "sha256:aaa".to_string(),
            pushed_at_epoch_seconds: 100,
        },
        TagEntry {
            tag: "dev-1".to_string(),
            digest: "sha256:ccc".to_string(),
            pushed_at_epoch_seconds: 300,
        },
        TagEntry {
            tag: "dev-2".to_string(),
            digest: "sha256:ddd".to_string(),
            pushed_at_epoch_seconds: 400,
        },
    ];
    let to_delete = select_tags_to_delete(
        &tags,
        &HashSet::from(["sha256:aaa".to_string()]),
        &RetentionPolicy {
            keep_latest_count: 1,
            protected_tag_prefixes: vec![],
        },
    );
    assert_eq!(to_delete.len(), 1);
    assert_eq!(to_delete[0].tag, "dev-1");

    let manifest: Value = serde_json::from_str(include_str!("../plugin.json")).unwrap();
    assert_eq!(manifest["services"], json!(["registry.images", "registry.auth"]));
    assert_eq!(manifest["permissions"].as_object().unwrap().len(), 5);
    assert_eq!(manifest["permission_groups"].as_array().unwrap().len(), 1);
    assert_eq!(manifest["components"].as_array().unwrap().len(), 5);
    assert_eq!(manifest["mcp_tools"].as_array().unwrap().len(), 5);
    assert_eq!(manifest["cleanup_providers"].as_array().unwrap().len(), 1);
    assert_eq!(manifest["triggers"][0]["key"], json!("push"));
    for tool in manifest["mcp_tools"].as_array().unwrap() {
        assert!(tool["input_schema"]["properties"].is_object());
    }
    for component in manifest["components"].as_array().unwrap() {
        assert!(component["inputs_schema"]["properties"].is_object());
        assert!(component["outputs_schema"]["properties"].is_object());
    }
}
