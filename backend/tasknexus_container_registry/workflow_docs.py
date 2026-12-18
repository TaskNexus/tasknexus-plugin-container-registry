from plugin_system.base import PluginWorkflowSpecDoc

REGISTRY_WORKFLOW_SPEC_MARKDOWN = """## 容器镜像中心工作流组件规范

容器镜像中心插件（首批支持阿里云 ACR 个人版与企业版及标准 OCI Registry）提供以下原子组件：

- `registry_get_auth_token`：动态签发阿里云 ACR 1 小时短期登录凭据（输出 `endpoint`、`vpc_endpoint`、`username`、`token`、`expires_at`）。
- `registry_verify_image`：校验镜像存在性、架构（如 `linux/amd64`）及企业版高危漏洞门禁，输出 `image_uri` 与不可变 `digest`。
- `registry_retag_image`：通过 OCI Manifest API 零下载服务端打新 Tag（如 `rc` 晋升为正式 `release`）。
- `registry_cleanup_tags`：执行安全清理策略（默认 `dry_run=true`），自动跳过受保护正则与 K8s 线上在用镜像。
- `registry_sync_k8s_secret`：将镜像源拉取凭据同步或轮转为指定 K8s 集群命名空间下的 `imagePullSecret`。
"""


def build_registry_workflow_spec_docs() -> list[PluginWorkflowSpecDoc]:
    return [
        PluginWorkflowSpecDoc(
            title="容器镜像中心与阿里云 ACR 组件",
            markdown=REGISTRY_WORKFLOW_SPEC_MARKDOWN,
            order=62,
        )
    ]
