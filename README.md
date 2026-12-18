# TaskNexus 容器镜像中心插件（`tasknexus-plugin-container-registry`）

TaskNexus 通用容器镜像中心插件（`plugin_id: container_registry`），采用可扩展 Adapter 架构，首批完整支持 **阿里云容器镜像服务 ACR（个人版 + 企业版 EE）** 与 **标准 OCI / Docker Registry V2**，并与 `tasknexus-plugin-k8s` 松耦合双向联动。

## 核心能力

- **多镜像源统一加密纳管**：支持阿里云 ACR 个人版、阿里云 ACR 企业版（EE）与标准 OCI Registry V2，RAM AccessKey / Registry 凭据经宿主 `encrypt_secret` 加密存储，永不回传明文；支持公网与 VPC 内网地址切换。
- **1 小时临时登录凭据签发**：基于阿里云 ACR `GetAuthorizationToken` OpenAPI 动态签发短期拉取/推送 Token，减少静态长期密码暴露。
- **可视化仓库与 Tag 控制台（`/container-registry`）**：按项目命名空间白名单浏览仓库、Tag、Digest、大小、架构、推送时间、Dockerfile Layers 体积占比与（企业版）安全漏洞扫描概览，支持零下载服务端 Manifest Retag 晋升。
- **与 `k8s` 插件双向联动**：
  - 实时反查 K8s 线上正在使用目标镜像的工作负载，在删除 Tag 或执行清理策略时自动锁定/跳过线上在用镜像（防误删保护）；
  - 一键将镜像源拉取凭据同步/轮转为指定 K8s 集群命名空间的 `imagePullSecret`；
  - 向平台注册 `registry.images` 与 `registry.auth` 跨插件服务。
- **安全镜像清理与 Push Webhook**：支持按保留最近 N 个 + 受保护正则 + 跳过 K8s 在用镜像执行 Dry-Run 预演与安全清理；支持配置阿里云 ACR Push Webhook 自动触发 TaskNexus 工作流。
- **工作流组件、参数控件与 MCP 工具**：内置 `registry_get_auth_token`、`registry_verify_image`、`registry_retag_image`、`registry_cleanup_tags`、`registry_sync_k8s_secret` 五大 Bamboo 原子组件、`registry_image_tag` 自定义参数控件及 5 项受控 MCP 排障工具。
