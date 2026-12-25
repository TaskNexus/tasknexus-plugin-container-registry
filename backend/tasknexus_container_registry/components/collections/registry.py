from __future__ import annotations

import json
from typing import Any

from pipeline.component_framework.component import Component
from pipeline.core.data.base import DataObject
from pipeline.core.flow.activity import Service
from pipeline.core.flow.io import BooleanItemSchema, IntItemSchema, StringItemSchema

from tasks.models import TaskInstance

from tasknexus_container_registry.adapters import build_registry_adapter
from tasknexus_container_registry.exceptions import RegistryPluginError
from tasknexus_container_registry.k8s_bridge import sync_k8s_image_pull_secret
from tasknexus_container_registry.models import (
    RegistryAuditLog,
    RegistryInstance,
    RegistryRetentionPolicy,
)
from tasknexus_container_registry.permissions import assert_namespace_allowed, record_audit_log
from tasknexus_container_registry.retention import execute_retention_policy


def _parse_bool(value: Any, default: bool = False) -> bool:
    if value in (None, ""):
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _resolve_task_context(parent_data: DataObject):
    root_pipeline_id = parent_data.get_one_of_inputs("tn_pipeline_id") or parent_data.get_one_of_inputs("root_pipeline_id")
    if not root_pipeline_id:
        return None, None, None
    task = (
        TaskInstance.objects.select_related("workflow__project", "created_by")
        .filter(pipeline_id=root_pipeline_id)
        .first()
    )
    if task is None:
        return None, None, None
    return task, getattr(task.workflow, "project", None), task.created_by


def _resolve_instance(instance_ref: str) -> RegistryInstance:
    cleaned = str(instance_ref or "").strip()
    if not cleaned:
        instance = (
            RegistryInstance.objects.filter(enabled=True, is_default=True).first()
            or RegistryInstance.objects.filter(enabled=True).first()
        )
    elif cleaned.isdigit():
        instance = RegistryInstance.objects.filter(id=int(cleaned), enabled=True).first()
    else:
        instance = RegistryInstance.objects.filter(slug=cleaned, enabled=True).first()
    if instance is None:
        raise RegistryPluginError(f"未找到指定的容器镜像源：{cleaned or '默认实例'}", 404)
    return instance


class RegistryGetAuthTokenService(Service):
    def inputs_format(self):
        return [
            self.InputItem(name="镜像源实例", key="instance", type="string", schema=StringItemSchema(description="实例 slug 或 ID，留空使用默认实例")),
        ]

    def outputs_format(self):
        return [
            self.OutputItem(name="仓库域名", key="endpoint", type="string", schema=StringItemSchema(description="公网域名")),
            self.OutputItem(name="VPC 内网域名", key="vpc_endpoint", type="string", schema=StringItemSchema(description="VPC 内网域名")),
            self.OutputItem(name="临时用户名", key="username", type="string", schema=StringItemSchema(description="登录用户名")),
            self.OutputItem(name="临时令牌", key="token", type="string", schema=StringItemSchema(description="1h 临时登录 Token")),
            self.OutputItem(name="过期时间", key="expires_at", type="string", schema=StringItemSchema(description="ISO8601 过期时间")),
        ]

    def execute(self, data: DataObject, parent_data: DataObject) -> bool:
        task, project, operator = _resolve_task_context(parent_data)
        try:
            instance = _resolve_instance(data.get_one_of_inputs("instance") or "")
            token_data = build_registry_adapter(instance).get_authorization_token()
            data.set_outputs("endpoint", token_data["endpoint"])
            data.set_outputs("vpc_endpoint", token_data.get("vpc_endpoint") or "")
            data.set_outputs("username", token_data["username"])
            data.set_outputs("token", token_data["token"])
            data.set_outputs("expires_at", token_data.get("expires_at") or "")
            record_audit_log(
                instance=instance,
                project=project,
                operator=operator,
                source=RegistryAuditLog.Sources.WORKFLOW,
                task_id=task.id if task else None,
                action="workflow.get_auth_token",
                summary=f"工作流签发镜像源 {instance.name} 登录凭据",
            )
            return True
        except RegistryPluginError as error:
            data.outputs.ex_data = error.message
            return False


class RegistryGetAuthTokenComponent(Component):
    name = "镜像中心 · 签发临时登录凭据"
    code = "registry_get_auth_token"
    category = "容器镜像"
    bound_service = RegistryGetAuthTokenService
    version = "1.0"
    description = "动态签发阿里云 ACR 1 小时短期登录用户名与 Token，替代静态明文密码。"
    icon = "icon-[ri--key-2-line]"


class RegistryVerifyImageService(Service):
    def inputs_format(self):
        return [
            self.InputItem(name="镜像源实例", key="instance", type="string", schema=StringItemSchema(description="实例 slug 或 ID")),
            self.InputItem(name="命名空间", key="namespace", type="string", schema=StringItemSchema(description="镜像命名空间")),
            self.InputItem(name="仓库名称", key="repository", type="string", schema=StringItemSchema(description="镜像仓库名")),
            self.InputItem(name="Tag", key="tag", type="string", schema=StringItemSchema(description="镜像 Tag")),
            self.InputItem(name="要求架构", key="required_platform", type="string", schema=StringItemSchema(description="可选，如 linux/amd64")),
            self.InputItem(name="高危漏洞阻断", key="fail_on_high_cve", type="boolean", schema=BooleanItemSchema(description="企业版存在高危漏洞时是否失败")),
        ]

    def outputs_format(self):
        return [
            self.OutputItem(name="完整镜像地址", key="image_uri", type="string", schema=StringItemSchema(description="镜像 URI")),
            self.OutputItem(name="Digest", key="digest", type="string", schema=StringItemSchema(description="不可变 SHA256 Digest")),
            self.OutputItem(name="体积（字节）", key="size_bytes", type="int", schema=IntItemSchema(description="压缩大小")),
            self.OutputItem(name="架构列表", key="platforms", type="string", schema=StringItemSchema(description="JSON 架构列表")),
        ]

    def execute(self, data: DataObject, parent_data: DataObject) -> bool:
        _, project, operator = _resolve_task_context(parent_data)
        try:
            instance = _resolve_instance(data.get_one_of_inputs("instance") or "")
            namespace = str(data.get_one_of_inputs("namespace") or instance.default_namespace).strip()
            repository = str(data.get_one_of_inputs("repository") or "").strip()
            tag = str(data.get_one_of_inputs("tag") or "").strip()
            if not namespace or not repository or not tag:
                raise RegistryPluginError("必须提供命名空间、仓库名称与 Tag。", 400)
            assert_namespace_allowed(operator, instance, namespace, project)
            detail = build_registry_adapter(instance).get_tag_detail(namespace, repository, tag)

            required_platform = str(data.get_one_of_inputs("required_platform") or "").strip()
            platforms = list(detail.get("platforms") or [])
            if required_platform and platforms and required_platform not in platforms:
                raise RegistryPluginError(
                    f"镜像架构校验未通过：要求 {required_platform}，实际包含 {', '.join(platforms)}。",
                    400,
                )

            fail_on_high_cve = _parse_bool(data.get_one_of_inputs("fail_on_high_cve"), False)
            scan = detail.get("scan_summary")
            if fail_on_high_cve and isinstance(scan, dict) and int(scan.get("high") or 0) > 0:
                raise RegistryPluginError(f"安全门禁拦截：镜像存在 {scan['high']} 个高危漏洞。", 400)

            data.set_outputs("image_uri", detail["image_uri"])
            data.set_outputs("digest", detail.get("digest") or "")
            data.set_outputs("size_bytes", int(detail.get("size_bytes") or 0))
            data.set_outputs("platforms", json.dumps(platforms, ensure_ascii=False))
            return True
        except RegistryPluginError as error:
            data.outputs.ex_data = error.message
            return False


class RegistryVerifyImageComponent(Component):
    name = "镜像中心 · 校验镜像与门禁"
    code = "registry_verify_image"
    category = "容器镜像"
    bound_service = RegistryVerifyImageService
    version = "1.0"
    description = "校验目标镜像存在性、架构匹配与（企业版）高危漏洞门禁，输出不可变 Digest。"
    icon = "icon-[ri--shield-check-line]"


class RegistryRetagImageService(Service):
    def inputs_format(self):
        return [
            self.InputItem(name="镜像源实例", key="instance", type="string", schema=StringItemSchema(description="实例 slug 或 ID")),
            self.InputItem(name="命名空间", key="namespace", type="string", schema=StringItemSchema(description="镜像命名空间")),
            self.InputItem(name="仓库名称", key="repository", type="string", schema=StringItemSchema(description="镜像仓库名")),
            self.InputItem(name="源 Tag", key="source_tag", type="string", schema=StringItemSchema(description="源 Tag")),
            self.InputItem(name="目标 Tag", key="target_tag", type="string", schema=StringItemSchema(description="目标新 Tag")),
        ]

    def outputs_format(self):
        return [
            self.OutputItem(name="目标镜像地址", key="target_image_uri", type="string", schema=StringItemSchema(description="新 Tag 完整地址")),
            self.OutputItem(name="Digest", key="digest", type="string", schema=StringItemSchema(description="镜像 Digest")),
        ]

    def execute(self, data: DataObject, parent_data: DataObject) -> bool:
        task, project, operator = _resolve_task_context(parent_data)
        try:
            instance = _resolve_instance(data.get_one_of_inputs("instance") or "")
            namespace = str(data.get_one_of_inputs("namespace") or instance.default_namespace).strip()
            repository = str(data.get_one_of_inputs("repository") or "").strip()
            source_tag = str(data.get_one_of_inputs("source_tag") or "").strip()
            target_tag = str(data.get_one_of_inputs("target_tag") or "").strip()
            if not namespace or not repository or not source_tag or not target_tag:
                raise RegistryPluginError("请完整填写命名空间、仓库名称、源 Tag 与目标 Tag。", 400)
            assert_namespace_allowed(operator, instance, namespace, project)
            result = build_registry_adapter(instance).retag_image(namespace, repository, source_tag, target_tag)
            data.set_outputs("target_image_uri", result["target_image_uri"])
            data.set_outputs("digest", result.get("digest") or "")
            record_audit_log(
                instance=instance,
                project=project,
                operator=operator,
                source=RegistryAuditLog.Sources.WORKFLOW,
                task_id=task.id if task else None,
                namespace=namespace,
                repository=repository,
                tag=target_tag,
                action="workflow.retag",
                summary=f"工作流零下载 Retag：{namespace}/{repository}:{source_tag} -> {target_tag}",
            )
            return True
        except RegistryPluginError as error:
            data.outputs.ex_data = error.message
            return False


class RegistryRetagImageComponent(Component):
    name = "镜像中心 · 零下载 Retag 晋升"
    code = "registry_retag_image"
    category = "容器镜像"
    bound_service = RegistryRetagImageService
    version = "1.0"
    description = "通过 OCI Manifest API 在服务端直接复制镜像打新 Tag，无需拉取重推。"
    icon = "icon-[ri--price-tag-3-line]"


class RegistryCleanupTagsService(Service):
    def inputs_format(self):
        return [
            self.InputItem(name="清理策略 ID", key="policy_id", type="int", schema=IntItemSchema(description="已配置的保留清理策略 ID")),
            self.InputItem(name="仅 Dry-Run 预演", key="dry_run", type="boolean", schema=BooleanItemSchema(description="默认 true 仅预演不删除")),
        ]

    def outputs_format(self):
        return [
            self.OutputItem(name="执行摘要", key="summary", type="string", schema=StringItemSchema(description="清理结果摘要")),
            self.OutputItem(name="处理数量", key="candidate_count", type="int", schema=IntItemSchema(description="命中过期 Tag 数量")),
        ]

    def execute(self, data: DataObject, parent_data: DataObject) -> bool:
        task, _, operator = _resolve_task_context(parent_data)
        try:
            policy_id = int(data.get_one_of_inputs("policy_id"))
            dry_run = _parse_bool(data.get_one_of_inputs("dry_run"), True)
            policy = RegistryRetentionPolicy.objects.select_related("instance").filter(id=policy_id).first()
            if policy is None:
                raise RegistryPluginError(f"未找到指定的镜像清理策略：{policy_id}", 404)
            result = execute_retention_policy(
                policy,
                dry_run=dry_run,
                operator=operator,
                source=RegistryAuditLog.Sources.WORKFLOW,
                task_id=task.id if task else None,
            )
            data.set_outputs("summary", result["summary"])
            data.set_outputs("candidate_count", len(result["candidates"]))
            return True
        except (TypeError, ValueError):
            data.outputs.ex_data = "清理策略 ID 必须是有效整数。"
            return False
        except RegistryPluginError as error:
            data.outputs.ex_data = error.message
            return False


class RegistryCleanupTagsComponent(Component):
    name = "镜像中心 · 安全清理过期 Tag"
    code = "registry_cleanup_tags"
    category = "容器镜像"
    bound_service = RegistryCleanupTagsService
    version = "1.0"
    description = "按保留策略清理过期镜像 Tag，自动保护匹配正则与 K8s 线上在用镜像。"
    icon = "icon-[ri--delete-bin-6-line]"


class RegistrySyncK8sSecretService(Service):
    def inputs_format(self):
        return [
            self.InputItem(name="镜像源实例", key="instance", type="string", schema=StringItemSchema(description="实例 slug 或 ID")),
            self.InputItem(name="目标 K8s 集群", key="cluster", type="string", schema=StringItemSchema(description="K8s 集群 slug 或 ID")),
            self.InputItem(name="目标 K8s 命名空间", key="namespace", type="string", schema=StringItemSchema(description="K8s Namespace")),
            self.InputItem(name="Secret 名称", key="secret_name", type="string", schema=StringItemSchema(description="例如 aliyun")),
            self.InputItem(name="使用 VPC 地址", key="use_vpc", type="boolean", schema=BooleanItemSchema(description="是否使用 VPC 内网地址")),
        ]

    def outputs_format(self):
        return [
            self.OutputItem(name="操作类型", key="operation", type="string", schema=StringItemSchema(description="created / updated")),
        ]

    def execute(self, data: DataObject, parent_data: DataObject) -> bool:
        task, project, operator = _resolve_task_context(parent_data)
        try:
            instance = _resolve_instance(data.get_one_of_inputs("instance") or "")
            cluster_ref = str(data.get_one_of_inputs("cluster") or "").strip()
            namespace = str(data.get_one_of_inputs("namespace") or "default").strip()
            secret_name = str(data.get_one_of_inputs("secret_name") or "aliyun").strip()
            use_vpc = _parse_bool(data.get_one_of_inputs("use_vpc"), False)
            if not cluster_ref:
                raise RegistryPluginError("必须指定目标 Kubernetes 集群。", 400)
            result = sync_k8s_image_pull_secret(
                instance,
                cluster_ref=cluster_ref,
                namespace=namespace,
                secret_name=secret_name,
                use_vpc=use_vpc,
            )
            data.set_outputs("operation", result["operation"])
            record_audit_log(
                instance=instance,
                project=project,
                operator=operator,
                source=RegistryAuditLog.Sources.WORKFLOW,
                task_id=task.id if task else None,
                namespace=namespace,
                action="workflow.sync_k8s_secret",
                summary=f"工作流同步 PullSecret {secret_name} 至集群 {result['cluster']}/{namespace}",
            )
            return True
        except RegistryPluginError as error:
            data.outputs.ex_data = error.message
            return False


class RegistrySyncK8sSecretComponent(Component):
    name = "镜像中心 · 同步 K8s PullSecret"
    code = "registry_sync_k8s_secret"
    category = "容器镜像"
    bound_service = RegistrySyncK8sSecretService
    version = "1.0"
    description = "将镜像源拉取凭据同步或轮转为指定 Kubernetes 命名空间下的 dockerconfigjson Secret。"
    icon = "icon-[ri--link-m]"
