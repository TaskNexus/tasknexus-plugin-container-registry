from __future__ import annotations

import fnmatch
import hmac
import re

from django.utils import timezone as django_timezone
from rest_framework import status
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.settings import api_settings
from rest_framework.views import APIView

from config.pagination import StandardResultsSetPagination
from plugin_system.crypto import decrypt_secret
from plugin_system.sdk.tasks import create_and_start_task

from .adapters import build_registry_adapter
from .authentication import OptionalPersonalAccessTokenAuthentication
from .exceptions import RegistryPluginError
from .k8s_bridge import (
    find_k8s_workloads_using_image,
    is_k8s_plugin_available,
    list_k8s_clusters,
    sync_k8s_image_pull_secret,
)
from .models import (
    RegistryAuditLog,
    RegistryInstance,
    RegistryProjectNamespaceBinding,
    RegistryRetentionPolicy,
    RegistryWebhookRule,
)
from .permissions import (
    assert_namespace_allowed,
    filter_allowed_namespaces,
    is_platform_owner,
    record_audit_log,
    require_registry_permission,
    resolve_project,
)
from .retention import execute_retention_policy
from .serializers import (
    RegistryAuditLogSerializer,
    RegistryInstanceSerializer,
    RegistryProjectNamespaceBindingSerializer,
    RegistryRetentionPolicySerializer,
    RegistryWebhookRuleSerializer,
)


def _error_response(error: RegistryPluginError) -> Response:
    return Response({"detail": error.message}, status=error.status_code)


class RegistryAPIView(APIView):
    authentication_classes = [
        OptionalPersonalAccessTokenAuthentication,
        *api_settings.DEFAULT_AUTHENTICATION_CLASSES,
    ]
    permission_classes = [IsAuthenticated]


def _get_instance(instance_id: int) -> RegistryInstance:
    instance = RegistryInstance.objects.filter(id=instance_id).first()
    if instance is None:
        raise RegistryPluginError("指定的容器镜像源实例不存在。", 404)
    return instance


def _resolve_request_project(request):
    project_id = request.query_params.get("project_id")
    if project_id in (None, "") and isinstance(request.data, dict):
        project_id = request.data.get("project_id")
    return resolve_project(project_id)


def _resolve_namespace(request, instance: RegistryInstance, project) -> str:
    namespace = str(request.query_params.get("namespace") or "").strip()
    if not namespace and isinstance(request.data, dict):
        namespace = str(request.data.get("namespace") or "").strip()
    if not namespace and project is not None:
        binding = RegistryProjectNamespaceBinding.objects.filter(project=project, instance=instance).first()
        if binding and binding.default_namespace:
            namespace = binding.default_namespace
        elif binding and binding.allowed_namespaces:
            first_pattern = str(binding.allowed_namespaces[0]).strip()
            if "*" not in first_pattern:
                namespace = first_pattern
    if not namespace:
        namespace = instance.default_namespace or ""
    return namespace


class RegistryInstanceListCreateView(RegistryAPIView):
    def get(self, request):
        try:
            project = _resolve_request_project(request)
            require_registry_permission(request.user, "container_registry.view", project)
            queryset = RegistryInstance.objects.all()
            if project is not None and not is_platform_owner(request.user):
                instance_ids = list(
                    RegistryProjectNamespaceBinding.objects.filter(project=project).values_list("instance_id", flat=True)
                )
                queryset = queryset.filter(id__in=instance_ids, enabled=True)
            return Response(RegistryInstanceSerializer(queryset, many=True).data)
        except RegistryPluginError as error:
            return _error_response(error)

    def post(self, request):
        require_registry_permission(request.user, "container_registry.manage")
        serializer = RegistryInstanceSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        instance = serializer.save()
        record_audit_log(
            instance=instance,
            operator=request.user,
            action="instance.create",
            summary=f"接入容器镜像源 {instance.name}（{instance.provider}）",
        )
        return Response(RegistryInstanceSerializer(instance).data, status=status.HTTP_201_CREATED)


class RegistryInstanceDetailView(RegistryAPIView):
    def get(self, request, instance_id: int):
        require_registry_permission(request.user, "container_registry.view")
        try:
            instance = _get_instance(instance_id)
        except RegistryPluginError as error:
            return _error_response(error)
        return Response(RegistryInstanceSerializer(instance).data)

    def patch(self, request, instance_id: int):
        require_registry_permission(request.user, "container_registry.manage")
        try:
            instance = _get_instance(instance_id)
        except RegistryPluginError as error:
            return _error_response(error)
        serializer = RegistryInstanceSerializer(instance, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        instance = serializer.save()
        record_audit_log(
            instance=instance,
            operator=request.user,
            action="instance.update",
            summary=f"更新镜像源配置 {instance.name}",
        )
        return Response(RegistryInstanceSerializer(instance).data)

    def delete(self, request, instance_id: int):
        require_registry_permission(request.user, "container_registry.manage")
        try:
            instance = _get_instance(instance_id)
        except RegistryPluginError as error:
            return _error_response(error)
        slug = instance.slug
        name = instance.name
        instance.delete()
        record_audit_log(
            instance=None,
            operator=request.user,
            action="instance.delete",
            summary=f"移除容器镜像源 {name}（{slug}）",
        )
        return Response(status=status.HTTP_204_NO_CONTENT)


class RegistryInstanceTestView(RegistryAPIView):
    def post(self, request, instance_id: int):
        require_registry_permission(request.user, "container_registry.view")
        try:
            instance = _get_instance(instance_id)
            adapter = build_registry_adapter(instance)
            result = adapter.test_connection()
            instance.last_latency_ms = result.get("latency_ms")
            instance.last_checked_at = django_timezone.now()
            instance.last_status_message = str(result.get("message") or "连接成功")[:255]
            instance.save(update_fields=["last_latency_ms", "last_checked_at", "last_status_message", "updated_at"])
            return Response(result)
        except RegistryPluginError as error:
            return _error_response(error)


class RegistryAuthTokenView(RegistryAPIView):
    def post(self, request, instance_id: int):
        try:
            project = _resolve_request_project(request)
            require_registry_permission(request.user, "container_registry.pull_token", project)
            instance = _get_instance(instance_id)
            adapter = build_registry_adapter(instance)
            token_data = adapter.get_authorization_token()
            record_audit_log(
                instance=instance,
                project=project,
                operator=request.user,
                action="auth.issue_token",
                summary=f"签发镜像源 {instance.name} {'临时' if token_data.get('temporary') else '登录'}凭据",
            )
            return Response(token_data)
        except RegistryPluginError as error:
            return _error_response(error)


class RegistryNamespacesView(RegistryAPIView):
    def get(self, request, instance_id: int):
        try:
            project = _resolve_request_project(request)
            require_registry_permission(request.user, "container_registry.view", project)
            instance = _get_instance(instance_id)
            adapter = build_registry_adapter(instance)
            namespaces = adapter.list_namespaces()
            allowed = filter_allowed_namespaces(request.user, instance, namespaces, project)
            default_ns = _resolve_namespace(request, instance, project)
            if not default_ns and allowed:
                default_ns = allowed[0]
            return Response({"namespaces": allowed, "default_namespace": default_ns})
        except RegistryPluginError as error:
            return _error_response(error)


class RegistryRepositoriesView(RegistryAPIView):
    def get(self, request, instance_id: int):
        try:
            project = _resolve_request_project(request)
            require_registry_permission(request.user, "container_registry.view", project)
            instance = _get_instance(instance_id)
            namespace = _resolve_namespace(request, instance, project)
            assert_namespace_allowed(request.user, instance, namespace, project)
            search = str(request.query_params.get("search") or "")
            adapter = build_registry_adapter(instance)
            items = adapter.list_repositories(namespace, search=search)
            return Response({"namespace": namespace, "items": items})
        except RegistryPluginError as error:
            return _error_response(error)


class RegistryTagsView(RegistryAPIView):
    def get(self, request, instance_id: int, namespace: str, repository: str):
        try:
            project = _resolve_request_project(request)
            require_registry_permission(request.user, "container_registry.view", project)
            instance = _get_instance(instance_id)
            assert_namespace_allowed(request.user, instance, namespace, project)
            adapter = build_registry_adapter(instance)
            tags = adapter.list_tags(namespace, repository)
            include_k8s = str(request.query_params.get("include_k8s") or "true").lower() not in ("0", "false", "no")
            k8s_available = is_k8s_plugin_available()
            k8s_refs_by_tag: dict[str, list[dict]] = {}
            if include_k8s and k8s_available:
                all_refs = find_k8s_workloads_using_image(f"/{namespace}/{repository}:")
                for ref in all_refs:
                    for image_str in ref.get("images") or []:
                        if f"/{namespace}/{repository}:" in image_str:
                            matched_tag = image_str.rsplit(":", 1)[-1].split("@", 1)[0]
                            k8s_refs_by_tag.setdefault(matched_tag, []).append(ref)
            for item in tags:
                refs = k8s_refs_by_tag.get(item["tag"], [])
                item["k8s_references"] = refs
                item["locked_by_k8s"] = len(refs) > 0
            return Response(
                {
                    "namespace": namespace,
                    "repository": repository,
                    "k8s_available": k8s_available,
                    "items": tags,
                }
            )
        except RegistryPluginError as error:
            return _error_response(error)


class RegistryTagDetailView(RegistryAPIView):
    def get(self, request, instance_id: int, namespace: str, repository: str, tag: str):
        try:
            project = _resolve_request_project(request)
            require_registry_permission(request.user, "container_registry.view", project)
            instance = _get_instance(instance_id)
            assert_namespace_allowed(request.user, instance, namespace, project)
            adapter = build_registry_adapter(instance)
            detail = adapter.get_tag_detail(namespace, repository, tag)
            k8s_refs = find_k8s_workloads_using_image(f"/{namespace}/{repository}:{tag}")
            detail["k8s_references"] = k8s_refs
            detail["locked_by_k8s"] = len(k8s_refs) > 0
            return Response(detail)
        except RegistryPluginError as error:
            return _error_response(error)

    def delete(self, request, instance_id: int, namespace: str, repository: str, tag: str):
        try:
            project = _resolve_request_project(request)
            require_registry_permission(request.user, "container_registry.delete", project)
            instance = _get_instance(instance_id)
            assert_namespace_allowed(request.user, instance, namespace, project)
            force = str(request.query_params.get("force") or "").lower() in ("1", "true", "yes")
            if not force:
                active_refs = find_k8s_workloads_using_image(f"/{namespace}/{repository}:{tag}")
                if active_refs:
                    labels = ", ".join(f"{ref['cluster_slug']}/{ref['namespace']}/{ref['name']}" for ref in active_refs[:5])
                    raise RegistryPluginError(
                        f"防误删保护：镜像 {namespace}/{repository}:{tag} 正在被 Kubernetes 工作负载使用（{labels}），禁止直接删除。",
                        409,
                    )
            adapter = build_registry_adapter(instance)
            adapter.delete_tag(namespace, repository, tag)
            record_audit_log(
                instance=instance,
                project=project,
                operator=request.user,
                namespace=namespace,
                repository=repository,
                tag=tag,
                action="tag.delete",
                summary=f"删除镜像 Tag {namespace}/{repository}:{tag}",
            )
            return Response(status=status.HTTP_204_NO_CONTENT)
        except RegistryPluginError as error:
            return _error_response(error)


class RegistryTagRetagView(RegistryAPIView):
    def post(self, request, instance_id: int, namespace: str, repository: str, tag: str):
        try:
            project = _resolve_request_project(request)
            require_registry_permission(request.user, "container_registry.operate", project)
            instance = _get_instance(instance_id)
            assert_namespace_allowed(request.user, instance, namespace, project)
            target_tag = str(request.data.get("target_tag") or "").strip()
            if not target_tag:
                raise RegistryPluginError("请填写目标 Tag 名称。", 400)
            adapter = build_registry_adapter(instance)
            result = adapter.retag_image(namespace, repository, tag, target_tag)
            record_audit_log(
                instance=instance,
                project=project,
                operator=request.user,
                namespace=namespace,
                repository=repository,
                tag=target_tag,
                action="tag.retag",
                summary=f"零下载 Retag：{namespace}/{repository}:{tag} -> {target_tag}",
            )
            return Response(result, status=status.HTTP_201_CREATED)
        except RegistryPluginError as error:
            return _error_response(error)


class RegistryK8sIntegrationView(RegistryAPIView):
    def get(self, request):
        require_registry_permission(request.user, "container_registry.view")
        return Response(
            {
                "k8s_available": is_k8s_plugin_available(),
                "clusters": list_k8s_clusters(),
            }
        )


class RegistrySyncK8sPullSecretView(RegistryAPIView):
    def post(self, request, instance_id: int):
        try:
            project = _resolve_request_project(request)
            require_registry_permission(request.user, "container_registry.operate", project)
            instance = _get_instance(instance_id)
            cluster_ref = request.data.get("cluster")
            namespace = str(request.data.get("namespace") or "default").strip()
            secret_name = str(request.data.get("secret_name") or "aliyun").strip()
            use_vpc = bool(request.data.get("use_vpc", False))
            if not cluster_ref:
                raise RegistryPluginError("请选择目标 Kubernetes 集群。", 400)
            result = sync_k8s_image_pull_secret(
                instance,
                cluster_ref=cluster_ref,
                namespace=namespace,
                secret_name=secret_name,
                use_vpc=use_vpc,
            )
            record_audit_log(
                instance=instance,
                project=project,
                operator=request.user,
                namespace=namespace,
                action="k8s.sync_pull_secret",
                summary=f"同步镜像拉取密钥 {secret_name} 至 K8s 集群 {result['cluster']} / {namespace}",
            )
            return Response(result)
        except RegistryPluginError as error:
            return _error_response(error)


class RegistryBindingListCreateView(RegistryAPIView):
    def get(self, request):
        try:
            project = _resolve_request_project(request)
            require_registry_permission(request.user, "container_registry.view", project)
            queryset = RegistryProjectNamespaceBinding.objects.select_related("project", "instance")
            if project is not None:
                queryset = queryset.filter(project=project)
            return Response(RegistryProjectNamespaceBindingSerializer(queryset, many=True).data)
        except RegistryPluginError as error:
            return _error_response(error)

    def post(self, request):
        require_registry_permission(request.user, "container_registry.manage")
        serializer = RegistryProjectNamespaceBindingSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        binding = serializer.save()
        record_audit_log(
            instance=binding.instance,
            project=binding.project,
            operator=request.user,
            action="binding.create",
            summary=f"授权项目 {binding.project.name} 访问命名空间 {', '.join(binding.allowed_namespaces)}",
        )
        return Response(RegistryProjectNamespaceBindingSerializer(binding).data, status=status.HTTP_201_CREATED)


class RegistryBindingDetailView(RegistryAPIView):
    def delete(self, request, binding_id: int):
        require_registry_permission(request.user, "container_registry.manage")
        binding = RegistryProjectNamespaceBinding.objects.filter(id=binding_id).first()
        if binding is None:
            return Response({"detail": "项目命名空间授权记录不存在。"}, status=status.HTTP_404_NOT_FOUND)
        binding.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


class RegistryRetentionPolicyListCreateView(RegistryAPIView):
    def get(self, request):
        require_registry_permission(request.user, "container_registry.view")
        queryset = RegistryRetentionPolicy.objects.select_related("instance")
        instance_id = request.query_params.get("instance_id")
        if instance_id:
            queryset = queryset.filter(instance_id=int(instance_id))
        return Response(RegistryRetentionPolicySerializer(queryset, many=True).data)

    def post(self, request):
        require_registry_permission(request.user, "container_registry.manage")
        serializer = RegistryRetentionPolicySerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        policy = serializer.save()
        return Response(RegistryRetentionPolicySerializer(policy).data, status=status.HTTP_201_CREATED)


class RegistryRetentionPolicyDetailView(RegistryAPIView):
    def patch(self, request, policy_id: int):
        require_registry_permission(request.user, "container_registry.manage")
        policy = RegistryRetentionPolicy.objects.filter(id=policy_id).first()
        if policy is None:
            return Response({"detail": "镜像清理策略不存在。"}, status=status.HTTP_404_NOT_FOUND)
        serializer = RegistryRetentionPolicySerializer(policy, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        policy = serializer.save()
        return Response(RegistryRetentionPolicySerializer(policy).data)

    def delete(self, request, policy_id: int):
        require_registry_permission(request.user, "container_registry.manage")
        RegistryRetentionPolicy.objects.filter(id=policy_id).delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


class RegistryRetentionPolicyRunView(RegistryAPIView):
    def post(self, request, policy_id: int):
        policy = RegistryRetentionPolicy.objects.select_related("instance").filter(id=policy_id).first()
        if policy is None:
            return Response({"detail": "镜像清理策略不存在。"}, status=status.HTTP_404_NOT_FOUND)
        dry_run = bool(request.data.get("dry_run", True))
        require_registry_permission(
            request.user,
            "container_registry.view" if dry_run else "container_registry.delete",
        )
        try:
            result = execute_retention_policy(policy, dry_run=dry_run, operator=request.user)
            return Response(result)
        except RegistryPluginError as error:
            return _error_response(error)


class RegistryWebhookRuleListCreateView(RegistryAPIView):
    def get(self, request):
        require_registry_permission(request.user, "container_registry.view")
        queryset = RegistryWebhookRule.objects.select_related("instance", "project", "workflow")
        return Response(RegistryWebhookRuleSerializer(queryset, many=True).data)

    def post(self, request):
        require_registry_permission(request.user, "container_registry.manage")
        serializer = RegistryWebhookRuleSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        rule = serializer.save()
        return Response(RegistryWebhookRuleSerializer(rule).data, status=status.HTTP_201_CREATED)


class RegistryWebhookRuleDetailView(RegistryAPIView):
    def patch(self, request, rule_id: int):
        require_registry_permission(request.user, "container_registry.manage")
        rule = RegistryWebhookRule.objects.filter(id=rule_id).first()
        if rule is None:
            return Response({"detail": "Push Webhook 规则不存在。"}, status=status.HTTP_404_NOT_FOUND)
        serializer = RegistryWebhookRuleSerializer(rule, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        rule = serializer.save()
        return Response(RegistryWebhookRuleSerializer(rule).data)

    def delete(self, request, rule_id: int):
        require_registry_permission(request.user, "container_registry.manage")
        RegistryWebhookRule.objects.filter(id=rule_id).delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


class RegistryWebhookReceiveView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request, slug: str):
        rule = RegistryWebhookRule.objects.select_related("instance", "project", "workflow").filter(
            slug=slug,
            enabled=True,
        ).first()
        if rule is None:
            return Response({"detail": "Webhook 规则不存在或已停用。"}, status=status.HTTP_404_NOT_FOUND)

        expected_secret = decrypt_secret(rule.encrypted_secret) if rule.encrypted_secret else ""
        provided_secret = (
            str(request.headers.get("X-Webhook-Token") or "")
            or str(request.headers.get("X-Registry-Token") or "")
            or str(request.query_params.get("token") or "")
        ).strip()
        if expected_secret and not hmac.compare_digest(provided_secret, expected_secret):
            return Response({"detail": "Webhook 校验令牌无效。"}, status=status.HTTP_403_FORBIDDEN)

        payload = request.data if isinstance(request.data, dict) else {}
        push_data = payload.get("push_data") if isinstance(payload.get("push_data"), dict) else {}
        repo_data = payload.get("repository") if isinstance(payload.get("repository"), dict) else {}

        tag = str(push_data.get("tag") or payload.get("tag") or "").strip()
        digest = str(push_data.get("digest") or payload.get("digest") or "").strip()
        namespace = str(repo_data.get("namespace") or rule.namespace or "").strip()
        repo_name = str(repo_data.get("name") or payload.get("repository_name") or "").strip()
        if not repo_name and repo_data.get("repo_full_name"):
            full_name = str(repo_data["repo_full_name"])
            if "/" in full_name:
                namespace, repo_name = full_name.split("/", 1)
            else:
                repo_name = full_name

        if rule.namespace and namespace and rule.namespace != namespace:
            return Response({"status": "ignored", "reason": "命名空间不匹配"})
        if rule.repository_pattern and rule.repository_pattern != "*" and not fnmatch.fnmatchcase(repo_name, rule.repository_pattern):
            return Response({"status": "ignored", "reason": "仓库名不匹配"})
        if rule.tag_pattern and not re.search(rule.tag_pattern, tag):
            return Response({"status": "ignored", "reason": "Tag 正则不匹配"})

        adapter = build_registry_adapter(rule.instance)
        image_ref = adapter.build_image_uri(namespace, repo_name, tag)
        event_vars = {
            "image_ref": image_ref,
            "namespace": namespace,
            "repository": repo_name,
            "tag": tag,
            "digest": digest,
        }
        workflow_params = {}
        mapping = dict(rule.param_mapping or {})
        if mapping:
            for source_key, target_param in mapping.items():
                if source_key in event_vars and target_param:
                    workflow_params[str(target_param)] = event_vars[source_key]
        else:
            workflow_params = event_vars

        task, started, error_text = create_and_start_task(
            workflow=rule.workflow,
            user=rule.workflow.created_by,
            name=f"[镜像推送] {repo_name}:{tag}",
            params=workflow_params,
            execution_metadata={"registry_webhook_rule": rule.slug, "image_ref": image_ref},
        )
        rule.last_triggered_at = django_timezone.now()
        rule.last_trigger_status = f"已触发任务 #{task.id}" if started else f"触发失败：{error_text}"
        rule.save(update_fields=["last_triggered_at", "last_trigger_status", "updated_at"])

        record_audit_log(
            instance=rule.instance,
            project=rule.project,
            operator=rule.workflow.created_by,
            source=RegistryAuditLog.Sources.WEBHOOK,
            task_id=task.id,
            namespace=namespace,
            repository=repo_name,
            tag=tag,
            action="webhook.trigger_workflow",
            summary=f"Push Webhook 触发工作流 {rule.workflow.name}（任务 #{task.id}）",
            succeeded=started,
            error_message=error_text or "",
        )
        return Response(
            {
                "status": "triggered" if started else "failed",
                "task_id": task.id,
                "image_ref": image_ref,
                "error": error_text,
            },
            status=status.HTTP_201_CREATED if started else status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


class RegistryAuditLogListView(RegistryAPIView):
    def get(self, request):
        try:
            project = _resolve_request_project(request)
            require_registry_permission(request.user, "container_registry.view", project)
            queryset = RegistryAuditLog.objects.select_related("operator", "project", "instance")
            if project is not None:
                queryset = queryset.filter(project=project)
            instance_id = request.query_params.get("instance_id")
            if instance_id:
                queryset = queryset.filter(instance_id=int(instance_id))
            paginator = StandardResultsSetPagination()
            page = paginator.paginate_queryset(queryset, request)
            return paginator.get_paginated_response(RegistryAuditLogSerializer(page, many=True).data)
        except RegistryPluginError as error:
            return _error_response(error)
