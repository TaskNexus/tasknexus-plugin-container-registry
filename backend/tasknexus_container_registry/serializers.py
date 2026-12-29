from __future__ import annotations

import secrets

from rest_framework import serializers

from plugin_system.crypto import encrypt_secret
from plugin_system.sdk.avatars import UserAvatarUrlField
from users.display import get_user_display_name

from .models import (
    RegistryAuditLog,
    RegistryInstance,
    RegistryProjectNamespaceBinding,
    RegistryRetentionPolicy,
    RegistryWebhookRule,
)


class RegistryInstanceSerializer(serializers.ModelSerializer):
    access_key_id = serializers.CharField(write_only=True, required=False, allow_blank=True)
    access_key_secret = serializers.CharField(write_only=True, required=False, allow_blank=True)
    registry_password = serializers.CharField(write_only=True, required=False, allow_blank=True)
    has_access_key = serializers.SerializerMethodField()
    has_registry_password = serializers.SerializerMethodField()
    project_binding_count = serializers.SerializerMethodField()

    class Meta:
        model = RegistryInstance
        fields = [
            "id",
            "name",
            "slug",
            "provider",
            "region_id",
            "instance_id",
            "endpoint",
            "vpc_endpoint",
            "default_namespace",
            "access_key_id",
            "access_key_secret",
            "registry_username",
            "registry_password",
            "has_access_key",
            "has_registry_password",
            "verify_ssl",
            "is_default",
            "enabled",
            "description",
            "last_latency_ms",
            "last_checked_at",
            "last_status_message",
            "project_binding_count",
            "created_at",
            "updated_at",
        ]
        read_only_fields = [
            "id",
            "has_access_key",
            "has_registry_password",
            "last_latency_ms",
            "last_checked_at",
            "last_status_message",
            "project_binding_count",
            "created_at",
            "updated_at",
        ]

    def get_has_access_key(self, instance: RegistryInstance) -> bool:
        return bool(instance.encrypted_access_key_id and instance.encrypted_access_key_secret)

    def get_has_registry_password(self, instance: RegistryInstance) -> bool:
        return bool(instance.encrypted_registry_password)

    def get_project_binding_count(self, instance: RegistryInstance) -> int:
        return instance.project_bindings.count()

    def validate(self, attrs: dict) -> dict:
        provider = attrs.get("provider", self.instance.provider if self.instance else RegistryInstance.Providers.ALIYUN_PERSONAL)
        instance_id = attrs.get("instance_id", self.instance.instance_id if self.instance else "")
        if provider == RegistryInstance.Providers.ALIYUN_ENTERPRISE and not str(instance_id or "").strip():
            raise serializers.ValidationError({"instance_id": "阿里云 ACR 企业版必须填写实例 ID（InstanceId）。"})
        return attrs

    def create(self, validated_data: dict) -> RegistryInstance:
        access_key_id = validated_data.pop("access_key_id", "")
        access_key_secret = validated_data.pop("access_key_secret", "")
        registry_password = validated_data.pop("registry_password", "")
        if access_key_id:
            validated_data["encrypted_access_key_id"] = encrypt_secret(access_key_id)
        if access_key_secret:
            validated_data["encrypted_access_key_secret"] = encrypt_secret(access_key_secret)
        if registry_password:
            validated_data["encrypted_registry_password"] = encrypt_secret(registry_password)
        if validated_data.get("is_default"):
            RegistryInstance.objects.filter(is_default=True).update(is_default=False)
        return RegistryInstance.objects.create(**validated_data)

    def update(self, instance: RegistryInstance, validated_data: dict) -> RegistryInstance:
        access_key_id = validated_data.pop("access_key_id", None)
        access_key_secret = validated_data.pop("access_key_secret", None)
        registry_password = validated_data.pop("registry_password", None)
        if access_key_id:
            instance.encrypted_access_key_id = encrypt_secret(access_key_id)
        if access_key_secret:
            instance.encrypted_access_key_secret = encrypt_secret(access_key_secret)
        if registry_password:
            instance.encrypted_registry_password = encrypt_secret(registry_password)
        if validated_data.get("is_default"):
            RegistryInstance.objects.exclude(id=instance.id).filter(is_default=True).update(is_default=False)
        for field_name, field_value in validated_data.items():
            setattr(instance, field_name, field_value)
        instance.save()
        return instance


class RegistryProjectNamespaceBindingSerializer(serializers.ModelSerializer):
    project_name = serializers.CharField(source="project.name", read_only=True)
    instance_name = serializers.CharField(source="instance.name", read_only=True)
    instance_slug = serializers.CharField(source="instance.slug", read_only=True)
    instance_provider = serializers.CharField(source="instance.provider", read_only=True)

    class Meta:
        model = RegistryProjectNamespaceBinding
        fields = [
            "id",
            "project",
            "project_name",
            "instance",
            "instance_name",
            "instance_slug",
            "instance_provider",
            "allowed_namespaces",
            "default_namespace",
            "created_at",
            "updated_at",
        ]
        read_only_fields = [
            "id",
            "project_name",
            "instance_name",
            "instance_slug",
            "instance_provider",
            "created_at",
            "updated_at",
        ]

    def validate_allowed_namespaces(self, value: object) -> list[str]:
        if not isinstance(value, list):
            raise serializers.ValidationError("允许的命名空间列表必须是数组。")
        cleaned = [str(item).strip() for item in value if str(item).strip()]
        if not cleaned:
            raise serializers.ValidationError("请至少授权一个命名空间或匹配前缀。")
        return list(dict.fromkeys(cleaned))


class RegistryRetentionPolicySerializer(serializers.ModelSerializer):
    instance_name = serializers.CharField(source="instance.name", read_only=True)
    instance_slug = serializers.CharField(source="instance.slug", read_only=True)

    class Meta:
        model = RegistryRetentionPolicy
        fields = [
            "id",
            "name",
            "instance",
            "instance_name",
            "instance_slug",
            "namespace",
            "repository_pattern",
            "keep_last_count",
            "keep_days",
            "protected_tag_patterns",
            "skip_k8s_active",
            "enabled",
            "last_run_at",
            "last_run_summary",
            "created_at",
            "updated_at",
        ]
        read_only_fields = [
            "id",
            "instance_name",
            "instance_slug",
            "last_run_at",
            "last_run_summary",
            "created_at",
            "updated_at",
        ]

    def validate_protected_tag_patterns(self, value: object) -> list[str]:
        if value in (None, ""):
            return []
        if not isinstance(value, list):
            raise serializers.ValidationError("受保护 Tag 正则列表必须是数组。")
        return [str(item).strip() for item in value if str(item).strip()]


class RegistryWebhookRuleSerializer(serializers.ModelSerializer):
    secret = serializers.CharField(write_only=True, required=False, allow_blank=True)
    has_secret = serializers.SerializerMethodField()
    webhook_path = serializers.SerializerMethodField()
    instance_name = serializers.CharField(source="instance.name", read_only=True)
    project_name = serializers.CharField(source="project.name", read_only=True)
    workflow_name = serializers.CharField(source="workflow.name", read_only=True)

    class Meta:
        model = RegistryWebhookRule
        fields = [
            "id",
            "name",
            "slug",
            "instance",
            "instance_name",
            "project",
            "project_name",
            "workflow",
            "workflow_name",
            "namespace",
            "repository_pattern",
            "tag_pattern",
            "secret",
            "has_secret",
            "webhook_path",
            "param_mapping",
            "enabled",
            "last_triggered_at",
            "last_trigger_status",
            "created_at",
            "updated_at",
        ]
        read_only_fields = [
            "id",
            "has_secret",
            "webhook_path",
            "instance_name",
            "project_name",
            "workflow_name",
            "last_triggered_at",
            "last_trigger_status",
            "created_at",
            "updated_at",
        ]

    def get_has_secret(self, instance: RegistryWebhookRule) -> bool:
        return bool(instance.encrypted_secret)

    def get_webhook_path(self, instance: RegistryWebhookRule) -> str:
        return f"/api/container-registry/webhooks/{instance.slug}/"

    def create(self, validated_data: dict) -> RegistryWebhookRule:
        raw_secret = validated_data.pop("secret", "").strip() or secrets.token_urlsafe(24)
        validated_data["encrypted_secret"] = encrypt_secret(raw_secret)
        return RegistryWebhookRule.objects.create(**validated_data)

    def update(self, instance: RegistryWebhookRule, validated_data: dict) -> RegistryWebhookRule:
        raw_secret = validated_data.pop("secret", None)
        if raw_secret:
            instance.encrypted_secret = encrypt_secret(raw_secret)
        for field_name, field_value in validated_data.items():
            setattr(instance, field_name, field_value)
        instance.save()
        return instance


class RegistryAuditLogSerializer(serializers.ModelSerializer):
    operator_name = serializers.SerializerMethodField()
    operator_avatar_url = UserAvatarUrlField(source="operator")
    project_name = serializers.SerializerMethodField()

    class Meta:
        model = RegistryAuditLog
        fields = [
            "id",
            "instance",
            "instance_slug",
            "project",
            "project_name",
            "operator",
            "operator_name",
            "operator_avatar_url",
            "source",
            "task_id",
            "namespace",
            "repository",
            "tag",
            "action",
            "summary",
            "succeeded",
            "error_message",
            "created_at",
        ]

    def get_operator_name(self, instance: RegistryAuditLog) -> str:
        if instance.operator is None:
            return "系统"
        return get_user_display_name(instance.operator)

    def get_project_name(self, instance: RegistryAuditLog) -> str:
        return instance.project.name if instance.project else ""
