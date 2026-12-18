from django.db import models

from projects.models import Project
from users.models import User
from workflows.models import WorkflowDefinition


class RegistryInstance(models.Model):
    class Providers(models.TextChoices):
        ALIYUN_PERSONAL = "aliyun_acr_personal", "阿里云 ACR · 个人版"
        ALIYUN_ENTERPRISE = "aliyun_acr_enterprise", "阿里云 ACR · 企业版 (EE)"
        OCI_V2 = "oci_v2", "标准 OCI Registry V2"

    name = models.CharField(max_length=128)
    slug = models.SlugField(max_length=64, unique=True)
    provider = models.CharField(
        max_length=32,
        choices=Providers.choices,
        default=Providers.ALIYUN_PERSONAL,
    )
    region_id = models.CharField(max_length=64, blank=True, default="cn-hangzhou")
    instance_id = models.CharField(max_length=128, blank=True, default="")
    endpoint = models.CharField(max_length=512)
    vpc_endpoint = models.CharField(max_length=512, blank=True, default="")
    default_namespace = models.CharField(max_length=128, blank=True, default="")
    encrypted_access_key_id = models.TextField(blank=True, default="")
    encrypted_access_key_secret = models.TextField(blank=True, default="")
    registry_username = models.CharField(max_length=255, blank=True, default="")
    encrypted_registry_password = models.TextField(blank=True, default="")
    verify_ssl = models.BooleanField(default=True)
    is_default = models.BooleanField(default=False)
    enabled = models.BooleanField(default=True)
    description = models.TextField(blank=True, default="")
    last_latency_ms = models.PositiveIntegerField(null=True, blank=True)
    last_checked_at = models.DateTimeField(null=True, blank=True)
    last_status_message = models.CharField(max_length=255, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-is_default", "name", "id"]

    def __str__(self) -> str:
        return f"RegistryInstance<{self.slug}:{self.provider}>"


class RegistryProjectNamespaceBinding(models.Model):
    project = models.ForeignKey(
        Project,
        on_delete=models.CASCADE,
        related_name="registry_namespace_bindings",
    )
    instance = models.ForeignKey(
        RegistryInstance,
        on_delete=models.CASCADE,
        related_name="project_bindings",
    )
    allowed_namespaces = models.JSONField(default=list, blank=True)
    default_namespace = models.CharField(max_length=128, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = ("project", "instance")
        ordering = ["project_id", "instance_id"]


class RegistryRetentionPolicy(models.Model):
    name = models.CharField(max_length=128)
    instance = models.ForeignKey(
        RegistryInstance,
        on_delete=models.CASCADE,
        related_name="retention_policies",
    )
    namespace = models.CharField(max_length=128)
    repository_pattern = models.CharField(max_length=255, default="*")
    keep_last_count = models.PositiveIntegerField(default=20)
    keep_days = models.PositiveIntegerField(default=0)
    protected_tag_patterns = models.JSONField(default=list, blank=True)
    skip_k8s_active = models.BooleanField(default=True)
    enabled = models.BooleanField(default=True)
    last_run_at = models.DateTimeField(null=True, blank=True)
    last_run_summary = models.CharField(max_length=512, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name", "id"]


class RegistryWebhookRule(models.Model):
    name = models.CharField(max_length=128)
    slug = models.SlugField(max_length=64, unique=True)
    instance = models.ForeignKey(
        RegistryInstance,
        on_delete=models.CASCADE,
        related_name="webhook_rules",
    )
    project = models.ForeignKey(
        Project,
        on_delete=models.CASCADE,
        related_name="registry_webhook_rules",
    )
    workflow = models.ForeignKey(
        WorkflowDefinition,
        on_delete=models.CASCADE,
        related_name="registry_webhook_rules",
    )
    namespace = models.CharField(max_length=128, blank=True, default="")
    repository_pattern = models.CharField(max_length=255, default="*")
    tag_pattern = models.CharField(max_length=255, default=".*")
    encrypted_secret = models.TextField(blank=True, default="")
    param_mapping = models.JSONField(default=dict, blank=True)
    enabled = models.BooleanField(default=True)
    last_triggered_at = models.DateTimeField(null=True, blank=True)
    last_trigger_status = models.CharField(max_length=255, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name", "id"]


class RegistryAuditLog(models.Model):
    class Sources(models.TextChoices):
        CONSOLE = "console", "控制台"
        WORKFLOW = "workflow", "工作流"
        WEBHOOK = "webhook", "Webhook"
        MCP = "mcp", "MCP"
        SERVICE = "service", "跨插件服务"

    instance = models.ForeignKey(
        RegistryInstance,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="audit_logs",
    )
    instance_slug = models.CharField(max_length=64, blank=True, default="")
    project = models.ForeignKey(
        Project,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="registry_audit_logs",
    )
    operator = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="registry_audit_logs",
    )
    source = models.CharField(max_length=16, choices=Sources.choices, default=Sources.CONSOLE)
    task_id = models.PositiveIntegerField(null=True, blank=True)
    namespace = models.CharField(max_length=128, blank=True, default="")
    repository = models.CharField(max_length=255, blank=True, default="")
    tag = models.CharField(max_length=128, blank=True, default="")
    action = models.CharField(max_length=64)
    summary = models.CharField(max_length=512, blank=True, default="")
    succeeded = models.BooleanField(default=True)
    error_message = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        indexes = [
            models.Index(fields=["instance", "created_at"]),
            models.Index(fields=["action", "created_at"]),
        ]
