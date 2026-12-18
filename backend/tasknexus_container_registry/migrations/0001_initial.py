from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    initial = True

    dependencies = [
        ("projects", "0001_initial"),
        ("workflows", "0001_initial"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="RegistryInstance",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("name", models.CharField(max_length=128)),
                ("slug", models.SlugField(max_length=64, unique=True)),
                (
                    "provider",
                    models.CharField(
                        choices=[
                            ("aliyun_acr_personal", "阿里云 ACR · 个人版"),
                            ("aliyun_acr_enterprise", "阿里云 ACR · 企业版 (EE)"),
                            ("oci_v2", "标准 OCI Registry V2"),
                        ],
                        default="aliyun_acr_personal",
                        max_length=32,
                    ),
                ),
                ("region_id", models.CharField(blank=True, default="cn-hangzhou", max_length=64)),
                ("instance_id", models.CharField(blank=True, default="", max_length=128)),
                ("endpoint", models.CharField(max_length=512)),
                ("vpc_endpoint", models.CharField(blank=True, default="", max_length=512)),
                ("default_namespace", models.CharField(blank=True, default="", max_length=128)),
                ("encrypted_access_key_id", models.TextField(blank=True, default="")),
                ("encrypted_access_key_secret", models.TextField(blank=True, default="")),
                ("registry_username", models.CharField(blank=True, default="", max_length=255)),
                ("encrypted_registry_password", models.TextField(blank=True, default="")),
                ("verify_ssl", models.BooleanField(default=True)),
                ("is_default", models.BooleanField(default=False)),
                ("enabled", models.BooleanField(default=True)),
                ("description", models.TextField(blank=True, default="")),
                ("last_latency_ms", models.PositiveIntegerField(blank=True, null=True)),
                ("last_checked_at", models.DateTimeField(blank=True, null=True)),
                ("last_status_message", models.CharField(blank=True, default="", max_length=255)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
            ],
            options={"ordering": ["-is_default", "name", "id"]},
        ),
        migrations.CreateModel(
            name="RegistryProjectNamespaceBinding",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("allowed_namespaces", models.JSONField(blank=True, default=list)),
                ("default_namespace", models.CharField(blank=True, default="", max_length=128)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "instance",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="project_bindings",
                        to="container_registry.registryinstance",
                    ),
                ),
                (
                    "project",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="registry_namespace_bindings",
                        to="projects.project",
                    ),
                ),
            ],
            options={
                "ordering": ["project_id", "instance_id"],
                "unique_together": {("project", "instance")},
            },
        ),
        migrations.CreateModel(
            name="RegistryRetentionPolicy",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("name", models.CharField(max_length=128)),
                ("namespace", models.CharField(max_length=128)),
                ("repository_pattern", models.CharField(default="*", max_length=255)),
                ("keep_last_count", models.PositiveIntegerField(default=20)),
                ("keep_days", models.PositiveIntegerField(default=0)),
                ("protected_tag_patterns", models.JSONField(blank=True, default=list)),
                ("skip_k8s_active", models.BooleanField(default=True)),
                ("enabled", models.BooleanField(default=True)),
                ("last_run_at", models.DateTimeField(blank=True, null=True)),
                ("last_run_summary", models.CharField(blank=True, default="", max_length=512)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "instance",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="retention_policies",
                        to="container_registry.registryinstance",
                    ),
                ),
            ],
            options={"ordering": ["name", "id"]},
        ),
        migrations.CreateModel(
            name="RegistryWebhookRule",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("name", models.CharField(max_length=128)),
                ("slug", models.SlugField(max_length=64, unique=True)),
                ("namespace", models.CharField(blank=True, default="", max_length=128)),
                ("repository_pattern", models.CharField(default="*", max_length=255)),
                ("tag_pattern", models.CharField(default=".*", max_length=255)),
                ("encrypted_secret", models.TextField(blank=True, default="")),
                ("param_mapping", models.JSONField(blank=True, default=dict)),
                ("enabled", models.BooleanField(default=True)),
                ("last_triggered_at", models.DateTimeField(blank=True, null=True)),
                ("last_trigger_status", models.CharField(blank=True, default="", max_length=255)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "instance",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="webhook_rules",
                        to="container_registry.registryinstance",
                    ),
                ),
                (
                    "project",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="registry_webhook_rules",
                        to="projects.project",
                    ),
                ),
                (
                    "workflow",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="registry_webhook_rules",
                        to="workflows.workflowdefinition",
                    ),
                ),
            ],
            options={"ordering": ["name", "id"]},
        ),
        migrations.CreateModel(
            name="RegistryAuditLog",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("instance_slug", models.CharField(blank=True, default="", max_length=64)),
                (
                    "source",
                    models.CharField(
                        choices=[
                            ("console", "控制台"),
                            ("workflow", "工作流"),
                            ("webhook", "Webhook"),
                            ("mcp", "MCP"),
                            ("service", "跨插件服务"),
                        ],
                        default="console",
                        max_length=16,
                    ),
                ),
                ("task_id", models.PositiveIntegerField(blank=True, null=True)),
                ("namespace", models.CharField(blank=True, default="", max_length=128)),
                ("repository", models.CharField(blank=True, default="", max_length=255)),
                ("tag", models.CharField(blank=True, default="", max_length=128)),
                ("action", models.CharField(max_length=64)),
                ("summary", models.CharField(blank=True, default="", max_length=512)),
                ("succeeded", models.BooleanField(default=True)),
                ("error_message", models.TextField(blank=True, default="")),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "instance",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="audit_logs",
                        to="container_registry.registryinstance",
                    ),
                ),
                (
                    "operator",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="registry_audit_logs",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
                (
                    "project",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="registry_audit_logs",
                        to="projects.project",
                    ),
                ),
            ],
            options={"ordering": ["-created_at", "-id"]},
        ),
        migrations.AddIndex(
            model_name="registryauditlog",
            index=models.Index(fields=["instance", "created_at"], name="container_r_instanc_417fe1_idx"),
        ),
        migrations.AddIndex(
            model_name="registryauditlog",
            index=models.Index(fields=["action", "created_at"], name="container_r_action_5e0015_idx"),
        ),
    ]
