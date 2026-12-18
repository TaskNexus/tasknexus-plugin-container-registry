from __future__ import annotations

from unittest import mock

from django.test import TestCase

from projects.models import Project, ProjectMember
from users.models import User

from .adapters import build_registry_adapter
from .adapters.aliyun_enterprise import AliyunEnterpriseAdapter
from .adapters.aliyun_personal import AliyunPersonalAdapter
from .exceptions import RegistryPluginError
from .mcp_tools import build_registry_mcp_tools
from .models import (
    RegistryInstance,
    RegistryProjectNamespaceBinding,
    RegistryRetentionPolicy,
)
from .permissions import assert_namespace_allowed, filter_allowed_namespaces, match_namespace_pattern
from .plugin import ContainerRegistryPlugin
from .retention import execute_retention_policy
from .serializers import RegistryInstanceSerializer


class ContainerRegistryPluginTests(TestCase):
    def setUp(self):
        self.owner_user = User.objects.create_user(
            username="reg_owner",
            password="test-password-123",
            platform_role="OWNER",
        )
        self.dev_user = User.objects.create_user(
            username="reg_dev",
            password="test-password-123",
            platform_role="DEVELOPER",
        )
        self.project = Project.objects.create(name="镜像测试项目", created_by=self.owner_user)
        ProjectMember.objects.create(project=self.project, user=self.dev_user, role="DEVELOPER")

    def test_serializer_encrypts_secrets_and_validates_enterprise_instance_id(self):
        invalid = RegistryInstanceSerializer(
            data={
                "name": "企业版缺少实例ID",
                "slug": "ee-invalid",
                "provider": "aliyun_acr_enterprise",
                "endpoint": "ee.cr.aliyuncs.com",
            }
        )
        self.assertFalse(invalid.is_valid())
        self.assertIn("instance_id", invalid.errors)

        valid = RegistryInstanceSerializer(
            data={
                "name": "杭州个人版",
                "slug": "aliyun-hz",
                "provider": "aliyun_acr_personal",
                "region_id": "cn-hangzhou",
                "endpoint": "registry.cn-hangzhou.aliyuncs.com",
                "vpc_endpoint": "registry-vpc.cn-hangzhou.aliyuncs.com",
                "default_namespace": "gem_private",
                "access_key_id": "LTAI_DEMO_KEY",
                "access_key_secret": "SECRET_DEMO_VALUE",
            }
        )
        self.assertTrue(valid.is_valid(), valid.errors)
        instance = valid.save()
        self.assertNotIn("SECRET_DEMO_VALUE", instance.encrypted_access_key_secret)
        serialized = RegistryInstanceSerializer(instance).data
        self.assertTrue(serialized["has_access_key"])
        self.assertNotIn("access_key_secret", serialized)
        self.assertNotIn("encrypted_access_key_secret", serialized)

    def test_adapter_factory_and_aliyun_token_flow(self):
        personal = RegistryInstance.objects.create(
            name="个人版",
            slug="p1",
            provider=RegistryInstance.Providers.ALIYUN_PERSONAL,
            region_id="cn-hangzhou",
            endpoint="registry.cn-hangzhou.aliyuncs.com",
            vpc_endpoint="registry-vpc.cn-hangzhou.aliyuncs.com",
        )
        enterprise = RegistryInstance.objects.create(
            name="企业版",
            slug="e1",
            provider=RegistryInstance.Providers.ALIYUN_ENTERPRISE,
            region_id="cn-hangzhou",
            instance_id="cri-demo123",
            endpoint="demo-registry.cn-hangzhou.cr.aliyuncs.com",
        )
        personal_adapter = build_registry_adapter(personal)
        enterprise_adapter = build_registry_adapter(enterprise)
        self.assertIsInstance(personal_adapter, AliyunPersonalAdapter)
        self.assertIsInstance(enterprise_adapter, AliyunEnterpriseAdapter)

        with mock.patch.object(
            personal_adapter,
            "_has_ak_sk",
            return_value=True,
        ), mock.patch.object(
            personal_adapter,
            "_call_personal",
            return_value={"data": {"tempUserName": "cr_temp_user", "authorizationToken": "tmp_tok", "expireDate": 1800000000000}},
        ):
            token_result = personal_adapter.get_authorization_token()
            self.assertTrue(token_result["temporary"])
            self.assertEqual(token_result["username"], "cr_temp_user")
            self.assertEqual(token_result["endpoint"], "registry.cn-hangzhou.aliyuncs.com")

    def test_project_namespace_isolation(self):
        instance = RegistryInstance.objects.create(
            name="杭州个人版",
            slug="hz-iso",
            endpoint="registry.cn-hangzhou.aliyuncs.com",
        )
        RegistryProjectNamespaceBinding.objects.create(
            project=self.project,
            instance=instance,
            allowed_namespaces=["gem_*", "shared"],
            default_namespace="gem_private",
        )
        self.assertTrue(match_namespace_pattern("gem_private", ["gem_*"]))
        self.assertEqual(
            filter_allowed_namespaces(self.dev_user, instance, ["gem_private", "other", "shared"], self.project),
            ["gem_private", "shared"],
        )
        with self.assertRaises(RegistryPluginError):
            assert_namespace_allowed(self.dev_user, instance, "other", self.project)

    def test_retention_policy_skips_protected_and_k8s_active_tags(self):
        instance = RegistryInstance.objects.create(
            name="杭州个人版",
            slug="hz-ret",
            endpoint="registry.cn-hangzhou.aliyuncs.com",
        )
        policy = RegistryRetentionPolicy.objects.create(
            name="默认清理",
            instance=instance,
            namespace="gem_private",
            repository_pattern="perfsight",
            keep_last_count=1,
            protected_tag_patterns=["^latest$", "^v\\d+\\."],
            skip_k8s_active=True,
        )
        fake_adapter = mock.MagicMock()
        fake_adapter.list_repositories.return_value = [{"name": "perfsight"}]
        fake_adapter.list_tags.return_value = [
            {"tag": "main-newest", "size_bytes": 100, "pushed_at": "2026-12-18T10:00:00+00:00"},
            {"tag": "latest", "size_bytes": 100, "pushed_at": "2026-12-17T10:00:00+00:00"},
            {"tag": "in-use-prod", "size_bytes": 200, "pushed_at": "2026-12-16T10:00:00+00:00"},
            {"tag": "stale-old", "size_bytes": 300, "pushed_at": "2026-12-10T10:00:00+00:00"},
        ]

        def fake_k8s_lookup(query: str):
            if "in-use-prod" in query:
                return [{"cluster_slug": "prod", "namespace": "perfsight", "name": "perfsight-api"}]
            return []

        with mock.patch("tasknexus_container_registry.retention.build_registry_adapter", return_value=fake_adapter), mock.patch(
            "tasknexus_container_registry.retention.find_k8s_workloads_using_image",
            side_effect=fake_k8s_lookup,
        ):
            result = execute_retention_policy(policy, dry_run=True, operator=self.owner_user)

        self.assertEqual([item["tag"] for item in result["candidates"]], ["stale-old"])
        self.assertEqual([item["tag"] for item in result["skipped_k8s"]], ["in-use-prod"])
        self.assertEqual([item["tag"] for item in result["skipped_protected"]], ["latest"])
        fake_adapter.delete_tag.assert_not_called()

    def test_plugin_contract_and_mcp_tools(self):
        plugin = ContainerRegistryPlugin()
        self.assertEqual(plugin.plugin_id, "container_registry")
        self.assertEqual(len(plugin.get_permissions()), 5)
        self.assertIn("registry.images", plugin.get_services())
        self.assertIn("registry.auth", plugin.get_services())
        tool_names = {tool.name for tool in build_registry_mcp_tools()}
        self.assertIn("registry_list_tags", tool_names)
        self.assertIn("registry_check_image_exists", tool_names)
