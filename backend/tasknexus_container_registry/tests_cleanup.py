from datetime import timedelta

from django.test import TestCase

from time_utils.utils import now

from .cleanup import execute_audit_logs, preview_audit_logs
from .models import RegistryAuditLog


class ContainerRegistryCleanupTests(TestCase):
    def test_audit_logs_cleanup(self):
        old_time = now() - timedelta(days=100)
        old_log = RegistryAuditLog.objects.create(action="retag", repository="app/web", tag="v1")
        RegistryAuditLog.objects.filter(id=old_log.id).update(created_at=old_time)
        recent_log = RegistryAuditLog.objects.create(action="retag", repository="app/web", tag="v2")

        self.assertEqual(preview_audit_logs(90, 0, 100).deleted_count, 1)
        self.assertEqual(execute_audit_logs(90, 0, 50, 100).deleted_count, 1)
        self.assertFalse(RegistryAuditLog.objects.filter(id=old_log.id).exists())
        self.assertTrue(RegistryAuditLog.objects.filter(id=recent_log.id).exists())
