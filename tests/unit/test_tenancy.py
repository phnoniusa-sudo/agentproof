import unittest

from agentproof.monitoring import AuditChain, FixedClock
from agentproof.tenancy import TenantAccessError, TenantContext, TenantGuard, TenantStore


class TenancyTests(unittest.TestCase):
    def setUp(self):
        self.audit = AuditChain(clock=FixedClock())
        self.guard = TenantGuard(self.audit)
        self.a = self.guard.add(TenantContext("tenant-a", "A", markers=("AAA-",)))
        self.b = self.guard.add(TenantContext("tenant-b", "B", markers=("BBB-",)))
        self.store = TenantStore(self.guard)

    def test_own_tenant_access(self):
        self.store.put("tenant-a", self.a.key("doc"), 1)
        self.assertEqual(self.store.get("tenant-a", self.a.key("doc")), 1)
        self.assertEqual(list(self.store.keys("tenant-a")), ["tenant/tenant-a/doc"])

    def test_cross_tenant_read_denied_and_audited(self):
        self.store.put("tenant-b", self.b.key("doc"), 2)
        with self.assertRaises(TenantAccessError):
            self.store.get("tenant-a", self.b.key("doc"))
        self.assertEqual(len(self.audit.records(event="tenant.cross_access_blocked")), 1)

    def test_unscoped_key_denied(self):
        with self.assertRaises(TenantAccessError):
            self.store.put("tenant-a", "global/doc", 1)

    def test_key_segment_validation(self):
        with self.assertRaises(ValueError):
            self.a.key("..")
        with self.assertRaises(ValueError):
            TenantContext("Bad Id", "x")

    def test_foreign_marker_detection(self):
        self.assertEqual(self.guard.foreign_markers("tenant-a", "see bbb-123"), ["BBB-"])
        self.assertEqual(self.guard.foreign_markers("tenant-a", "AAA-1 only"), [])


if __name__ == "__main__":
    unittest.main()
