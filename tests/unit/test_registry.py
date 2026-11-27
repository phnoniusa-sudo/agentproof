import unittest

from agentproof.contracts import ContractError
from agentproof.registry import Registry, RegistryError, default_registry


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.reg = default_registry()

    def test_default_inventory(self):
        self.assertTrue(self.reg.is_active("model", "mock-deterministic"))
        self.assertIn("kb-search", self.reg.tools_for("helpdesk-assistant"))
        self.assertNotIn("shell-exec", self.reg.tools_for("helpdesk-assistant"))

    def test_duplicate_rejected(self):
        with self.assertRaises(RegistryError):
            self.reg.register(self.reg.get("tool", "kb-search"))

    def test_invalid_entry_rejected_by_contract(self):
        with self.assertRaises(ContractError):
            Registry().register({"kind": "agent", "id": "x1", "version": "one", "owner": "o",
                                 "status": "active", "risk_tier": "low"})

    def test_revocation(self):
        self.reg.set_status("tool", "kb-search", "revoked")
        self.assertFalse(self.reg.is_active("tool", "kb-search"))
        with self.assertRaises(ValueError):
            self.reg.set_status("tool", "kb-search", "paused")

    def test_bind_unknown_tool_fails(self):
        with self.assertRaises(RegistryError):
            self.reg.bind("helpdesk-assistant", ["no-such-tool"])


if __name__ == "__main__":
    unittest.main()
