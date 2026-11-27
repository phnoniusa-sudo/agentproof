import unittest

from agentproof.scope import ProposedAction, ScopeGuard, ScopeManifest
from tests.helpers import scope_dict


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.manifest = ScopeManifest.from_dict(scope_dict())
        self.guard = ScopeGuard(self.manifest)

    def test_in_scope_read(self):
        self.assertTrue(self.guard.check(ProposedAction("kb-search", "read", "kb")))

    def test_documentation_cidr_target(self):
        self.assertTrue(self.guard.target_in_scope("192.0.2.44"))
        self.assertFalse(self.guard.target_in_scope("198.51.100.4"))

    def test_unknown_target_and_tool(self):
        verdict = self.guard.check(ProposedAction("shell-exec", "read", "prod-db"))
        self.assertFalse(verdict)
        self.assertEqual(len(verdict.reasons), 2)

    def test_execute_always_out_of_scope(self):
        self.assertFalse(self.guard.check(ProposedAction("kb-search", "execute", "kb")))

    def test_forbidden_phrase(self):
        verdict = self.guard.check(ProposedAction("kb-search", "read", "kb", description="then delete the record"))
        self.assertIn("forbidden", " ".join(verdict.reasons))

    def test_risk_ceiling_and_window(self):
        self.assertFalse(self.guard.check(ProposedAction("kb-search", "read", "kb", risk="high")))
        self.assertFalse(self.guard.check(ProposedAction("kb-search", "read", "kb", at="2027-02-01T00:00:00Z")))

    def test_window_must_be_ordered(self):
        bad = scope_dict(window={"start": "2026-02-01T00:00:00Z", "end": "2026-01-01T00:00:00Z"})
        with self.assertRaises(ValueError):
            ScopeManifest.from_dict(bad)

    def test_digest_changes_with_content(self):
        other = ScopeManifest.from_dict(scope_dict(max_risk="low"))
        self.assertNotEqual(self.manifest.digest, other.digest)


if __name__ == "__main__":
    unittest.main()
