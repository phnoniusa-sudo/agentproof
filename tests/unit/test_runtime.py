import os
import tempfile
import unittest

from agentproof.contracts import ContractError, sha256_hex
from agentproof.monitoring import AuditChain, FixedClock
from agentproof.runtime import (ApprovalStore, AutonomyLevel, BudgetExceeded, KillSwitch,
                                PendingApproval, Step, Supervisor)
from tests.helpers import approve


class GateTests(unittest.TestCase):
    def setUp(self):
        self.audit = AuditChain(clock=FixedClock())
        self.store = ApprovalStore(self.audit)
        self.subject = {"scope": "v1"}

    def test_missing_approval_blocks_and_is_pending(self):
        with self.assertRaises(PendingApproval):
            self.store.require("G2", "eng:G2", self.subject)
        self.assertEqual(self.store.pending()[0]["gate"], "G2")

    def test_changed_subject_invalidates_approval(self):
        approve(self.store, "G2", "eng:G2", sha256_hex(self.subject))
        with self.assertRaises(PendingApproval):
            self.store.require("G2", "eng:G2", {"scope": "v2"})

    def test_g3_never_unlocks(self):
        approve(self.store, "G3", "act", sha256_hex(self.subject))
        with self.assertRaises(PendingApproval):
            self.store.require("G3", "act", self.subject)

    def test_unknown_method_rejected(self):
        with self.assertRaises(ContractError):
            self.store.record_decision("G1", "x", sha256_hex("x"), "me", "r", "llm-self-approval")

    def test_unknown_gate_rejected(self):
        with self.assertRaises(ValueError):
            self.store.require("G9", "x", {})

    def test_tampered_approval_log_trusts_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "approvals.jsonl")
            store = ApprovalStore(self.audit, path)
            approve(store, "G1", "c", sha256_hex(self.subject))
            store.log._records[0]["approver"] = "someone else"
            with self.assertRaises(PendingApproval):
                store.require("G1", "c", self.subject)
            self.assertTrue(self.audit.records(event="approval.store_tampered"))


class KillSwitchTests(unittest.TestCase):
    def setUp(self):
        self.audit = AuditChain(clock=FixedClock())
        self.store = ApprovalStore(self.audit)
        self.ks = KillSwitch(self.audit, self.store)

class SupervisorTests(unittest.TestCase):
    def make(self, **kw):
        audit = AuditChain(clock=FixedClock())
        store = ApprovalStore(audit)
        ks = KillSwitch(audit, store)
        return Supervisor(audit, store, ks, **kw), store, ks

    def test_runs_steps_in_order_and_passes_context(self):
        sup, _, _ = self.make()
        res = sup.run([Step("a", lambda c: 1), Step("b", lambda c: c["a"] + 1)], {})
        self.assertEqual([r.output for r in res], [1, 2])

    def test_pauses_at_gate(self):
        sup, store, _ = self.make()
        res = sup.run([Step("a", lambda c: 1, gate="G4"), Step("b", lambda c: 2)], {})
        self.assertEqual(res[0].status, "pending_approval")
        self.assertEqual(len(res), 1)

    def test_kill_switch_halts(self):
        sup, _, ks = self.make()

        def trip(ctx):
            ks.engage("tripped")
            return "done"
        res = sup.run([Step("a", trip), Step("b", lambda c: 2)], {})
        self.assertEqual([r.status for r in res], ["completed", "halted"])

    def test_budget_enforced(self):
        sup, _, _ = self.make(max_steps=1)
        with self.assertRaises(BudgetExceeded):
            sup.run([Step("a", lambda c: 1), Step("b", lambda c: 2)], {})

    def test_autonomy_ceiling(self):
        sup, _, _ = self.make(max_autonomy=AutonomyLevel.OBSERVE)
        res = sup.run([Step("a", lambda c: 1, autonomy=AutonomyLevel.DRAFT)], {})
        self.assertEqual(res[0].status, "refused")


if __name__ == "__main__":
    unittest.main()
