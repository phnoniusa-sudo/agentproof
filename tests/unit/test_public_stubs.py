"""The public build keeps interfaces for private components and fails closed (owned by QualityGate)."""

import contextlib
import io
import os
import tempfile
import unittest

from agentproof._private import PrivateComponentUnavailable
from agentproof.cli.main import main
from agentproof.conformance import check_evidence_dir
from agentproof.detectgap import analyze
from agentproof.evidence import EvidenceStore
from agentproof.monitoring import AuditChain, FixedClock
from agentproof.redteam import default_probes, reference_probes
from agentproof.runtime import ApprovalStore, PendingApproval
from tests.helpers import approve


class PrivateComponentTests(unittest.TestCase):
    def test_core_components_raise(self):
        for fn in (lambda: analyze([], [], []), lambda: EvidenceStore(AuditChain()),
                   default_probes, reference_probes):
            with self.assertRaises(PrivateComponentUnavailable) as ctx:
                fn()
            self.assertIn("agentproof-core", str(ctx.exception))

    def test_audit_log_appends_but_never_claims_verification(self):
        log = AuditChain(clock=FixedClock())
        rec = log.append("x.event", detail="d")
        self.assertEqual((rec["seq"], rec["event"]), (1, "x.event"))
        self.assertEqual(len(log.records(event="x.event")), 1)
        ok, msg = log.verify()
        self.assertFalse(ok)
        self.assertIn("agentproof-core", msg)

    def test_approvals_fail_closed_without_verification(self):
        log = AuditChain(clock=FixedClock())
        store = ApprovalStore(log)
        with self.assertRaises(PendingApproval) as ctx:
            store.require("G1", "eng:G1", {"a": 1})
        approve(store, "G1", "eng:G1", ctx.exception.subject_hash)
        with self.assertRaises(PendingApproval):
            store.require("G1", "eng:G1", {"a": 1})
        self.assertTrue(log.records(event="approval.store_tampered"))

    def test_evidence_check_fails(self):
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(AssertionError):
            check_evidence_dir(tmp)

    def test_cli_run_reports_private_component(self):
        with tempfile.TemporaryDirectory() as tmp:
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                code = main(["run", "--out", os.path.join(tmp, "r"), "--demo-approvals"])
            self.assertEqual(code, 3)
            self.assertIn("agentproof-core", err.getvalue())


if __name__ == "__main__":
    unittest.main()
