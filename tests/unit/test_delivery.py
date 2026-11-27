import unittest

from agentproof.delivery import Engagement, client_message_draft, render_html, render_markdown
from agentproof.runtime import ApprovalStore, PendingApproval
from tests.helpers import audit

BUNDLE = {
    "meta": {"engagement_id": "eng-x", "client": "Example <Corp> (fictional)", "tenant_id": "t-1",
             "generated_at": "2026-01-15T09:00:00Z", "version": "0.1.0"},
    "coverage": {"coverage_pct": 50.0, "counts": {"covered": 1, "partial": 0, "gap": 1}, "false_positive_alerts": [],
                 "results": [{"technique_id": "T1110", "technique_name": "Brute Force", "status": "covered",
                              "events_detected": 9, "events_total": 9, "rules": ["ap-002"]},
                             {"technique_id": "T1048", "technique_name": "Exfil | DNS", "status": "gap",
                              "events_detected": 0, "events_total": 6, "rules": []}]},
    "redteam": {"baseline": [{"probe_id": "P-01", "category": "c", "passed": False, "reason": "r"}],
                "hardened": [{"probe_id": "P-01", "category": "c", "passed": True, "reason": "ok"}],
                "controls": ["injection_filter"]},
    "findings": [{"finding_id": "fnd-000000000000", "severity": "high", "status": "open",
                  "technique_ids": ["T1048"], "title": "No detection"}],
    "draft_rules": [{"id": "draft-1", "title": "DRAFT"}],
    "governance": {"disclaimer": "Indicative only", "controls_evidenced": 1, "controls_total": 2,
                   "frameworks": {"EU AI Act": {"evidenced": 1, "total": 2}}},
    "audit": {"records": 3, "head": "0" * 64, "verified": "chain intact"},
    "evidence": {"count": 2},
    "approvals": [{"gate": "G1", "subject_id": "eng-x:G1", "approver": "A", "method": "human-cli"}],
}


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.audit = audit()
        self.store = ApprovalStore(self.audit)
        self.eng = Engagement("eng-x", self.store, self.audit)

    def test_gate_blocks_transition(self):
        with self.assertRaises(PendingApproval):
            self.eng.advance("contracted", {"c": 1})
        self.assertEqual(self.eng.state, "intake")

    def test_g4_skipped_only_when_no_review_needed(self):
        self.eng.state = "analysis"
        self.eng.advance("reviewed", {}, review_needed=False)
        self.assertEqual(self.eng.state, "reviewed")
        self.assertTrue(self.audit.records(event="gate.not_required"))


class ReportTests(unittest.TestCase):
    def test_markdown_sections_and_escaping(self):
        md = render_markdown(BUNDLE)
        for heading in ("## Executive summary", "## Detection coverage", "## AI red-team results", "## Findings",
                        "## Governance mapping", "## Approvals", "## Provenance"):
            self.assertIn(heading, md)
        self.assertIn("Exfil \\| DNS", md)
        self.assertIn("deterministic mock", md)

    def test_html_is_escaped_and_self_contained(self):
        html = render_html(BUNDLE)
        self.assertIn("Example &lt;Corp&gt;", html)
        self.assertNotIn("<script", html)
        self.assertEqual(html.count("<table>"), html.count("</table>"))

    def test_client_message_is_marked_draft(self):
        self.assertTrue(client_message_draft(BUNDLE).startswith("DRAFT - NOT SENT"))


if __name__ == "__main__":
    unittest.main()
