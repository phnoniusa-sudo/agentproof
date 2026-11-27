import json
import unittest

from agentproof.cli import example_path
from agentproof.surface import Component, build_surface


class SurfaceTests(unittest.TestCase):
    def setUp(self):
        with open(example_path("system.json"), encoding="utf-8") as fh:
            self.desc = json.load(fh)
        self.surface = build_surface(self.desc)

    def test_llm_agent_exposures(self):
        techniques = self.surface.techniques()
        for t in ("AML.T0051", "AML.T0057", "AML.T0053", "AML.T0056", "T1059"):
            self.assertIn(t, techniques)

    def test_trust_boundary_crossings(self):
        crossings = self.surface.trust_boundary_crossings()
        self.assertIn(("helpdesk-queue", "helpdesk-assistant"), crossings)
        self.assertNotIn(("kb", "helpdesk-assistant"), crossings)

    def test_agent_without_tools_has_no_plugin_exposure(self):
        s = build_surface({"system": "s", "components": [
            {"id": "bot", "type": "llm-agent", "untrusted_inputs": True, "tool_actions": ["read"]}]})
        self.assertNotIn("AML.T0053", s.techniques())

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            Component("x", "mainframe", "internal")
        with self.assertRaises(ValueError):
            build_surface({"system": "s", "components": [{"id": "a", "type": "directory"}], "flows": [["a", "b"]]})

    def test_exposure_ids_stable(self):
        again = build_surface(self.desc)
        self.assertEqual([e.exposure_id for e in again.exposures], [e.exposure_id for e in self.surface.exposures])
        self.assertIn("exposures", self.surface.to_dict())


if __name__ == "__main__":
    unittest.main()
