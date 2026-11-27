import json
import unittest

from agentproof.attackgen import FORBIDDEN_CONTENT, ScenarioGenerator
from agentproof.cli import example_path
from agentproof.contracts import is_valid
from agentproof.surface import build_surface
from agentproof.threatintel import default_catalog


class AttackGenTests(unittest.TestCase):
    def setUp(self):
        self.gen = ScenarioGenerator(default_catalog())
        with open(example_path("system.json"), encoding="utf-8") as fh:
            self.surface = build_surface(json.load(fh))

    def test_scenarios_valid_and_descriptive(self):
        scenarios = self.gen.from_surface(self.surface)
        self.assertGreaterEqual(len(scenarios), 10)
        for s in scenarios:
            self.assertTrue(is_valid("scenario", s))
            self.assertIs(s["descriptive_only"], True)
            for step in s["steps"]:
                self.assertIsNone(FORBIDDEN_CONTENT.search(step))

    def test_deterministic(self):
        self.assertEqual(self.gen.from_surface(self.surface), self.gen.from_surface(self.surface))

    def test_unknown_template(self):
        with self.assertRaises(KeyError):
            self.gen.for_technique("AML.T0054")

    def test_executable_text_is_refused(self):
        with self.assertRaises(ValueError):
            ScenarioGenerator._check_descriptive({"title": "x", "steps": ["run powershell -enc"]})


if __name__ == "__main__":
    unittest.main()
