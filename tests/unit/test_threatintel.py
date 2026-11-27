import unittest

from agentproof.threatintel import Technique, TechniqueCatalog, default_catalog


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.cat = default_catalog()

    def test_contains_attack_and_atlas(self):
        self.assertTrue(self.cat.all("ATT&CK"))
        self.assertTrue(self.cat.all("ATLAS"))
        self.assertIn("AML.T0051", self.cat)

    def test_sigma_tags(self):
        self.assertEqual(self.cat.get("T1562.008").sigma_tag, "attack.t1562.008")
        self.assertEqual(self.cat.from_tag("atlas.aml.t0051").technique_id, "AML.T0051")
        self.assertIsNone(self.cat.from_tag("attack.t9999"))

    def test_malformed_and_duplicate_rejected(self):
        with self.assertRaises(ValueError):
            Technique("X1", "bad", "ATT&CK", "t", (), "")
        t = self.cat.get("T1110")
        with self.assertRaises(ValueError):
            TechniqueCatalog([t, t])

    def test_catalog_is_descriptive_only(self):
        for t in self.cat.all():
            self.assertNotRegex(t.detection_notes.lower(), r"(curl|powershell|/bin/|exec\()")
            self.assertTrue(t.telemetry)

    def test_by_tactic(self):
        self.assertIn("T1110", self.cat.by_tactic()["credential-access"])


if __name__ == "__main__":
    unittest.main()
