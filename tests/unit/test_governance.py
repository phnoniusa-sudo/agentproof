import unittest

from agentproof.governance import CONTROLS, DISCLAIMER, FRAMEWORKS, assess


class GovernanceTests(unittest.TestCase):
    def test_every_control_maps_to_every_framework(self):
        for c in CONTROLS:
            self.assertEqual(set(c.refs), set(FRAMEWORKS), c.control_id)

    def test_nothing_evidenced_by_default(self):
        out = assess({})
        self.assertEqual(out["controls_evidenced"], 0)
        for fw in out["frameworks"].values():
            self.assertEqual(fw["evidenced"], 0)

    def test_evidenced_control_marks_refs(self):
        out = assess({"C-HG": {"evidenced": True, "detail": "x"}})
        eu = {r["ref"]: r["status"] for r in out["frameworks"]["EU AI Act"]["refs"]}
        self.assertEqual(eu["Art. 14"], "evidenced")
        self.assertEqual(eu["Art. 12"], "not-evidenced")

    def test_unknown_control_rejected(self):
        with self.assertRaises(KeyError):
            assess({"C-XX": {"evidenced": True}})

    def test_disclaimer_present(self):
        self.assertIn("Not legal advice", assess({})["disclaimer"])
        self.assertIn("certification", DISCLAIMER)


if __name__ == "__main__":
    unittest.main()
