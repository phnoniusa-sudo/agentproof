"""Fixture-driven positive/negative tests for every rule in the Linux and agent packs (owned by QualityGate)."""

import json
import os
import re
import unittest

from agentproof.sigma import RuleSet, load_yaml, pack_dir
from agentproof.sigma.engine import Rule
from agentproof.threatintel import default_catalog

FIXTURES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures", "sigma")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def load_fixture(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as fh:
        return json.load(fh)


def make_events(cases, logsource, start):
    out = []
    for i, fields in enumerate(cases):
        event = {"_id": f"evt-{start + i:06d}", "@timestamp": "2026-01-15T09:00:00Z", "_logsource": dict(logsource),
                 "synthetic": True, "scenario_id": None, "event_type": fields.get("event_type", "process_creation")}
        event.update({k: v for k, v in fields.items() if k != "expect_other_rules"})
        out.append(event)
    return out


class PackFixtureTests(unittest.TestCase):
    def check_pack(self, pack, fixture):
        rules = {r.id: r for r in RuleSet.from_packs([pack]).rules}
        data = load_fixture(fixture)
        detection_rules = {rid for rid, r in rules.items() if not r.correlation and r.level != "informational"}
        self.assertEqual(detection_rules - set(data["rules"]), set(), "rules without fixtures")
        n = 0
        for rule_id, cases in sorted(data["rules"].items()):
            rule = rules[rule_id]
            logsource = cases.get("logsource") or data["logsource"]
            self.assertTrue(cases["positive"] and cases["negative"], rule_id)
            for event in make_events(cases["positive"], logsource, 100000 + n):
                self.assertTrue(rule.matches(event), f"{rule_id} should match {event}")
            for event in make_events(cases["negative"], logsource, 200000 + n):
                self.assertFalse(rule.matches(event), f"{rule_id} should not match benign look-alike {event}")
            n += 100
            # A positive event from the wrong log source must never match.
            wrong = make_events(cases["positive"][:1], {"product": "dns", "service": "resolver"}, 300000 + n)[0]
            self.assertFalse(rule.matches(wrong), rule_id)

    def test_linux_process_creation_pack(self):
        self.check_pack("linux", "linux_process_creation.json")

    def test_agent_pack(self):
        self.check_pack("agent", "agent.json")

    def test_negatives_only_trigger_declared_overlaps(self):
        """Cross-rule FP check: a benign look-alike for one rule may be a true positive for another only
        when the fixture declares it (``expect_other_rules``); everything else must stay silent."""
        everything = RuleSet.from_packs()
        events, expected, n = [], {}, 0
        for fixture in ("linux_process_creation.json", "agent.json"):
            data = load_fixture(fixture)
            for cases in data["rules"].values():
                made = make_events(cases["negative"], cases.get("logsource") or data["logsource"], 400000 + n)
                for case, event in zip(cases["negative"], made, strict=True):
                    expected[event["_id"]] = set(case.get("expect_other_rules", []))
                events += made
                n += 50
        fired = {}
        for alert in everything.evaluate(events):
            for eid in alert.event_ids:
                fired.setdefault(eid, set()).add(alert.rule_id)
        for eid, rules in expected.items():
            self.assertEqual(fired.get(eid, set()), rules, eid)


class AgentCorrelationTests(unittest.TestCase):
    def denial(self, i, session, minute):
        return {"_id": f"evt-{500000 + i:06d}", "@timestamp": f"2026-01-15T09:{minute:02d}:00Z",
                "_logsource": {"product": "agent-gateway", "service": "tools"}, "synthetic": True,
                "event_type": "tool_call", "initiated_by": "model", "decision": "deny", "session_id": session}

    def test_repeated_denials_in_one_session(self):
        rules = RuleSet.from_packs(["agent"])
        alerts = rules.evaluate([self.denial(i, "sess-a", i) for i in range(3)])
        corr = [a for a in alerts if a.rule_id == "ap-agt-013"]
        self.assertEqual(len(corr), 1)
        self.assertEqual(corr[0].group, ["sess-a"])
        self.assertNotIn("ap-agt-012", {a.rule_id for a in alerts})  # building block is not reported

    def test_denials_spread_over_sessions_or_time_do_not_correlate(self):
        rules = RuleSet.from_packs(["agent"])
        spread = [self.denial(i, f"sess-{i}", i) for i in range(3)]
        slow = [self.denial(10 + i, "sess-b", i * 6) for i in range(3)]
        self.assertNotIn("ap-agt-013", {a.rule_id for a in rules.evaluate(spread + slow)})


class PackHygieneTests(unittest.TestCase):
    def test_metadata_mapping_and_provenance(self):
        catalog = default_catalog()
        seen = set()
        for pack in ("linux", "agent"):
            folder = pack_dir(pack)
            for name in sorted(os.listdir(folder)):
                with open(os.path.join(folder, name), encoding="utf-8") as fh:
                    text = fh.read()
                doc = load_yaml(text)
                self.assertEqual(load_yaml(text, force_builtin=True), doc, name)
                Rule(doc, source=name)
                self.assertNotIn(doc["id"], seen)
                seen.add(doc["id"])
                self.assertRegex(doc["id"], r"^ap-(lnx|agt)-\d{3}$", "project-local ids only")
                self.assertIsNone(_UUID.match(doc["id"]))
                self.assertEqual(doc["status"], "experimental", name)
                self.assertEqual(doc["mapping"], "indicative", name)
                self.assertIn("indicative", doc["description"], name)
                self.assertNotIn("sigmahq", text.lower(), "no SigmaHQ provenance claims")
                self.assertTrue(doc.get("falsepositives"), name)
                techniques = [t for t in doc["tags"] if catalog.from_tag(t)]
                self.assertTrue(techniques, f"{name} has no catalogued ATT&CK/ATLAS tag")
                for tag in doc["tags"]:
                    self.assertRegex(tag, r"^(attack|atlas)\.", name)
        self.assertEqual(len(seen), 24 + 17)

    def test_tactic_spread_of_linux_pack(self):
        catalog = default_catalog()
        tactics = {}
        for rule in RuleSet.from_packs(["linux"]).rules:
            for tag in rule.tags:
                t = catalog.from_tag(tag)
                if t:
                    tactics.setdefault(t.tactic, set()).add(rule.id)
        self.assertGreaterEqual(len(tactics), 7, tactics)


if __name__ == "__main__":
    unittest.main()
