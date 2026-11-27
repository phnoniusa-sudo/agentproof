import os
import unittest

from agentproof.sigma import Rule, RuleError, RuleSet, default_rule_dir, draft_rule, dump_yaml, load_yaml
from agentproof.sigma.yaml_lite import YamlError
from agentproof.threatintel import default_catalog


def ev(i, **kw):
    base = {"_id": f"evt-{i:06d}", "@timestamp": f"2026-01-15T09:{i:02d}:00Z",
            "_logsource": {"product": "idp", "service": "signin"}, "synthetic": True}
    base.update(kw)
    return base


def rule(detection, **kw):
    doc = {"title": "t", "id": "r-1", "logsource": {"product": "idp"}, "detection": detection}
    doc.update(kw)
    return Rule(doc)


class YamlLiteTests(unittest.TestCase):
    TEXT = """
title: Example  # comment
id: ex-1
tags:
  - attack.t1110
detection:
  sel:
    field|contains:
      - 'a: b'
      - "c"
    n: 5
    flag: false
  list_of_maps:
    - a: 1
      b: two
    - a: 3
  condition: sel
inline: [x, 'y', 3]
empty:
"""

    def test_builtin_parser(self):
        doc = load_yaml(self.TEXT, force_builtin=True)
        self.assertEqual(doc["title"], "Example")
        self.assertEqual(doc["detection"]["sel"]["field|contains"], ["a: b", "c"])
        self.assertEqual(doc["detection"]["sel"]["n"], 5)
        self.assertIs(doc["detection"]["sel"]["flag"], False)
        self.assertEqual(doc["detection"]["list_of_maps"], [{"a": 1, "b": "two"}, {"a": 3}])
        self.assertEqual(doc["inline"], ["x", "y", 3])
        self.assertIsNone(doc["empty"])

    def test_builtin_matches_rule_pack_semantics(self):
        for name in sorted(os.listdir(default_rule_dir())):
            with open(os.path.join(default_rule_dir(), name), encoding="utf-8") as fh:
                text = fh.read()
            self.assertEqual(load_yaml(text, force_builtin=True), load_yaml(text), name)

    def test_dump_round_trip(self):
        doc = {"title": "x: y", "n": "5", "flag": True, "list": ["a", {"k": "v", "j": [1, 2]}], "nested": {"a": None}}
        self.assertEqual(load_yaml(dump_yaml(doc), force_builtin=True), doc)

    def test_tabs_rejected(self):
        with self.assertRaises(YamlError):
            load_yaml("a:\n\tb: 1", force_builtin=True)


class EngineTests(unittest.TestCase):
    def test_modifiers(self):
        e = ev(1, user="Alice", src_ip="203.0.113.5", path="config/app.env")
        self.assertTrue(rule({"s": {"user": "alice"}, "condition": "s"}).matches(e))
        self.assertTrue(rule({"s": {"path|endswith": ".env"}, "condition": "s"}).matches(e))
        self.assertTrue(rule({"s": {"path|startswith": "config/"}, "condition": "s"}).matches(e))
        self.assertTrue(rule({"s": {"src_ip|cidr": "203.0.113.0/24"}, "condition": "s"}).matches(e))
        self.assertFalse(rule({"s": {"src_ip|cidr": "198.51.100.0/24"}, "condition": "s"}).matches(e))
        self.assertTrue(rule({"s": {"path|re": r"\.env$"}, "condition": "s"}).matches(e))
        self.assertTrue(rule({"s": {"user|exists": True}, "condition": "s"}).matches(e))
        self.assertTrue(rule({"s": {"path|contains|all": ["config", "env"]}, "condition": "s"}).matches(e))
        self.assertTrue(rule({"s": {"user": "al*"}, "condition": "s"}).matches(e))

    def test_conditions(self):
        e = ev(1, a="1", b="2")
        det = {"sel_a": {"a": "1"}, "sel_b": {"b": "3"}, "f": {"a": "9"}}
        self.assertTrue(rule({**det, "condition": "sel_a and not f"}).matches(e))
        self.assertFalse(rule({**det, "condition": "all of sel_*"}).matches(e))
        self.assertTrue(rule({**det, "condition": "1 of sel_*"}).matches(e))
        self.assertTrue(rule({**det, "condition": "(sel_b or sel_a) and not (f)"}).matches(e))
        self.assertTrue(rule({**det, "condition": "1 of them"}).matches(e))

    def test_logsource_filter(self):
        e = ev(1, a="1")
        self.assertFalse(rule({"s": {"a": "1"}, "condition": "s"}, logsource={"product": "dns"}).matches(e))

    def test_invalid_rules(self):
        with self.assertRaises(RuleError):
            rule({"s": {"a": 1}, "condition": "s and missing"})
        with self.assertRaises(RuleError):
            rule({"s": {"a": 1}})
        with self.assertRaises(RuleError):
            # base64 became a supported modifier; an unknown modifier must still be rejected.
            rule({"s": {"a|bogus": 1}, "condition": "s"}).matches(ev(1, a="x"))
        with self.assertRaises(RuleError):
            Rule({"id": "x", "detection": {"s": {}, "condition": "s"}})

    def test_event_count_correlation(self):
        bb = Rule({"title": "bb", "id": "bb", "name": "fail_bb", "level": "informational",
                   "detection": {"s": {"event_type": "auth_failure"}, "condition": "s"}})
        corr = Rule({"title": "c", "id": "c", "level": "high", "correlation": {
            "type": "event_count", "rules": ["fail_bb"], "group-by": ["user"], "timespan": "5m",
            "condition": {"gte": 3}}})
        events = [ev(i, event_type="auth_failure", user="u1") for i in range(3)] + \
                 [ev(10 + i * 10, event_type="auth_failure", user="u2") for i in range(3)]
        alerts = RuleSet([bb, corr]).evaluate(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].group, ["u1"])
        self.assertEqual(alerts[0].kind, "correlation")

    def test_rule_pack_loads_and_ids_unique(self):
        rs = RuleSet.from_dir()
        self.assertGreaterEqual(len(rs.rules), 10)
        self.assertEqual(len({r.id for r in rs.rules}), len(rs.rules))
        catalog = default_catalog()
        for r in rs.rules:
            self.assertTrue(any(catalog.from_tag(t) for t in r.tags), r.id)

    def test_duplicate_rule_rejected(self):
        r = rule({"s": {"a": 1}, "condition": "s"})
        with self.assertRaises(RuleError):
            RuleSet([r, r])


class WriterTests(unittest.TestCase):
    def test_drafts_are_experimental_and_loadable(self):
        cat = default_catalog()
        sample = [ev(1, event_type="directory_query", user="u1", _logsource={"product": "directory"})]
        docs = draft_rule(cat.get("T1087"), sample)
        self.assertEqual(len(docs), 2)
        rs = RuleSet([Rule(load_yaml(dump_yaml(d), force_builtin=True)) for d in docs])
        self.assertTrue(all(r.doc["status"] == "experimental" for r in rs.rules))
        self.assertIn("attack.t1087", rs.rules[0].tags)

    def test_draft_without_hint_uses_event_types(self):
        docs = draft_rule(default_catalog().get("T1098"), [ev(1, event_type="iam_role_assigned")])
        self.assertEqual(docs[0]["detection"]["selection"], {"event_type": ["iam_role_assigned"]})


if __name__ == "__main__":
    unittest.main()
