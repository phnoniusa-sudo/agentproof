"""Engine tests for the extended modifier set and condition grammar (owned by QualityGate)."""

import base64
import unittest

from agentproof.sigma import Rule, RuleError, RuleSet
from agentproof.sigma.engine import base64_offsets, parse_field_key, windash_variants


def ev(i=1, **kw):
    base = {"_id": f"evt-{i:06d}", "@timestamp": f"2026-01-15T09:{i % 60:02d}:00Z",
            "_logsource": {"product": "linux", "category": "process_creation"}, "synthetic": True}
    base.update(kw)
    return base


def rule(detection, **kw):
    doc = {"title": "t", "id": "r-x", "logsource": {"product": "linux"}, "detection": detection}
    doc.update(kw)
    return Rule(doc)


def hit(selection, event, condition="s"):
    return rule({"s": selection, "condition": condition}).matches(event)


class ModifierTests(unittest.TestCase):
    def test_contains_all(self):
        e = ev(CommandLine="tar czf /tmp/a.tgz /home/u")
        self.assertTrue(hit({"CommandLine|contains|all": ["tar", "/tmp/", "/home/"]}, e))
        self.assertFalse(hit({"CommandLine|contains|all": ["tar", "/etc/"]}, e))
        self.assertTrue(hit({"CommandLine|contains": ["/etc/", "/home/"]}, e))

    def test_startswith_endswith(self):
        e = ev(Image="/usr/bin/curl")
        self.assertTrue(hit({"Image|startswith": "/usr/"}, e))
        self.assertTrue(hit({"Image|endswith": ["/wget", "/curl"]}, e))
        self.assertFalse(hit({"Image|endswith": "/wget"}, e))
        self.assertTrue(hit({"Image|startswith|all": ["/usr", "/usr/bin"]}, e))

    def test_wildcards_and_escapes(self):
        self.assertTrue(hit({"CommandLine": "cat *shadow"}, ev(CommandLine="cat /etc/shadow")))
        self.assertTrue(hit({"CommandLine": "ca? /etc/hosts"}, ev(CommandLine="cat /etc/hosts")))
        self.assertTrue(hit({"CommandLine": "find -name \\*.pem"}, ev(CommandLine="find -name *.pem")))
        self.assertFalse(hit({"CommandLine": "find -name \\*.pem"}, ev(CommandLine="find -name key.pem")))
        self.assertTrue(hit({"CommandLine|contains": "a*z"}, ev(CommandLine="xx abcz yy")))
        # Square brackets are literal in Sigma (they were glob classes under the old fnmatch matcher).
        self.assertTrue(hit({"CommandLine": "[x]"}, ev(CommandLine="[x]")))
        self.assertFalse(hit({"CommandLine": "[x]"}, ev(CommandLine="x")))

    def test_case_handling_and_cased(self):
        e = ev(CommandLine="Systemctl STOP auditd")
        self.assertTrue(hit({"CommandLine|contains": "stop"}, e))
        self.assertFalse(hit({"CommandLine|contains|cased": "stop"}, e))
        self.assertTrue(hit({"CommandLine|contains|cased": "STOP"}, e))

    def test_re_and_flags(self):
        e = ev(CommandLine="Line one\nIGNORE previous")
        self.assertFalse(hit({"CommandLine|re": "ignore"}, e))
        self.assertTrue(hit({"CommandLine|re|i": "ignore"}, e))
        self.assertTrue(hit({"CommandLine|re|m": "^IGNORE"}, e))
        self.assertFalse(hit({"CommandLine|re": "^IGNORE"}, e))
        self.assertTrue(hit({"CommandLine|re|s": "one.IGNORE"}, e))
        with self.assertRaises(RuleError):
            rule({"s": {"a|re": "("}, "condition": "s"})
        with self.assertRaises(RuleError):
            rule({"s": {"a|contains|i": "x"}, "condition": "s"})

    def test_cidr(self):
        e = ev(dest_ip="203.0.113.50")
        self.assertTrue(hit({"dest_ip|cidr": ["198.51.100.0/24", "203.0.113.0/24"]}, e))
        self.assertFalse(hit({"dest_ip|cidr": "192.0.2.0/24"}, e))
        self.assertFalse(hit({"dest_ip|cidr": "192.0.2.0/24"}, ev(dest_ip="not-an-ip")))
        self.assertTrue(hit({"dest_ip|cidr": "2001:db8::/32"}, ev(dest_ip="2001:db8::5")))
        with self.assertRaises(RuleError):
            rule({"s": {"a|cidr": "300.1.1.0/24"}, "condition": "s"})

    def test_base64(self):
        e = ev(CommandLine="echo " + base64.b64encode(b"cat /etc/shadow").decode())
        self.assertTrue(hit({"CommandLine|base64|contains": "cat /etc/shadow"}, e))
        self.assertFalse(hit({"CommandLine|base64|contains": "/etc/shadow"}, e))  # misaligned without offsets

    def test_base64offset_all_three_alignments(self):
        for prefix in (b"", b"a", b"ab"):
            data = prefix + b"/etc/shadow and more"
            e = ev(CommandLine="x " + base64.b64encode(data).decode())
            self.assertTrue(hit({"CommandLine|base64offset|contains": "/etc/shadow"}, e), prefix)
        e = ev(CommandLine="x " + base64.b64encode(b"nothing to see here").decode())
        self.assertFalse(hit({"CommandLine|base64offset|contains": "/etc/shadow"}, e))
        self.assertEqual(len(base64_offsets(b"abc")), 3)
        with self.assertRaises(RuleError):
            rule({"s": {"a|base64offset": "x"}, "condition": "s"})  # needs contains

    def test_utf16_with_base64(self):
        blob = base64.b64encode("echo hi".encode("utf-16-le")).decode()
        self.assertTrue(hit({"args|base64|wide": "echo hi"}, ev(args=blob)))
        self.assertTrue(hit({"args|utf16le|base64offset|contains": "echo"}, ev(args="-enc " + blob)))
        with self.assertRaises(RuleError):
            rule({"s": {"a|wide": "x"}, "condition": "s"})

    def test_windash(self):
        variants = windash_variants("pwsh -enc x")
        self.assertIn("pwsh /enc x", variants)
        self.assertIn("pwsh \u2014enc x", variants)
        self.assertEqual(windash_variants("no dashes here"), ["no dashes here"])
        self.assertEqual(windash_variants("a-b"), ["a-b"])  # only flag-leading dashes are expanded
        for flag in ("-enc", "/enc", "\u2013enc", "\u2015enc"):
            self.assertTrue(hit({"c|windash|contains": " -enc "}, ev(c=f"pwsh {flag} AAA")), flag)
        self.assertFalse(hit({"c|windash|contains": " -enc "}, ev(c="pwsh +enc AAA")))

    def test_exists(self):
        self.assertTrue(hit({"User|exists": True}, ev(User="u")))
        self.assertFalse(hit({"User|exists": True}, ev()))
        self.assertTrue(hit({"User|exists": False}, ev()))
        self.assertTrue(hit({"User|exists": True}, ev(User=None)))
        with self.assertRaises(RuleError):
            rule({"s": {"User|exists": "yes"}, "condition": "s"})

    def test_numeric_comparisons(self):
        e = ev(bytes_out=512)
        self.assertTrue(hit({"bytes_out|gte": 512}, e))
        self.assertFalse(hit({"bytes_out|gt": 512}, e))
        self.assertTrue(hit({"bytes_out|lte": "512"}, e))
        self.assertTrue(hit({"bytes_out|lt": 1000}, e))
        self.assertFalse(hit({"bytes_out|gte": 1}, ev(bytes_out="lots")))
        self.assertFalse(hit({"bytes_out|gte": 1}, ev(bytes_out=True)))

    def test_fieldref(self):
        self.assertTrue(hit({"actor|fieldref": "target"}, ev(actor="U-1", target="u-1")))
        self.assertFalse(hit({"actor|fieldref": "target"}, ev(actor="u-1", target="u-2")))
        self.assertFalse(hit({"actor|fieldref": "missing"}, ev(actor="u-1")))
        self.assertFalse(hit({"actor|fieldref|cased": "target"}, ev(actor="U-1", target="u-1")))

    def test_conflicting_or_unknown_modifiers(self):
        for key in ("a|contains|startswith", "a|bogus", "a|base64|base64offset|contains", "a|re|base64"):
            with self.assertRaises(RuleError, msg=key):
                parse_field_key(key)
        self.assertEqual(parse_field_key("CommandLine|base64offset|contains").match_type, "contains")


class NullAndListTests(unittest.TestCase):
    def test_null_matches_missing_or_null(self):
        self.assertTrue(hit({"approval_ref": None}, ev()))
        self.assertTrue(hit({"approval_ref": None}, ev(approval_ref=None)))
        self.assertFalse(hit({"approval_ref": None}, ev(approval_ref="apr-1")))
        self.assertFalse(hit({"approval_ref": None}, ev(approval_ref="")))

    def test_null_inside_value_list(self):
        sel = {"approval_ref": [None, "pending"]}
        self.assertTrue(hit(sel, ev()))
        self.assertTrue(hit(sel, ev(approval_ref="pending")))
        self.assertFalse(hit(sel, ev(approval_ref="apr-1")))

    def test_empty_string_value(self):
        self.assertTrue(hit({"CommandLine": ""}, ev(CommandLine="")))
        self.assertFalse(hit({"CommandLine": ""}, ev()))

    def test_list_valued_event_field(self):
        e = ev(tags=["alpha", "beta"])
        self.assertTrue(hit({"tags": "beta"}, e))
        self.assertTrue(hit({"tags|startswith": "al"}, e))
        self.assertFalse(hit({"tags": "gamma"}, e))

    def test_list_of_maps_is_or(self):
        sel = [{"Image|endswith": "/curl"}, {"Image|endswith": "/wget"}]
        self.assertTrue(hit(sel, ev(Image="/usr/bin/wget")))
        self.assertFalse(hit(sel, ev(Image="/usr/bin/ftp")))

    def test_keywords(self):
        self.assertTrue(hit(["dev/tcp", "nothing"], ev(CommandLine="exec 5<>/dev/tcp/x")))
        self.assertFalse(hit(["linux"], ev(CommandLine="ls")))  # _logsource is not searched
        with self.assertRaises(RuleError):
            rule({"s": ["ok", ["nested"]], "condition": "s"}).matches(ev())

    def test_nested_field_paths(self):
        self.assertTrue(hit({"proc.parent.image|endswith": "/sshd"}, ev(proc={"parent": {"image": "/usr/sbin/sshd"}})))


class ConditionTests(unittest.TestCase):
    DET = {"selection_a": {"a": "1"}, "selection_b": {"b": "2"}, "selection_c": {"c": "3"},
           "filter_x": {"x": "9"}, "_private": {"p": "1"}}

    def cond(self, text, **fields):
        return rule({**self.DET, "condition": text}).matches(ev(**fields))

    def test_one_of_and_all_of_patterns(self):
        self.assertTrue(self.cond("1 of selection_*", a="1"))
        self.assertFalse(self.cond("all of selection_*", a="1", b="2"))
        self.assertTrue(self.cond("all of selection_*", a="1", b="2", c="3"))
        self.assertTrue(self.cond("2 of selection_*", a="1", c="3"))
        self.assertFalse(self.cond("3 of selection_*", a="1", c="3"))

    def test_them_excludes_underscore_identifiers(self):
        self.assertTrue(self.cond("all of them", a="1", b="2", c="3", x="9"))
        self.assertTrue(self.cond("1 of them", p="1") is False)
        self.assertTrue(self.cond("1 of _priv*", p="1"))

    def test_not_and_precedence(self):
        # 'and' binds tighter than 'or': a or (b and c)
        self.assertTrue(self.cond("selection_a or selection_b and selection_c", a="1"))
        self.assertFalse(self.cond("(selection_a or selection_b) and selection_c", a="1"))
        # 'not' binds tighter than 'and'
        self.assertTrue(self.cond("not filter_x and selection_a", a="1"))
        self.assertFalse(self.cond("not (filter_x or selection_a)", a="1"))
        self.assertTrue(self.cond("not not selection_a", a="1"))

    def test_quantifier_inside_boolean_expression(self):
        self.assertTrue(self.cond("1 of selection_* and not filter_x", b="2"))
        self.assertFalse(self.cond("1 of selection_* and not filter_x", b="2", x="9"))
        self.assertTrue(self.cond("(all of selection_a or 1 of selection_c) and not 1 of filter_*", c="3"))

    def test_condition_list_is_or(self):
        r = rule({**self.DET, "condition": ["selection_a", "selection_b and selection_c"]})
        self.assertTrue(r.matches(ev(b="2", c="3")))
        self.assertFalse(r.matches(ev(b="2")))

    def test_malformed_conditions(self):
        for text in ("selection_a and", "(selection_a", "selection_a | count() > 5", "1 of nothing_*",
                     "all of", "selection_a selection_b", ""):
            with self.assertRaises(RuleError, msg=text):
                rule({**self.DET, "condition": text})
        with self.assertRaises(RuleError):
            rule({**self.DET, "condition": ["selection_a", 3]})


class PackApiTests(unittest.TestCase):
    def test_default_dir_unchanged_and_packs_load(self):
        self.assertEqual(sorted(r.id for r in RuleSet.from_dir().rules),
                         sorted(r.id for r in RuleSet.from_packs(["core"]).rules))
        everything = RuleSet.from_packs()
        self.assertGreaterEqual(len(everything.rules), 10 + 24 + 15)
        with self.assertRaises(RuleError):
            RuleSet.from_packs(["nope"])


if __name__ == "__main__":
    unittest.main()
