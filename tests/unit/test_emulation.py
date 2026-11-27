import ipaddress
import os
import tempfile
import unittest

from agentproof.attackgen import ScenarioGenerator
from agentproof.contracts import is_valid
from agentproof.emulation import TelemetryGenerator, read_jsonl, write_jsonl
from agentproof.threatintel import default_catalog

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


class EmulationTests(unittest.TestCase):
    def setUp(self):
        self.gen = TelemetryGenerator(seed=1)
        self.gen.baseline(50)
        sg = ScenarioGenerator(default_catalog())
        for tid in self.gen.supported():
            self.gen.scenario(sg.for_technique(tid))

    def test_all_events_valid_and_synthetic(self):
        for e in self.gen.events:
            self.assertTrue(is_valid("telemetry_event", e), e)
            self.assertIs(e["synthetic"], True)

    def test_only_documentation_ips(self):
        for e in self.gen.events:
            for key in ("src_ip", "host"):
                if key in e:
                    self.assertTrue(any(ipaddress.ip_address(e[key]) in n for n in DOC_NETS))

    def test_only_reserved_domains(self):
        for e in self.gen.events:
            if e["event_type"] == "dns_query":
                self.assertTrue(e["query"].endswith(".example"))

    def test_deterministic_for_seed(self):
        other = TelemetryGenerator(seed=1)
        other.baseline(50)
        self.assertEqual(other.events[:50], self.gen.events[:50])

    def test_timestamps_monotonic_and_ids_unique(self):
        ts = [e["@timestamp"] for e in self.gen.events]
        self.assertEqual(ts, sorted(ts))
        self.assertEqual(len({e["_id"] for e in self.gen.events}), len(self.gen.events))

    def test_jsonl_round_trip(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.jsonl")
            self.assertEqual(write_jsonl(p, self.gen.events), len(self.gen.events))
            self.assertEqual(read_jsonl(p), self.gen.events)


if __name__ == "__main__":
    unittest.main()
