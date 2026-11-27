import unittest

from agentproof.monitoring import AuditChain, FixedClock, IncidentManager, IncidentRule, Metrics


class MetricsTests(unittest.TestCase):
    def test_counters_monotonic(self):
        m = Metrics()
        m.inc("a")
        m.inc("a", 2)
        self.assertEqual(m.snapshot()["counters"]["a"], 3)
        with self.assertRaises(ValueError):
            m.inc("a", -1)


class IncidentTests(unittest.TestCase):
    def test_threshold_opens_single_incident_and_runs_hook(self):
        audit = AuditChain(clock=FixedClock())
        mgr = IncidentManager(audit, [IncidentRule("R1", ("bad.thing",), 2, "high", True)])
        fired = []
        mgr.add_hook(fired.append)
        audit.append("bad.thing", security=True)
        self.assertEqual(mgr.open_incidents(), [])
        audit.append("bad.thing", security=True)
        audit.append("bad.thing", security=True)
        self.assertEqual(len(mgr.open_incidents()), 1)
        self.assertEqual(len(fired), 1)
        self.assertTrue(fired[0].engage_kill_switch)

    def test_non_security_events_ignored_and_resolve(self):
        audit = AuditChain(clock=FixedClock())
        mgr = IncidentManager(audit, [IncidentRule("R1", ("x",), 1, "low")])
        audit.append("x", security=False)
        self.assertEqual(mgr.open_incidents(), [])
        audit.append("x", security=True)
        inc = mgr.open_incidents()[0]
        mgr.resolve(inc.incident_id, "handled")
        self.assertEqual(mgr.open_incidents(), [])


if __name__ == "__main__":
    unittest.main()
