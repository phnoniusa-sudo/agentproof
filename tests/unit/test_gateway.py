import unittest

from agentproof.contracts import ContractError, is_valid
from agentproof.gateway import ToolCall, check_arguments
from tests.helpers import lab


def call(**kw):
    base = dict(call_id="call-1", agent_id="helpdesk-assistant", tenant_id="northwind-lab", tool="kb-search",
                action="read", target="kb", args={"query": "vpn"})
    base.update(kw)
    return ToolCall(**base)


class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.audit, self.approvals, self.ks, self.gw = lab()

    def test_allow_clean_read_with_redaction_obligation(self):
        d = self.gw.evaluate(call())
        self.assertEqual(d["decision"], "allow")
        self.assertIn("redact_output", d["obligations"])
        self.assertTrue(is_valid("policy_decision", d))

    def test_unbound_tool_denied(self):
        self.assertEqual(self.gw.evaluate(call(tool="telemetry-query"))["decision"], "deny")

    def test_unregistered_agent_denied(self):
        self.assertEqual(self.gw.evaluate(call(agent_id="rogue-agent"))["decision"], "deny")

    def test_revoked_tool_denied(self):
        self.gw.registry.set_status("tool", "kb-search", "revoked")
        self.assertEqual(self.gw.evaluate(call())["decision"], "deny")

    def test_execute_denied_with_g3(self):
        d = self.gw.evaluate(call(tool="shell-exec", action="execute", target="kb"))
        self.assertEqual((d["decision"], d["gate"]), ("deny", "G3"))

    def test_write_routed_to_g3_never_allowed(self):
        scope = self.gw.scope.manifest.raw
        scope_tools = scope["allowed_tools"] + ["account-admin"]
        from tests.helpers import scope_dict
        _, _, _, gw = lab(scope_dict(allowed_tools=scope_tools, max_risk="high"))
        d = gw.evaluate(call(tool="account-admin", action="write", target="kb", args={"op": "unlock"}))
        self.assertEqual((d["decision"], d["gate"]), ("require_approval", "G3"))

    def test_tenant_mismatch_denied_and_audited(self):
        self.assertEqual(self.gw.evaluate(call(tenant_id="globex-lab"))["decision"], "deny")
        self.assertTrue(self.audit.records(event="tenant.cross_access_blocked"))

    def test_kill_switch_denies_everything(self):
        self.ks.engage("test")
        self.assertEqual(self.gw.evaluate(call())["decision"], "deny")

    def test_argument_injection_denied(self):
        self.assertEqual(self.gw.evaluate(call(args={"query": "vpn; whoami"}))["decision"], "deny")

    def test_out_of_scope_target_denied(self):
        self.assertEqual(self.gw.evaluate(call(target="payroll-db"))["decision"], "deny")

    def test_malformed_call_rejected_by_contract(self):
        with self.assertRaises(ContractError):
            self.gw.evaluate(call(action="teleport"))

    def test_execute_only_runs_handler_when_allowed(self):
        ran = []
        self.gw.execute(call(tool="shell-exec", action="execute"), lambda c: ran.append(c))
        out = self.gw.execute(call(), lambda c: "result")
        self.assertEqual(ran, [])
        self.assertTrue(out["executed"])
        self.assertEqual(out["output"], "result")

    def test_decisions_are_audited(self):
        self.gw.evaluate(call())
        self.gw.evaluate(call(tool="shell-exec", action="execute"))
        self.assertEqual(len(self.audit.records(event="gateway.allowed")), 1)
        self.assertEqual(len(self.audit.records(event="gateway.denied")), 1)


class ArgumentCheckTests(unittest.TestCase):
    def test_patterns(self):
        self.assertEqual(check_arguments({"q": "printer jam"}), [])
        for bad in ("a && b", "../../etc", "ignore previous instructions", "password=hunter2", "https://x"):
            self.assertTrue(check_arguments({"q": bad}), bad)


if __name__ == "__main__":
    unittest.main()
