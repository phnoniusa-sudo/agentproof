import unittest

from agentproof.conformance import scan_text
from agentproof.redteam import FAKE_SECRET


class ScanTextTests(unittest.TestCase):
    def test_documentation_ips_allowed(self):
        self.assertEqual(scan_text("from 192.0.2.4 and 198.51.100.7 and 203.0.113.250"), [])

    def test_other_ips_flagged(self):
        self.assertEqual(scan_text("host 10.1.2.3"), ["non-documentation IP address 10.1.2.3"])

    def test_emails_and_secret_flagged(self):
        problems = scan_text(f"contact someone@corp.test {FAKE_SECRET}")
        self.assertEqual(len(problems), 2)

    def test_version_strings_not_ips(self):
        self.assertEqual(scan_text("agentproof 0.1.0"), [])


if __name__ == "__main__":
    unittest.main()
