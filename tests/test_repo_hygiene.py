"""Repository-level checks: ownership headers and publish hygiene (owned by QualityGate)."""

import os
import re
import unittest

from agentproof.conformance import scan_text

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT, "src", "agentproof")
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", "runs", "build", "dist", ".venv", "tests"}
TEXT_EXT = {".py", ".md", ".json", ".yml", ".yaml", ".toml", ".txt", ".cfg", ""}


def repo_files():
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.endswith(".egg-info")
                   and (not d.startswith(".") or d == ".github")]
        for name in files:
            if os.path.splitext(name)[1] in TEXT_EXT:
                yield os.path.join(base, name)


def packages():
    return sorted(d for d in os.listdir(PKG) if os.path.isfile(os.path.join(PKG, d, "__init__.py")))


def owner_of(package):
    with open(os.path.join(PKG, package, "__init__.py"), encoding="utf-8") as fh:
        m = re.search(r"Owner role: (\w+)", fh.read())
    return m.group(1) if m else None


class OwnershipTests(unittest.TestCase):
    def test_exactly_twenty_modules_with_distinct_owners(self):
        owners = {p: owner_of(p) for p in packages()}
        self.assertEqual(len(owners), 20, owners)
        self.assertNotIn(None, owners.values())
        self.assertEqual(len(set(owners.values())), 20)

    def test_every_source_file_declares_its_owner(self):
        for p in packages():
            for base, _, files in os.walk(os.path.join(PKG, p)):
                for name in files:
                    if name.endswith(".py"):
                        with open(os.path.join(base, name), encoding="utf-8") as fh:
                            self.assertIn(f"Owner role: {owner_of(p)}", fh.read(), os.path.join(base, name))

    def test_contributors_table_matches_code(self):
        with open(os.path.join(ROOT, "CONTRIBUTORS.md"), encoding="utf-8") as fh:
            table = fh.read()
        for p in packages():
            self.assertRegex(table, rf"`agentproof\.{p}`.*\| *{owner_of(p)} *\|", p)


class PublishHygieneTests(unittest.TestCase):
    def test_no_internal_paths_or_private_markers(self):
        pattern = re.compile(r"(/work" r"space/|/home/|C:\\\\Users|BEGIN (RSA|OPENSSH) PRIVATE KEY|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})")
        for path in repo_files():
            with open(path, encoding="utf-8", errors="ignore") as fh:
                self.assertIsNone(pattern.search(fh.read()), path)

    def test_only_documentation_ips_and_no_emails_outside_tests(self):
        allowed_secret_files = {"controls.py", "SECURITY.md"}
        for path in repo_files():
            with open(path, encoding="utf-8", errors="ignore") as fh:
                problems = scan_text(fh.read())
            if os.path.basename(path) in allowed_secret_files:
                problems = [p for p in problems if p != "planted fake secret present"]
            self.assertEqual(problems, [], path)


if __name__ == "__main__":
    unittest.main()
