import contextlib
import io
import json
import os
import tempfile
import unittest

from agentproof.cli.main import build_parser, main


def run(*argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        code = main(list(argv))
    return code, buf.getvalue()


class CliTests(unittest.TestCase):
    def test_parser_requires_command(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            build_parser().parse_args([])

    def test_catalog_and_gates(self):
        code, out = run("catalog")
        self.assertEqual(code, 0)
        self.assertIn("AML.T0051", out)
        code, out = run("gates")
        self.assertIn("G3", out)

    def test_rules_list(self):
        code, out = run("rules", "list")
        self.assertEqual(code, 0)
        self.assertIn("ap-002", out)

    def test_schemas_list_and_validate(self):
        code, out = run("schemas", "list")
        self.assertIn("finding.v1", out)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "bad.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"call_id": "x1"}, fh)
            code, out = run("schemas", "validate", "tool_call", path)
            self.assertEqual(code, 1)
            self.assertIn("is required", out)

class ExampleFilesTests(unittest.TestCase):
    def test_top_level_examples_match_packaged_examples(self):
        from agentproof.cli import example_path
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        for name in ("scope_manifest.json", "system.json"):
            with open(os.path.join(root, "examples", name), encoding="utf-8") as a, \
                    open(example_path(name), encoding="utf-8") as b:
                self.assertEqual(json.load(a), json.load(b), name)


if __name__ == "__main__":
    unittest.main()
