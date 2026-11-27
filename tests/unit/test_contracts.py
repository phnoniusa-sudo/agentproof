import unittest

from agentproof.contracts import (ContractError, SchemaValidator, canonical_json, is_valid, list_schemas,
                                  load_schema, sha256_hex, stable_id, validate)
from tests.helpers import scope_dict


class CanonicalTests(unittest.TestCase):
    def test_canonical_json_is_key_order_independent(self):
        self.assertEqual(canonical_json({"b": 1, "a": 2}), canonical_json({"a": 2, "b": 1}))

    def test_sha256_stable_and_hex(self):
        h = sha256_hex({"x": [1, 2]})
        self.assertEqual(h, sha256_hex({"x": [1, 2]}))
        self.assertRegex(h, r"^[0-9a-f]{64}$")

    def test_stable_id_deterministic_with_prefix(self):
        self.assertEqual(stable_id("scn", "a", 1), stable_id("scn", "a", 1))
        self.assertNotEqual(stable_id("scn", "a", 1), stable_id("scn", "a", 2))
        self.assertRegex(stable_id("fnd", "x"), r"^fnd-[0-9a-f]{12}$")


class CatalogTests(unittest.TestCase):
    def test_all_expected_schemas_ship(self):
        names = list_schemas()
        for expected in ("scope_manifest.v1", "tool_call.v1", "policy_decision.v1", "approval_record.v1",
                         "finding.v1", "telemetry_event.v1",
                         "registry_entry.v1", "scenario.v1"):
            self.assertIn(expected, names)

    def test_schemas_declare_draft_2020_12(self):
        for name in list_schemas():
            schema = load_schema(name.split(".v")[0])
            self.assertIn("2020-12", schema["$schema"])

    def test_unknown_schema_raises(self):
        with self.assertRaises(KeyError):
            load_schema("does_not_exist")

    def test_valid_scope_passes(self):
        self.assertTrue(is_valid("scope_manifest", scope_dict()))

    def test_scope_requires_synthetic_environment(self):
        with self.assertRaises(ContractError):
            validate("scope_manifest", scope_dict(environment="production"))

    def test_scope_rejects_non_documentation_cidr(self):
        bad = scope_dict()
        bad["targets"] = {"assets": ["kb"], "cidrs": ["10.0.0.0/8"]}
        self.assertFalse(is_valid("scope_manifest", bad))

    def test_finding_technique_id_pattern(self):
        finding = {"finding_id": "fnd-0123456789ab", "title": "x" * 5, "severity": "low", "confidence": 0.5,
                   "category": "detection-gap", "technique_ids": ["T1110"], "status": "open"}
        self.assertTrue(is_valid("finding", finding))
        finding["technique_ids"] = ["T11"]
        self.assertFalse(is_valid("finding", finding))

    def test_contract_error_lists_paths(self):
        try:
            validate("tool_call", {"call_id": "c-1"})
        except ContractError as exc:
            self.assertIn("/agent_id", str(exc))
        else:
            self.fail("expected ContractError")


class ValidatorTests(unittest.TestCase):
    def test_type_enum_and_bounds(self):
        v = SchemaValidator({"type": "object", "properties": {"n": {"type": "integer", "minimum": 1, "maximum": 3},
                                                              "e": {"enum": ["a", "b"]}}})
        self.assertTrue(v.is_valid({"n": 2, "e": "a"}))
        self.assertEqual(len(v.issues({"n": 9, "e": "z"})), 2)

    def test_bool_is_not_integer(self):
        self.assertFalse(SchemaValidator({"type": "integer"}).is_valid(True))

    def test_additional_properties_false(self):
        v = SchemaValidator({"type": "object", "properties": {"a": {}}, "additionalProperties": False})
        self.assertFalse(v.is_valid({"a": 1, "b": 2}))

    def test_one_of_and_any_of(self):
        v = SchemaValidator({"oneOf": [{"type": "string"}, {"type": "integer"}]})
        self.assertTrue(v.is_valid("x"))
        self.assertFalse(v.is_valid(1.5))
        self.assertTrue(SchemaValidator({"anyOf": [{"const": 1}, {"const": 2}]}).is_valid(2))

    def test_local_ref(self):
        v = SchemaValidator({"$defs": {"id": {"type": "string", "pattern": "^x"}}, "$ref": "#/$defs/id"})
        self.assertTrue(v.is_valid("xyz"))
        self.assertFalse(v.is_valid("abc"))

    def test_unique_items_and_formats(self):
        self.assertFalse(SchemaValidator({"type": "array", "uniqueItems": True}).is_valid([1, 1]))
        self.assertFalse(SchemaValidator({"type": "string", "format": "date-time"}).is_valid("yesterday"))
        self.assertFalse(SchemaValidator({"type": "string", "format": "sha256"}).is_valid("abc"))


if __name__ == "__main__":
    unittest.main()
