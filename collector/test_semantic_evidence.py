import json
import unittest
from semantic_evidence import project


class SemanticEvidenceTests(unittest.TestCase):
    def test_relationships_and_privacy(self):
        key = b"k" * 32
        raw = {"actor_id": 123, "target_id": 456, "requested_role": "administrator",
               "password": "synthetic-secret", "email": "synthetic@example.test",
               "nested": {"token": "synthetic-token"}}
        result = project(json.dumps(raw).encode(), key)
        self.assertFalse(result["same_principal"])
        self.assertEqual(result["requested_role"], "administrator")
        self.assertEqual(result["unknown_field_count"], 3)
        self.assertNotIn("synthetic", json.dumps(result))
        raw["target_id"] = 123
        second = project(json.dumps(raw).encode(), key)
        self.assertTrue(second["same_principal"])
        self.assertEqual(second["actor_ref"], result["actor_ref"])
        self.assertNotEqual(project(json.dumps(raw).encode(), b"z"*32)["actor_ref"], result["actor_ref"])

    def test_unknown_and_invalid(self):
        key = b"k"*32
        self.assertEqual(project(b'{"actor_id":1,"target_id":2,"requested_role":"secret"}', key)["requested_role"], "unknown")
        for raw in (b'{"actor_id":1,"actor_id":2,"target_id":3}', b'[]', b'x'*16385):
            with self.assertRaises(ValueError):
                project(raw, key)
