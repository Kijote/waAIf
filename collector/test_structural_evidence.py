import json
import unittest
from structural_evidence import project_structure


class StructuralTests(unittest.TestCase):
    def test_structure_without_values(self):
        key = b"k"*32
        raw = {"private-field": [{"unknown": "private-value", "password": "secret"}]}
        result = project_structure(json.dumps(raw).encode(), key)
        serialized = json.dumps(result)
        for value in ("private-field", "private-value", "password", "secret", "unknown"):
            self.assertNotIn(value, serialized)
        self.assertEqual([n["type"] for n in result["nodes"]], ["object", "array", "object", "string"])
        self.assertEqual(result, project_structure(json.dumps(raw).encode(), key))
        self.assertNotEqual(result, project_structure(json.dumps(raw).encode(), b"z"*32))

    def test_limits(self):
        for raw in (b'['*14+b'0'+b']'*14, json.dumps([0]*512).encode(),
                    b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":1e999}', b'x'*16385):
            with self.assertRaises(ValueError):
                project_structure(raw, b"k"*32)
