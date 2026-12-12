"""Measure preservation of one synthetic relation, not attack detection accuracy."""
import json
import unittest
from semantic_evidence import project


class SemanticComparison(unittest.TestCase):
    def test_information_preservation(self):
        cases = [(1, 1, "viewer"), (1, 2, "viewer"),
                 (2, 2, "administrator"), (2, 1, "administrator")]
        metadata = []
        semantic = []
        expected = []
        for actor, target, role in cases:
            raw = {"actor_id": actor, "target_id": target, "requested_role": role}
            metadata.append(("POST", 200))
            evidence = project(json.dumps(raw).encode(), b"t"*32)
            semantic.append((evidence["same_principal"], evidence["requested_role"]))
            expected.append((actor == target, role))
        self.assertEqual(len(set(metadata)), 1)
        self.assertEqual(semantic, expected)
        self.assertEqual(len(set(semantic)), 4)
