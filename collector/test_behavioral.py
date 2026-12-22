import unittest
from behavioral import BehavioralBaseline
from structural_evidence import project_structure

def evidence(raw):
    return {"policy": "structural", "projection": project_structure(raw, b"k"*32)}

class BehavioralTests(unittest.TestCase):
    def test_frozen_profiles(self):
        model = BehavioralBaseline(min_samples=20, min_frequency=.1)
        normal = evidence(b'{"item":1}')
        rare = evidence(b'{"item":[]}')
        unseen = evidence(b'{"item":true}')
        with self.assertRaises(ValueError):
            model.train("/items", "POST", normal)
        for _ in range(19):
            model.train("/items", "POST", normal, approved=True)
        model.train("/items", "POST", rare, approved=True)
        model.train("/other", "POST", rare, approved=True)
        model.freeze()
        self.assertEqual(model.evaluate("/items", "POST", normal)["state"], "typical")
        self.assertEqual(model.evaluate("/items", "POST", rare)["state"], "anomalous")
        self.assertEqual(model.evaluate("/items", "POST", unseen)["score"], 1)
        self.assertEqual(model.evaluate("/other", "POST", rare)["state"], "insufficient_baseline")
        self.assertEqual(model.evaluate("/items", "GET", normal)["state"], "insufficient_baseline")
        with self.assertRaises(ValueError):
            model.train("/items", "POST", unseen, approved=True)
