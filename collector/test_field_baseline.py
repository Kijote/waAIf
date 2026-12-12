import unittest
from field_baseline import FieldBaseline
from structural_evidence import project_structure

def evidence(raw):
    return {"policy": "structural", "projection": project_structure(raw, b"k"*32)}

class FieldTests(unittest.TestCase):
    def test_optional(self):
        model = FieldBaseline()
        for i in range(20):
            model.train("/items", "POST", evidence(b'{"item":1,"note":"x"}' if i < 5 else b'{"item":1}'), approved=True)
        model.freeze()
        for raw in (b'{"item":2}', b'{"item":2,"note":"y"}'):
            self.assertEqual(model.evaluate("/items", "POST", evidence(raw))["state"], "typical")
        for raw in (b'{"item":[]}', b'{}', b'{"item":2,"other":1}'):
            self.assertEqual(model.evaluate("/items", "POST", evidence(raw))["state"], "anomalous")
        self.assertEqual(model.evaluate("/other", "POST", evidence(b'{}'))["state"], "insufficient_baseline")
        with self.assertRaises(ValueError):
            model.train("/items", "POST", evidence(b'{}'), approved=True)
