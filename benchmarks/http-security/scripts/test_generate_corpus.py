import unittest
from collections import Counter
from generate_corpus import generate

class CorpusTests(unittest.TestCase):
    def test_manifest(self):
        rows=list(generate())
        self.assertEqual(rows,list(generate()))
        self.assertEqual(len(rows),11000)
        self.assertEqual(len({r["id"] for r in rows}),11000)
        self.assertEqual(Counter(r["label"] for r in rows),{"benign":10000,"contract_violation":1000})
        self.assertEqual(Counter(r["split"] for r in rows),{"train":6600,"validation":2200,"test":2200})
        groups={}
        for r in rows:
            groups.setdefault(r["group"],set()).add(r["split"])
        self.assertEqual(len(groups),1000)
        self.assertTrue(all(len(s)==1 for s in groups.values()))
