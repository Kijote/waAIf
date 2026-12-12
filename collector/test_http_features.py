import unittest
from http_normalization import normalize
from http_features import features

class FeatureTests(unittest.TestCase):
    def test_formats(self):
        for media, body, fmt in [("application/json",b'{"item":1}',"json"),
                                 ("application/x-www-form-urlencoded",b"item=1&item=2","form")]:
            e = normalize(key=b"k"*32, method="POST", query=b"x=1&x=2",
                          headers=[("Content-Type",media)], body=body)
            f = features(e)
            self.assertEqual(f["body_state"],"parsed")
            self.assertTrue(any(n["path"][:2] == ["body",fmt] for n in f["nodes"]))
            self.assertEqual(len({tuple(n["path"]) for n in f["nodes"]}),len(f["nodes"]))
            self.assertEqual(next(n["count"] for n in f["nodes"] if n["path"]==["query","duplicates"]),1)

    def test_unsupported(self):
        e = normalize(key=b"k"*32, method="POST", headers=[("Content-Type","application/octet-stream")],body=b"<x/>")
        self.assertEqual(features(e)["body_state"],"unsupported")
