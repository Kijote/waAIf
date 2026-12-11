import unittest
import json
from http_normalization import normalize

class NormalizationTests(unittest.TestCase):
    def run_adapter(self, **kwargs):
        return normalize(key=b"k"*32, method="POST", **kwargs)

    def test_form_and_query(self):
        result = self.run_adapter(query=b"q=private&x=1&x=2",
            headers=[("Content-Type","application/x-www-form-urlencoded"),("Authorization","Bearer private"),("Cookie","session=private")],
            body=b"item=123&password=private")
        self.assertEqual(result["body"]["format"], "form")
        self.assertEqual(len(result["body"]["projection"]["fields"]), 1)
        self.assertEqual(result["query"]["duplicate_count"], 1)
        self.assertEqual(result["cookie_header_count"], 1)
        self.assertNotIn("private", json.dumps(result))
        self.assertEqual(len(result["header_refs"]), 1)

    def test_json(self):
        result = self.run_adapter(headers=[("Content-Type","application/json")], body=b'{"item":1}')
        self.assertEqual(result["body"]["format"], "json")

    def test_invalid_and_unsupported(self):
        for body, media, state in [(b"x=%GG","application/x-www-form-urlencoded","invalid"),
                                   (b"x","application/octet-stream","unsupported"),
                                   (b'{"x":1,"x":2}',"application/json","invalid")]:
            self.assertEqual(self.run_adapter(headers=[("Content-Type",media)],body=body)["body"]["state"],state)
        self.assertEqual(self.run_adapter(headers=[("Content-Type","application/json")]*2,body=b"{}")["body"]["state"],"ambiguous_content_type")
        with self.assertRaises(ValueError):
            self.run_adapter(query=b"x=%GG")
        with self.assertRaises(ValueError):
            self.run_adapter(body=b"x"*16385)
