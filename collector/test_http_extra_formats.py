import unittest
import json
from http_normalization import normalize
from http_features import features

class ExtraFormatsTests(unittest.TestCase):
    def project(self, media, body):
        return normalize(key=b"k"*32, method="POST", headers=[("Content-Type",media)],body=body)

    def test_xml(self):
        e = self.project("application/xml",b'<root a="private"><child>private</child></root>')
        self.assertEqual(e["body"]["format"],"xml")
        self.assertNotIn("private",json.dumps(e))
        self.assertTrue(any(n["path"][:2]==["body","xml"] for n in features(e)["nodes"]))
        for raw in (b"<!DOCTYPE root><root/>",b"<root>",b"<a>"*14+b"</a>"*14):
            self.assertEqual(self.project("application/xml",raw)["body"]["state"],"invalid")

    def test_multipart(self):
        raw = (b'--abc\r\nContent-Disposition: form-data; name="item"\r\n\r\nprivate\r\n'
               b'--abc\r\nContent-Disposition: form-data; name="upload"; filename="private.txt"\r\n\r\nprivate\r\n--abc--\r\n')
        e = self.project("multipart/form-data; boundary=abc",raw)
        self.assertEqual(e["body"]["format"],"multipart")
        self.assertEqual([n["type"] for n in e["body"]["projection"]["nodes"]],["string","file"])
        self.assertNotIn("private",json.dumps(e))
        self.assertTrue(any(n["path"][:2]==["body","multipart"] for n in features(e)["nodes"]))
        self.assertEqual(self.project("multipart/form-data; boundary=wrong",raw)["body"]["state"],"invalid")
