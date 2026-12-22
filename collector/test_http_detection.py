import unittest
from http_detection import HTTPDetector

class HTTPDetectionTests(unittest.TestCase):
    def test_formats(self):
        cases = [
            ("application/json",b'{"item":1}',b'{"item":[]}'),
            ("application/x-www-form-urlencoded",b"item=1",b"other=1"),
            ("application/xml",b"<item>1</item>",b"<other>1</other>"),
            ("multipart/form-data; boundary=a",
             b'--a\r\nContent-Disposition: form-data; name="item"\r\n\r\n1\r\n--a--\r\n',
             b'--a\r\nContent-Disposition: form-data; name="other"\r\n\r\n1\r\n--a--\r\n')]
        for media,normal,changed in cases:
            with self.subTest(media=media):
                m=HTTPDetector(b"k"*32)
                headers=[("Content-Type",media),("Cookie","session=private")]
                args=("/items/{id}","POST","/items/123",b"x=1",headers)
                for _ in range(20):
                    m.train(*args,normal,approved=True)
                m.freeze()
                self.assertEqual(m.evaluate(*args,normal)["state"],"typical")
                self.assertEqual(m.evaluate(*args,changed)["state"],"anomalous")
                self.assertEqual(m.evaluate("/items/{id}","POST","/items/456",b"x=2",headers,normal)["state"],"typical")
                self.assertEqual(m.evaluate("/items/{id}","POST","/items/456",b"y=2",headers,normal)["state"],"anomalous")
                self.assertEqual(m.evaluate("/items/{id}","POST","/items/456",b"",[("Content-Type","application/octet-stream")],b"x")["state"],"unsupported_or_invalid_body")
