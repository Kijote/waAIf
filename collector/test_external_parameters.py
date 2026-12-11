import hashlib
import unittest
from external_parameters import parameter_projection, digest_status

class ExternalParameterTests(unittest.TestCase):
    def test_projection(self):
        state, result = parameter_projection('{"item":1,"password":"private-value"}', b"k"*32)
        self.assertEqual(state, "parsed")
        self.assertNotIn("private-value", repr(result))
        self.assertNotIn("password", repr(result))
        self.assertEqual(parameter_projection("invalid", b"k"*32)[0], "invalid")
        self.assertEqual(parameter_projection(None, b"k"*32)[0], "unavailable")

    def test_digest(self):
        digest = hashlib.sha1(b"example").hexdigest()
        self.assertEqual(digest_status("example", digest), "representation_match")
        self.assertEqual(digest_status("other", digest), "representation_mismatch")
        self.assertEqual(digest_status("example", "bad"), "invalid_digest")
