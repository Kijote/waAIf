import unittest
from evidence_fidelity import assess

class FidelityTests(unittest.TestCase):
    def test_levels(self):
        def run(body, ct="application/json"):
            return assess(body,key=b"k"*32,method="POST",headers=[("Content-Type",ct)])
        self.assertEqual(run("")["fidelity"],"F0")
        self.assertEqual(run("x"*16385)["fidelity"],"F0")
        self.assertEqual(run("bad\ufffd")["fidelity"],"F0")
        self.assertEqual(run("plain","text/plain")["fidelity"],"F1")
        self.assertEqual(run("{broken")["fidelity"],"F1")
        result=run('{"item":1,"password":"synthetic-private"}')
        self.assertEqual(result["fidelity"],"F2")
        self.assertNotIn("synthetic-private",repr(result))
        self.assertNotIn("password",repr(result))
        self.assertEqual(run("item=1","application/x-www-form-urlencoded")["fidelity"],"F2")
