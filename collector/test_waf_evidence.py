import unittest
from waf_evidence import join


class EvidenceTests(unittest.TestCase):
    def test_join(self):
        key = "a" * 32
        access = [{"request_id": key, "status": 200}]
        audit = [{"transaction": {"request": {"headers": {"X-Request-ID": key, "Authorization": "secret"}},
                                 "messages": [{"details": {"ruleId": "123", "data": "secret"}}]}}]
        self.assertEqual(list(join(access, audit)), [{"request_id": key, "status": 200, "rule_ids": ["123"]}])
        with self.assertRaises(ValueError):
            list(join(access, audit * 2))
        with self.assertRaises(ValueError):
            list(join(access, []))
