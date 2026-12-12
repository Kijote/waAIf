import json
import sqlite3
import unittest
from evidence_pipeline import ingest, structural_signature


class PipelineTests(unittest.TestCase):
    def test_pipeline(self):
        with sqlite3.connect(":memory:") as db:
            key = b"k"*32
            normal = ingest(db, "a"*32, b'{"item":1,"token":"private"}', key, "structural")
            same = ingest(db, "b"*32, b'{"item":2,"token":"different"}', key, "structural")
            changed = ingest(db, "c"*32, b'{"item":[]}', key, "structural")
            self.assertEqual(structural_signature(normal), structural_signature(same))
            self.assertNotEqual(structural_signature(normal), structural_signature(changed))
            stored = json.dumps(db.execute("SELECT document FROM evidence").fetchall())
            self.assertNotIn("private", stored)
            self.assertNotIn("different", stored)
            self.assertNotIn("item", stored)
            with self.assertRaises(sqlite3.IntegrityError):
                ingest(db, "a"*32, b'{}', key)
            with self.assertRaises(ValueError):
                ingest(db, "d"*32, b'{}', key, "raw")
            self.assertEqual(db.execute("SELECT count(*) FROM evidence").fetchone()[0], 3)

    def test_default_metadata(self):
        with sqlite3.connect(":memory:") as db:
            self.assertEqual(ingest(db, "a"*32, b'private', b"k"*32),
                             {"policy": "metadata", "schema_version": 1})
