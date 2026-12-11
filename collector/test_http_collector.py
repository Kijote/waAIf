import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from http_collector import initialize, ingest


class CollectorTests(unittest.TestCase):
    def test_restart_partial_duplicate_and_privacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "access.jsonl"
            database = Path(tmp) / "events.db"
            row = {"request_id": "a"*32, "timestamp": "2026-12-11T10:00:00-03:00",
                   "request_method": "GET", "status": 200, "request_time": 0.01,
                   "bytes_sent": 100, "uri": "/secret", "remote_addr": "192.0.2.1"}
            line = json.dumps(row).encode()
            log.write_bytes(line+b"\n"+line)
            with sqlite3.connect(database) as db:
                initialize(db)
                self.assertEqual(ingest(db, log, "test")["accepted"], 1)
            with log.open("ab") as stream:
                stream.write(b"\ninvalid\n")
            with sqlite3.connect(database) as db:
                self.assertEqual(ingest(db, log, "test"), {"accepted": 0, "invalid": 1, "duplicate": 1})
                self.assertEqual(db.execute("SELECT count(*) FROM events").fetchone()[0], 1)
                self.assertNotIn("uri", [r[1] for r in db.execute("PRAGMA table_info(events)")])
                log.write_bytes(b"")
                with self.assertRaises(RuntimeError):
                    ingest(db, log, "test")


if __name__ == "__main__":
    unittest.main()
