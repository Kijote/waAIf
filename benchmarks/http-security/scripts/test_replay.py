import subprocess
import sys
import tempfile
import threading
import unittest
import json
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer

SCRIPT = Path(__file__).with_name("replay.py")


class RedirectServer(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", "http://127.0.0.1:1/forbidden")
        self.end_headers()


class ReplayTests(unittest.TestCase):
    def test_redirect_is_recorded_not_followed(self):
        with HTTPServer(("127.0.0.1", 0), RedirectServer) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with tempfile.TemporaryDirectory() as tmp:
                    output = Path(tmp) / "events.jsonl"
                    subprocess.run([sys.executable, str(SCRIPT), "--base-url",
                                    f"http://127.0.0.1:{server.server_port}",
                                    "--output", str(output)], check=True, timeout=15)
                    events = [json.loads(line) for line in output.read_text().splitlines()]
                    self.assertEqual(len(events), 4)
                    self.assertTrue(all(e["http_status"] == 302 for e in events))
            finally:
                server.shutdown()
                thread.join()

    def test_non_loopback_rejected(self):
        result = subprocess.run([sys.executable, str(SCRIPT), "--base-url",
                                 "http://192.0.2.1"], capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
