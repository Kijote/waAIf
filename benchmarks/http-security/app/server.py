from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import time
from urllib.parse import urlsplit

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlsplit(self.path).path
        status = 200 if path in ("/", "/health", "/api/items") else 404
        payload = json.dumps({"path": path, "ok": status == 200}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        if self.path != "/api/items" or not 0 < size <= 16384:
            self.send_error(400)
            return
        try:
            raw = self.rfile.read(size)
            if self.headers.get_content_type() == "application/json":
                json.loads(raw)
            elif self.headers.get_content_type() not in ("application/xml", "application/x-www-form-urlencoded", "multipart/form-data"):
                raise ValueError("unsupported fixture")
        except ValueError:
            self.send_error(400)
            return
        self.send_response(204)
        self.end_headers()

    def log_message(self, format, *args):
        pass

ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
