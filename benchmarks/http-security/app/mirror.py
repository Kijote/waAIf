"""Synthetic lab only: bounded raw request copies on private Docker network."""
import base64
import json
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            size=int(self.headers.get("Content-Length","0"))
            rid=self.headers.get("X-Request-ID","")
            if not 0<size<=16384 or not re.fullmatch("[0-9a-f]{32}",rid):
                raise ValueError()
            raw=self.rfile.read(size)
            if len(raw)!=size:
                raise ValueError()
            print(json.dumps({"request_id":rid,"body_b64":base64.b64encode(raw).decode(),"content_type":self.headers.get("Content-Type","")}),flush=True)
            self.send_response(204)
        except ValueError:
            self.send_response(400)
        self.end_headers()
    def log_message(self,*args):
        pass

HTTPServer(("0.0.0.0",8081),Handler).serve_forever()
