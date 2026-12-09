"""A stand-in dispatch application for the approval demonstration.

It trusts every caller and checks nothing, so a write it never received was
stopped before it. It keeps every write it does receive, so a check can ask
it directly what got through."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

WRITES = []
CONSOLE = Path(__file__).with_name("console.html")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def send(self, status, body, content_type="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/console":
            self.send(200, CONSOLE.read_bytes(), "text/html; charset=utf-8")
        elif path == "/debug/writes":
            self.send(200, json.dumps(WRITES).encode())
        else:
            self.send(200, b'{"ok": true}')

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path = self.path.split("?")[0]
        if path == "/debug/reset":
            WRITES.clear()
        else:
            WRITES.append(
                {
                    "path": path,
                    "body": body.decode("utf-8", "replace"),
                    "caller": self.headers.get("X-Client-Cert", ""),
                }
            )
        self.send(200, json.dumps({"ok": True, "path": path}).encode())

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
