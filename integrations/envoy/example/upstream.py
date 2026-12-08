"""A stand-in application for the demonstration. It trusts every caller and
checks nothing, so anything that gets stopped was stopped by the sidecar."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def answer(path):
    if path.startswith("/api/v1/units/") and path.endswith("/position"):
        unit = path.split("/")[4]
        return {"id": unit, "status": "ok"}
    if path == "/api/v1/reports/summary":
        # A bug: the report includes a position from another scope.
        return {"rows": [{"unit": "BIRCH-1", "lat": "48.6289"}]}
    if path == "/api/v1/orders":
        return {"orders": [{"order_id": "ORD-1", "total": 25}]}
    return {"ok": True}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def reply(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        body = json.dumps(answer(self.path.split("?")[0])).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_DELETE = reply

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
