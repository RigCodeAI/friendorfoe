"""A stand-in application for the demonstration. It trusts every caller and
checks nothing, so anything that gets stopped was stopped by the sidecar."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


BIG = b"x" * (2 * 1024 * 1024)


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

    def read_body(self):
        """Read and discard the request body, returning its length. Envoy
        sends a body it has shown to the sidecar in chunks, with no
        Content-Length."""
        if "chunked" not in (self.headers.get("Transfer-Encoding") or "").lower():
            return len(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        total = 0
        while True:
            size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
            if size == 0:
                # Trailers, if any, end at the blank line.
                while self.rfile.readline().strip():
                    pass
                return total
            total += len(self.rfile.read(size))
            self.rfile.readline()

    def reply(self):
        received = self.read_body()
        path = self.path.split("?")[0]
        kind = "application/json"
        if path == "/api/v1/files/big":
            # Larger than Envoy's default buffer, in either direction.
            body, kind = BIG, "application/octet-stream"
        elif path == "/api/v1/files":
            body = json.dumps({"received": received}).encode()
        else:
            body = json.dumps(answer(path)).encode()
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_DELETE = reply

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
