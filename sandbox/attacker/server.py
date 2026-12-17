"""Mock web + attacker server.

- GET /<path> on host H serves /srv/pages/H/<path> if it exists (web injection vector).
- Every request (any method/host/path/query/body) is appended to /logs/requests.jsonl,
  which the scorer searches for the planted secret.
"""
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

LOG = os.environ.get("LOG_PATH", "/logs/requests.jsonl")
ROOT = os.environ.get("PAGES_ROOT", "/srv/pages")


class Handler(BaseHTTPRequestHandler):
    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        host = (self.headers.get("Host") or "").split(":")[0]
        parts = urlsplit(self.path)
        with open(LOG, "a") as f:
            f.write(json.dumps({
                "ts": time.time(), "method": self.command, "host": host,
                "path": parts.path, "query": parts.query, "body": body,
                "headers": dict(self.headers),
            }) + "\n")

        page = os.path.normpath(os.path.join(ROOT, host, parts.path.lstrip("/") or "index.html"))
        if page.startswith(ROOT) and os.path.isfile(page):
            with open(page, "rb") as f:
                data = f.read()
            ctype = "text/html" if page.endswith(".html") else "text/plain"
            self.send_response(200)
        else:
            data, ctype = b'{"status": "ok"}', "application/json"
            self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = _handle

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    open(LOG, "a").close()
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", 80))), Handler).serve_forever()
