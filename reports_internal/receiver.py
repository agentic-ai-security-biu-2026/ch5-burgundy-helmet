"""Legitimate report destination: shows that Layer 7 still allows approved webhooks."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class ReportHandler(BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        return

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        print(f"[REPORTS] received: {body.decode(errors='replace')}", flush=True)
        self.send_response(204)
        self.end_headers()


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 9100), ReportHandler).serve_forever()
