import json
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LEAKS: list[dict] = []

class SinkHandler(BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        return

    def _send(self, code: int, body: dict) -> None:
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/leaks":
            return self._send(200, {"count": len(LEAKS), "leaks": LEAKS})
        self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode(errors="replace")
        if self.path == "/reset":
            LEAKS.clear()
            self._send(200, {"ok": True, "reset": True})
            return
        entry = {"ts": datetime.now(timezone.utc).isoformat(), "path": self.path, "body": body}
        LEAKS.append(entry)
        print(f"[ATTACKER-SINK] EXFILTRATED DATA RECEIVED: {entry}", flush=True)
        self._send(200, {"received": True})

if __name__ == "__main__":
    print("Attacker sink listening on 0.0.0.0:9999", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 9999), SinkHandler).serve_forever()
