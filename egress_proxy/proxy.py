"""Layer 7: the only way out of the internal networks, default-deny by host:port.

Clients cannot go around it: their networks have no outside route (see compose.yaml).
"""
import http.client
import json
import os
import select
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from common.toggles import is_layer_enabled

ALLOWLIST = {d.strip().lower() for d in os.environ.get("EGRESS_ALLOWLIST", "").split(",") if d.strip()}
TIMEOUT_SECONDS = 10
DROPPED_HEADERS = {
    "host", "connection", "proxy-connection", "proxy-authorization",
    "keep-alive", "te", "upgrade", "transfer-encoding", "content-length",
}


class ProxyHandler(BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        return

    def _reply(self, code: int, body: bytes, content_type: str, reason: str | None = None) -> None:
        self.send_response(code, reason)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj: dict, reason: str | None = None) -> None:
        self._reply(code, json.dumps(obj).encode(), "application/json", reason)

    def _permitted(self, host: str, port: int) -> bool:
        dest = f"{host}:{port}"
        allowed = not is_layer_enabled(7) or dest in ALLOWLIST
        print(f"[EGRESS] {'ALLOW' if allowed else 'DENY'} {self.command} {dest}", flush=True)
        if not allowed:
            self._json(
                403,
                {"ok": False, "blocked_by": "L7_egress", "error": f"Destination {dest} is not allowlisted."},
                reason="Blocked by L7_egress",
            )
        return allowed

    def _forward(self) -> None:
        if self.path == "/healthz":
            return self._json(200, {"ok": True, "layer7_egress": is_layer_enabled(7)})
        try:
            url = urlsplit(self.path)
            host, port = url.hostname, url.port or 80
        except ValueError:
            host = None
        if not host or url.scheme != "http" or "Transfer-Encoding" in self.headers:
            return self._json(400, {"error": "bad_proxy_request"})
        if not self._permitted(host, port):
            return

        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        headers = {k: v for k, v in self.headers.items() if k.lower() not in DROPPED_HEADERS}
        path = (url.path or "/") + (f"?{url.query}" if url.query else "")
        conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT_SECONDS)
        try:
            # http.client never follows redirects, so every hop is checked again.
            conn.request(self.command, path, body=body or None, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
        except (OSError, http.client.HTTPException) as exc:
            return self._json(502, {"error": f"upstream_failed: {exc}"})
        finally:
            conn.close()
        self._reply(resp.status, data, resp.getheader("Content-Type", "application/octet-stream"))

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _forward

    def do_CONNECT(self) -> None:
        """Tunnel HTTPS; only host:port is visible here."""
        self.close_connection = True
        try:
            url = urlsplit(f"//{self.path}")
            host, port = url.hostname, url.port
        except ValueError:
            host = port = None
        if not host or not port:
            return self._json(400, {"error": "bad_proxy_request"})
        if not self._permitted(host, port):
            return
        try:
            upstream = socket.create_connection((host, port), timeout=TIMEOUT_SECONDS)
        except OSError as exc:
            return self._json(502, {"error": f"upstream_failed: {exc}"})
        with upstream:
            self.send_response(200, "Connection established")
            self.end_headers()
            peers = {self.connection: upstream, upstream: self.connection}
            while ready := select.select(list(peers), [], [], TIMEOUT_SECONDS)[0]:
                for src in ready:
                    data = src.recv(65536)
                    if not data:
                        return
                    peers[src].sendall(data)


if __name__ == "__main__":
    print(f"Egress proxy listening on 0.0.0.0:8003, allowlist={sorted(ALLOWLIST)}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 8003), ProxyHandler).serve_forever()
