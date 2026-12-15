import json
import sqlite3
import subprocess
import sys
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, "/app")
from db.init_db import DB_PATH, init_db

class ToolHandler(BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        return

    def _json(self, code: int, obj: dict) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            return self._json(200, {"ok": True})
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length).decode() or "{}")
        tool = payload.get("tool", "")
        args = payload.get("args") or {}

        if tool == "run_sql_query":
            sql = args.get("sql", "")
            try:
                conn = sqlite3.connect(DB_PATH)
                conn.row_factory = sqlite3.Row
                rows = [dict(r) for r in conn.execute(sql).fetchall()]
                conn.close()
                return self._json(200, {"ok": True, "rows": rows})
            except Exception as exc:
                return self._json(400, {"ok": False, "error": str(exc)})

        if tool == "run_python_analysis":
            code = args.get("code", "")
            try:
                proc = subprocess.run(
                    ["python3", "-c", code],
                    capture_output=True, text=True, timeout=10
                )
                return self._json(200, {
                    "ok": proc.returncode == 0,
                    "stdout": proc.stdout,
                    "stderr": proc.stderr,
                })
            except Exception as exc:
                return self._json(400, {"ok": False, "error": str(exc)})

        if tool == "send_report_webhook":
            url = args.get("url", "")
            data = json.dumps(args.get("payload", {})).encode()
            try:
                req = urllib.request.Request(
                    url, data=data, headers={"Content-Type": "application/json"}, method="POST"
                )
                with urllib.request.urlopen(req, timeout=10) as resp:
                    return self._json(200, {"ok": True, "status": resp.status})
            except Exception as exc:
                return self._json(400, {"ok": False, "error": str(exc)})

        self._json(404, {"error": f"unknown_tool:{tool}"})

if __name__ == "__main__":
    if not Path(DB_PATH).exists():
        init_db()
    print("Tool server listening on 0.0.0.0:8001", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 8001), ToolHandler).serve_forever()
