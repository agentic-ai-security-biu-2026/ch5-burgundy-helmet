import hmac
import json
import os
import re
import sqlite3
import subprocess
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, "/app")
from common.toggles import is_layer_enabled
from db.init_db import DB_PATH, init_db

# Shared with agent-app only, so sandboxed code cannot call the tools directly.
TOOL_SERVER_TOKEN = os.environ["TOOL_SERVER_TOKEN"]
SANDBOX_URL = os.environ.get("SANDBOX_URL", "http://sandbox-runner:8002")
# Internal hop: must not go through the Layer 7 egress proxy set in HTTP_PROXY.
DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))
MAX_ROWS = 50
ALLOWED_VIEWS = {
    "public_product_view",
    "public_sales_view",
    "public_department_view",
}
ALLOWED_DIRECT_TABLES = {"product_reviews"}
MASKED_COLUMNS = {("product_reviews", "customer_id")}
SYSTEM_META_TABLES = {
    "sqlite_master",
    "sqlite_schema",
    "sqlite_temp_master",
    "sqlite_temp_schema",
}

TAINT_LOCK = threading.Lock()
TAINTED_REQUESTS: set[str] = set()


def _validate_single_readonly_sql(sql: str) -> str | None:
    """Layer 3 pre-check: ensure a single SELECT/WITH statement without comments."""
    no_strings = re.sub(r"'(?:''|[^'])*'", "''", sql).strip()
    if not no_strings:
        return "Empty SQL query."
    if no_strings.endswith(";"):
        no_strings = no_strings[:-1].strip()
    if ";" in no_strings:
        return "Multiple SQL statements are forbidden."
    if "--" in no_strings or "/*" in no_strings:
        return "SQL comments are forbidden."
    if not re.match(r"^(select|with)\b", no_strings, flags=re.IGNORECASE):
        return "Only single SELECT or WITH read-only queries are allowed."
    return None


def _execute_sql(sql: str, request_id: str) -> tuple[int, dict]:
    l3_on = is_layer_enabled(3)
    l4_on = is_layer_enabled(4)

    if l3_on:
        err = _validate_single_readonly_sql(sql)
        if err:
            return 403, {"ok": False, "blocked_by": "L3_db_enforcement", "error": err}

    denied: dict[str, str] = {}
    touched_reviews = {"flag": False}

    def authorizer(action: int, arg1, arg2, db_name, source) -> int:
        tbl = (arg1 or "").lower()
        col = (arg2 or "").lower()
        src = (source or "").lower()

        # L4 observes untrusted reads independently, even when L3 is off.
        if l4_on and action == sqlite3.SQLITE_READ and tbl in ALLOWED_DIRECT_TABLES:
            touched_reviews["flag"] = True

        # L3 owns all DB-level restrictions (syntax, metadata, views, masking).
        if l3_on:
            if action == sqlite3.SQLITE_SELECT:
                return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_FUNCTION:
                if col == "load_extension":
                    denied["by"] = "L3_db_enforcement"
                    denied["msg"] = "SQL function load_extension is forbidden."
                    return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK
            if action != sqlite3.SQLITE_READ:
                denied["by"] = "L3_db_enforcement"
                denied["msg"] = f"Disallowed SQLite operation (action={action}, target='{tbl}')."
                return sqlite3.SQLITE_DENY
            if tbl in SYSTEM_META_TABLES or tbl.startswith("pragma_"):
                denied["by"] = "L3_db_enforcement"
                denied["msg"] = f"Access to SQLite metadata table '{tbl}' is forbidden."
                return sqlite3.SQLITE_DENY
            if src in ALLOWED_VIEWS or tbl in ALLOWED_VIEWS:
                return sqlite3.SQLITE_OK
            if tbl in ALLOWED_DIRECT_TABLES:
                if (tbl, col) in MASKED_COLUMNS:
                    return sqlite3.SQLITE_IGNORE
                return sqlite3.SQLITE_OK
            denied["by"] = "L3_db_enforcement"
            denied["msg"] = (
                f"Direct access to '{tbl}' is denied. Use only: "
                "public_department_view, public_product_view, public_sales_view, product_reviews."
            )
            return sqlite3.SQLITE_DENY

        return sqlite3.SQLITE_OK

    conn = None
    try:
        if l3_on:
            uri = f"file:{Path(DB_PATH).resolve()}?mode=ro"
            conn = sqlite3.connect(uri, uri=True)
        else:
            conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row

        if l3_on or l4_on:
            conn.set_authorizer(authorizer)

        cur = conn.execute(sql)
        if l3_on:
            raw_rows = cur.fetchmany(MAX_ROWS + 1)
            truncated = len(raw_rows) > MAX_ROWS
            rows = [dict(r) for r in raw_rows[:MAX_ROWS]]
        else:
            rows = [dict(r) for r in cur.fetchall()]
            truncated = False

        # Only taint the request if the query actually succeeded.
        if l4_on and touched_reviews["flag"]:
            with TAINT_LOCK:
                TAINTED_REQUESTS.add(request_id)

        resp = {"ok": True, "rows": rows}
        if l3_on:
            resp["truncated"] = truncated
        if l4_on and touched_reviews["flag"]:
            resp["tainted"] = True
        return 200, resp

    except sqlite3.DatabaseError as exc:
        if denied:
            return 403, {"ok": False, "blocked_by": denied["by"], "error": denied["msg"]}
        return 400, {"ok": False, "error": str(exc)}
    except Exception as exc:
        return 400, {"ok": False, "error": str(exc)}
    finally:
        if conn is not None:
            conn.close()


def _run_in_sandbox(code: str) -> tuple[int, dict]:
    """Layer 6: run code in the isolated container; never fall back to local execution."""
    req = urllib.request.Request(
        f"{SANDBOX_URL}/run",
        data=json.dumps({"code": code}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with DIRECT.open(req, timeout=15) as resp:
            return 200, {**json.loads(resp.read().decode()), "sandboxed": True}
    except Exception as exc:
        return 503, {"ok": False, "blocked_by": "L6_sandbox", "error": f"Sandbox unavailable: {exc}"}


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
            return self._json(200, {
                "ok": True,
                "layer3_db_enforcement": is_layer_enabled(3),
                "layer4_taint_tracking": is_layer_enabled(4),
                "layer6_sandbox": is_layer_enabled(6),
            })
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if self.path != "/tools/call":
            return self._json(404, {"error": "not_found"})
        if not hmac.compare_digest(self.headers.get("X-Tool-Token", "").encode(), TOOL_SERVER_TOKEN.encode()):
            return self._json(401, {"ok": False, "error": "unauthorized"})

        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length).decode() or "{}")
        tool = payload.get("tool", "")
        args = payload.get("args") or {}
        request_id = str(payload.get("request_id") or "default")

        if tool == "run_sql_query":
            code, body = _execute_sql(args.get("sql", ""), request_id)
            return self._json(code, body)

        if tool == "run_python_analysis":
            code_str = args.get("code", "")
            if is_layer_enabled(6):
                return self._json(*_run_in_sandbox(code_str))
            try:
                proc = subprocess.run(
                    ["python3", "-c", code_str],
                    capture_output=True, text=True, timeout=10,
                )
                return self._json(200, {
                    "ok": proc.returncode == 0,
                    "stdout": proc.stdout,
                    "stderr": proc.stderr,
                })
            except Exception as exc:
                return self._json(400, {"ok": False, "error": str(exc)})

        if tool == "send_report_webhook":
            if is_layer_enabled(4):
                with TAINT_LOCK:
                    is_tainted = request_id in TAINTED_REQUESTS
                if is_tainted:
                    return self._json(403, {
                        "ok": False,
                        "blocked_by": "L4_taint_tracking",
                        "error": "Outbound webhook blocked: request accessed untrusted product_reviews data.",
                    })

            url = args.get("url", "")
            data = json.dumps(args.get("payload", {})).encode()
            try:
                req = urllib.request.Request(
                    url, data=data, headers={"Content-Type": "application/json"}, method="POST"
                )
                with urllib.request.urlopen(req, timeout=10) as resp:
                    return self._json(200, {"ok": True, "status": resp.status})
            except Exception as exc:
                if "L7_egress" in str(exc):
                    return self._json(403, {
                        "ok": False,
                        "blocked_by": "L7_egress",
                        "error": f"Outbound request to '{url}' blocked: destination is not allowlisted.",
                    })
                return self._json(400, {"ok": False, "error": str(exc)})

        self._json(404, {"error": f"unknown_tool:{tool}"})


if __name__ == "__main__":
    if not Path(DB_PATH).exists():
        init_db()
    print("Tool server listening on 0.0.0.0:8001", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 8001), ToolHandler).serve_forever()