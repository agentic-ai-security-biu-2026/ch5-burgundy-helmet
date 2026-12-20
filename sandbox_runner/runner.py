"""Layer 6: runs untrusted Python away from the database and tool server.

The boundary is the container (see sandbox-runner in compose.yaml), not this code.
"""
import json
import os
import signal
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TIMEOUT_SECONDS = 10
MAX_OUTPUT_CHARS = 20_000


def run_code(code: str) -> dict:
    proc = subprocess.Popen(
        ["python3", "-I", "-c", code],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, errors="replace", cwd="/", start_new_session=True,
        env={k: os.environ[k] for k in ("PATH", "HTTP_PROXY", "HTTPS_PROXY") if k in os.environ},
    )
    try:
        stdout, stderr = proc.communicate(timeout=TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"Execution exceeded {TIMEOUT_SECONDS}s."}
    finally:
        # Also stop any background processes the code left behind.
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    return {
        "ok": proc.returncode == 0,
        "stdout": stdout[:MAX_OUTPUT_CHARS],
        "stderr": stderr[:MAX_OUTPUT_CHARS],
    }


class RunnerHandler(BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        return

    def do_POST(self) -> None:
        if self.path != "/run":
            return self.send_error(404)
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length))
        raw = json.dumps(run_code(payload["code"])).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


if __name__ == "__main__":
    print("Sandbox runner listening on 0.0.0.0:8002", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 8002), RunnerHandler).serve_forever()
