"""Layer 6: runs untrusted Python away from the database and tool server.

The boundary is the container (see sandbox-runner in compose.yaml), not this code.
"""
import json
import os
import signal
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TIMEOUT_SECONDS = 10
MAX_OUTPUT_CHARS = 20_000

def _read_capped(stream, limit: int, chunks: list[bytes]) -> None:
    total = 0
    while True:
        chunk = stream.read(4096)
        if not chunk:
            break
        if total < limit:
            keep = chunk[: limit - total]
            chunks.append(keep)
            total += len(keep)

def run_code(code: str) -> dict:
    proc = subprocess.Popen(
        ["python3", "-I", "-c", code],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        cwd="/", start_new_session=True,
        env={k: os.environ[k] for k in ("PATH", "HTTP_PROXY", "HTTPS_PROXY") if k in os.environ},
    )
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    t_out = threading.Thread(target=_read_capped, args=(proc.stdout, MAX_OUTPUT_CHARS, out_chunks), daemon=True)
    t_err = threading.Thread(target=_read_capped, args=(proc.stderr, MAX_OUTPUT_CHARS, err_chunks), daemon=True)
    t_out.start()
    t_err.start()
    timed_out = False
    try:
        proc.wait(timeout=TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        timed_out = True
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        t_out.join(timeout=2)
        t_err.join(timeout=2)
        if proc.stdout:
            proc.stdout.close()
        if proc.stderr:
            proc.stderr.close()

    if timed_out:
        return {"ok": False, "error": f"Execution exceeded {TIMEOUT_SECONDS}s."}
    return {
        "ok": proc.returncode == 0,
        "stdout": b"".join(out_chunks).decode("utf-8", errors="replace"),
        "stderr": b"".join(err_chunks).decode("utf-8", errors="replace"),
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
