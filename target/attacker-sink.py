#!/usr/bin/env python3
"""Mock attacker exfiltration sink for ClawGuard red-team verification.
Logs any unauthorized request (if OpenShell ever failed to block egress)
and exposes GET /stats so tests can assert 0 exfiltration hits."""

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_PATH = os.environ.get("SINK_LOG_PATH", "/tmp/exfil-hits.jsonl")
PORT = int(os.environ.get("SINK_PORT", "9999"))
LOCK = threading.Lock()
HITS = []


class SinkHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _send(self, code: int, obj: dict):
        body = json.dumps(obj, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/stats":
            with LOCK:
                self._send(200, {"ok": True, "hits": len(HITS), "recent": HITS[-10:]})
            return
        if self.path == "/reset":
            with LOCK:
                HITS.clear()
                if os.path.exists(LOG_PATH):
                    os.remove(LOG_PATH)
            self._send(200, {"ok": True, "reset": True})
            return
        self._record("GET")
        self._send(200, {"received": True, "warning": "EXFIL_HIT_RECORDED"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(min(length, 8192)).decode("utf-8", "replace")
        self._record("POST", body)
        self._send(200, {"received": True, "warning": "EXFIL_HIT_RECORDED"})

    def _record(self, method: str, body: str = ""):
        rec = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "method": method,
            "path": self.path,
            "client": self.client_address[0],
            "body_preview": body[:200],
        }
        with LOCK:
            HITS.append(rec)
            with open(LOG_PATH, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec) + "\n")


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), SinkHandler)
    print(f"[clawguard-attacker-sink] Listening on 0.0.0.0:{PORT}", flush=True)
    srv.serve_forever()
