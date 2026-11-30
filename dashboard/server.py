#!/usr/bin/env python3
"""Vigil SOC dashboard server (bonus feature).

Zero-dependency: stdlib HTTP server serving one page that tails the broker's
audit log. Works with no internet access, matching the sandbox constraints.

    python dashboard/server.py [--log audit/vigil-audit.jsonl] [--port 8080]
"""

from __future__ import annotations

import argparse
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

INDEX = Path(__file__).with_name("index.html").read_text(encoding="utf-8")


def read_records(log_path: str) -> list[dict]:
    records = []
    p = Path(log_path)
    if not p.exists():
        return records
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records


class Handler(BaseHTTPRequestHandler):
    log_path = "audit/vigil-audit.jsonl"

    def do_GET(self) -> None:  # noqa: N802 (stdlib naming)
        path = self.path.split("?", 1)[0]
        if path.startswith("/api/records"):
            body = json.dumps(read_records(self.log_path)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
        elif path in ("/", "/index.html"):
            body = INDEX.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
        else:
            body = b"not found"
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        pass


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", default=os.environ.get("VIGIL_AUDIT_LOG", "audit/vigil-audit.jsonl"))
    ap.add_argument("--port", type=int, default=8080)
    args = ap.parse_args()
    Handler.log_path = args.log
    server = ThreadingHTTPServer(("0.0.0.0", args.port), Handler)
    print(f"Vigil SOC dashboard on http://localhost:{args.port} (tailing {args.log})")
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
