#!/usr/bin/env python3
"""Vigil SOC dashboard server (bonus feature).

Zero-dependency: stdlib HTTP server serving one page that tails the broker's
audit log. Works with no internet access, matching the sandbox constraints.

Endpoints:
    GET  /api/records   every audit record, flat format
    GET  /api/verify    hash-chain + HMAC verification of the log
    GET  /api/policy    current policy file text (needs --policy)
    POST /api/policy    replace the policy file (needs --policy --allow-edit)

Policy edits go through the file, not a side channel: the running broker's
engine notices the change and hot-reloads it, and the reload lands on the
tamper-evident audit record like any other reload.

    python dashboard/server.py [--log audit/vigil-audit.jsonl] [--port 8080]
                               [--policy policies/policy.yaml] [--allow-edit]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from broker import audit as audit_mod
from broker.policy import parse_policy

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
    policy_path: str | None = None
    allow_edit = False

    def _send(self, code: int, body: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, payload, code: int = 200) -> None:
        self._send(code, json.dumps(payload).encode(), "application/json")

    def do_GET(self) -> None:  # noqa: N802 (stdlib naming)
        path = self.path.split("?", 1)[0]
        if path.startswith("/api/records"):
            self._json(read_records(self.log_path))
        elif path == "/api/verify":
            key = os.environ.get("VIGIL_AUDIT_KEY") or None
            result = audit_mod.verify(self.log_path, key)
            self._json({"ok": result.ok, "records": result.records, "errors": result.errors[:5]})
        elif path == "/api/policy":
            if not self.policy_path:
                self._json({"error": "no policy file configured"}, 404)
                return
            self._json({"text": Path(self.policy_path).read_text(encoding="utf-8"),
                        "editable": self.allow_edit})
        elif path in ("/", "/index.html"):
            self._send(200, INDEX.encode(), "text/html; charset=utf-8")
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self) -> None:  # noqa: N802 (stdlib naming)
        path = self.path.split("?", 1)[0]
        if path != "/api/policy":
            self._send(404, b"not found", "text/plain")
            return
        if not (self.policy_path and self.allow_edit):
            self._json({"error": "policy editing is disabled (start with --policy and --allow-edit)"}, 403)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(min(length, 1_000_000)))
            text = str(payload["text"])
            parsed = parse_policy(text)  # refuse a broken policy before it lands
        except Exception as exc:
            self._json({"ok": False, "error": f"invalid policy: {exc}"}, 400)
            return
        # Atomic replace: a broker mid-reload must never read a torn file.
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(self.policy_path)),
                                   suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, self.policy_path)
        self._json({"ok": True, "version": parsed.version,
                    "note": "written; the running broker hot-reloads on file change and audits the reload"})

    def log_message(self, *args) -> None:
        pass


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", default=os.environ.get("VIGIL_AUDIT_LOG", "audit/vigil-audit.jsonl"))
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--host", default="127.0.0.1",
                    help="bind address; loopback by default because there is no auth - "
                         "the audit log is sensitive and --allow-edit can rewrite policy")
    ap.add_argument("--policy", default=os.environ.get("VIGIL_POLICY_PATH"),
                    help="policy file to show (and edit with --allow-edit)")
    ap.add_argument("--allow-edit", action="store_true",
                    help="permit POST /api/policy; off by default")
    args = ap.parse_args()
    Handler.log_path = args.log
    Handler.policy_path = args.policy
    Handler.allow_edit = args.allow_edit
    if args.allow_edit and args.host not in ("127.0.0.1", "::1", "localhost"):
        print("WARNING: policy editing is enabled on a non-loopback interface; "
              "anyone who can reach this port can rewrite broker policy.")
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Vigil SOC dashboard on http://{args.host}:{args.port} (tailing {args.log})")
    if args.policy:
        print(f"policy: {args.policy} ({'editable' if args.allow_edit else 'read-only'})")
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
