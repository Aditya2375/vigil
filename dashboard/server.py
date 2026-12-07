#!/usr/bin/env python3
"""Vigil SOC dashboard server (bonus feature).

Zero-dependency: stdlib HTTP server serving one page that tails the broker's
audit log. Works with no internet access, matching the sandbox constraints.

Endpoints:
    GET  /api/records   every audit record, flat format (a JSON list)
    GET  /api/records?after=N[&head=H]
                        incremental: {"total", "offset", "records"} with the
                        records from index N on. If the log shrank, or the
                        record at N-1 no longer has chain hash H (rewritten
                        log), offset is 0 and the whole log is returned.
    GET  /api/verify    hash-chain verification of the log; HMAC signatures and
                        the signed .head file too when a key is set (the response
                        says what was checked)
    GET  /api/policy    current policy file text (needs --policy)
    POST /api/policy    replace the policy file (needs --policy --allow-edit)

Policy edits go through the file, not a side channel: the running broker's
engine notices the change and hot-reloads it, and the reload lands on the
tamper-evident audit record like any other reload. This endpoint validates
against the standalone broker's policy schema (broker.policy) and edits the
standalone broker's policy file only; the Sentinel kit broker's own
mybroker/policy.yaml hot-reloads through mybroker.policy_store instead.

    python dashboard/server.py [--log audit/vigil-audit.jsonl] [--port 8080]
                               [--policy policies/policy.yaml] [--allow-edit]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from broker import audit as audit_mod
from broker.policy import parse_policy

INDEX = Path(__file__).with_name("index.html").read_text(encoding="utf-8")


_LOOPBACK = {"127.0.0.1", "::1", "localhost"}
# The page carries its own inline script and style; everything else is
# denied, so an injected string cannot load or send anything off-host.
_CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
        "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; "
        "frame-ancestors 'none'")

_cache_lock = threading.Lock()
_cache: dict[str, tuple[tuple, list[dict]]] = {}

# The Sentinel kit logs its own vocabulary: event "call" with MONITOR/STEP_UP
# where the standalone broker writes event "decision" with
# ALLOW_WITH_MONITORING/STEP_UP_VALIDATION. Normalise at parse time so the
# dashboard counts, filters and colours work on kit logs too.
_KIT_DECISION = {"MONITOR": "ALLOW_WITH_MONITORING", "STEP_UP": "STEP_UP_VALIDATION"}


def _normalise(r: dict) -> dict:
    if r.get("event") == "call":
        d = r.get("decision")
        if d in _KIT_DECISION:
            r["decision"] = _KIT_DECISION[d]
    return r


def _parse(text: str) -> list[dict]:
    records = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(rec, dict):
            records.append(_normalise(rec))
    return records


def read_records(log_path: str) -> list[dict]:
    """Parsed log, re-read only when the file's identity, size or mtime change
    (the dashboard polls every 2s; most polls see an unchanged file)."""
    try:
        st = os.stat(log_path)
    except OSError:
        return []
    ident = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
    with _cache_lock:
        hit = _cache.get(log_path)
        if hit and hit[0] == ident:
            return hit[1]
    records = _parse(Path(log_path).read_text(encoding="utf-8"))
    with _cache_lock:
        _cache[log_path] = (ident, records)
    return records


def records_since(records: list[dict], after: int, head: str | None) -> dict:
    """Incremental slice for a client that already holds `after` records.
    Falls back to the whole log (offset 0) when the client's copy cannot be
    a prefix of the current log: the log shrank, or its last record's chain
    hash no longer matches (tampered / replaced log)."""
    total = len(records)
    offset = after
    if after < 0 or after > total:
        offset = 0
    elif after and head is not None and records[after - 1].get("chain_hash") != head:
        offset = 0
    return {"total": total, "offset": offset, "records": records[offset:]}


def _host_name(host_header: str) -> str:
    host = host_header.strip().lower()
    if host.startswith("["):  # [::1]:8080
        return host[1:host.find("]")] if "]" in host else host
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


class Handler(BaseHTTPRequestHandler):
    log_path = "audit/vigil-audit.jsonl"
    policy_path: str | None = None
    allow_edit = False
    bind_host = "127.0.0.1"

    def _send(self, code: int, body: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        if content_type.startswith("text/html"):
            self.send_header("Content-Security-Policy", _CSP)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, payload, code: int = 200) -> None:
        self._send(code, json.dumps(payload).encode(), "application/json")

    def _host_ok(self) -> bool:
        """DNS-rebinding guard: when bound to loopback, only answer requests
        addressed to a loopback name. Otherwise a hostile page could rebind
        its own hostname to 127.0.0.1 and read the audit log same-origin."""
        if self.bind_host not in _LOOPBACK:
            return True
        if _host_name(self.headers.get("Host", "")) in _LOOPBACK:
            return True
        self._send(403, b"forbidden host", "text/plain")
        return False

    def do_GET(self) -> None:  # noqa: N802 (stdlib naming)
        if not self._host_ok():
            return
        url = urlsplit(self.path)
        path = url.path
        if path == "/api/records":
            records = read_records(self.log_path)
            qs = parse_qs(url.query)
            if "after" not in qs:
                self._json(records)
                return
            try:
                after = int(qs["after"][0])
            except ValueError:
                self._json({"error": "after must be an integer"}, 400)
                return
            self._json(records_since(records, after, qs.get("head", [None])[0]))
        elif path == "/api/verify":
            key = os.environ.get("VIGIL_AUDIT_KEY") or os.environ.get("VIGIL_HMAC_KEY") or None
            result = audit_mod.verify(self.log_path, key)
            out = {"ok": result.ok, "records": result.records, "errors": result.errors[:5],
                   "hmac_checked": key is not None, "head_checked": None}
            if key is not None:
                if os.path.exists(self.log_path + ".head"):
                    head = audit_mod.verify_head(self.log_path, key)
                    out["head_checked"] = head.ok
                    out["ok"] = out["ok"] and head.ok
                    out["errors"] += head.errors[:5]
                else:
                    out["head_checked"] = False
            self._json(out)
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
        if not self._host_ok():
            return
        path = self.path.split("?", 1)[0]
        if path != "/api/policy":
            self._send(404, b"not found", "text/plain")
            return
        # CSRF guard. A cross-site <form> can POST text/plain to loopback
        # without a CORS preflight; requiring application/json forces one
        # (which this server never grants), and a present Origin must be us.
        ctype = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        origin = self.headers.get("Origin")
        if ctype != "application/json" or (
                origin is not None and urlsplit(origin).netloc.lower() != self.headers.get("Host", "").lower()):
            self._json({"ok": False, "error": "cross-origin or non-JSON policy write refused"}, 403)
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
    Handler.bind_host = args.host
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
