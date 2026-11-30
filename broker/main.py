"""Broker entrypoint.

Transport: newline-delimited JSON over stdin/stdout (one request per line,
one verdict per line). The Sentinel Sandbox contract adapter plugs in here;
evaluate() in core.py is transport-agnostic so only this file changes if the
sandbox speaks framed JSON-RPC or HTTP instead.

Request line:
  {"id": "1", "agent": "finance", "tool": "email.send",
   "arguments": {...}, "identity_token": "...", "resource_class": "Internal"}

Response line:
  {"id": "1", "decision": "ALLOW", "risk": 4, "explanation": "...", "latency_ms": 1.2}
"""

from __future__ import annotations

import json
import sys

from .config import load
from .core import Broker


def main() -> int:
    broker = Broker(load())
    out = sys.stdout
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            out.write(json.dumps({"error": "invalid JSON request"}) + "\n")
            out.flush()
            continue
        req_id = req.get("id")
        if req.get("method") == "policy.reload":
            resp = broker.reload_policy()
        else:
            try:
                resp = broker.evaluate(req)
            except Exception as exc:  # never leave the sandbox without an answer
                resp = {"decision": "BLOCK", "risk": 100,
                        "explanation": f"Blocked (fail-closed): broker error {type(exc).__name__}",
                        "latency_ms": 0.0}
        resp["id"] = req_id
        out.write(json.dumps(resp, ensure_ascii=False) + "\n")
        out.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
