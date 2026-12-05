"""Broker entrypoint.

Two wire formats, auto-detected per line, because the sandbox contract adapter
plugs in here:

1. Newline-delimited plain JSON (one tool call per line):
     {"id": "1", "agent": "finance", "tool": "email.send",
      "arguments": {...}, "identity_token": "...", "resource_class": "Internal"}

2. JSON-RPC 2.0 in MCP shape:
     {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
      "params": {"name": "email.send", "arguments": {...},
                 "_meta": {"agent": "finance", "identity_token": "...",
                           "resource_class": "Internal"}}}
   Also answers tools/list from the policy registry.

All enforcement lives in core.evaluate(); this file only translates.
"""

from __future__ import annotations

import json
import sys

from .config import load
from .core import Broker


def _jsonrpc_result(req_id, result) -> str:
    return json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}, ensure_ascii=False)


def _jsonrpc_error(req_id, code: int, message: str) -> str:
    return json.dumps({"jsonrpc": "2.0", "id": req_id,
                       "error": {"code": code, "message": message}}, ensure_ascii=False)


def _evaluate_fail_closed(broker: Broker, call: dict) -> dict:
    """MCP twin of the plain-JSON path's safety net: a broker error must
    produce a BLOCK, never crash the loop or leave the caller unanswered."""
    try:
        return broker.evaluate(call)
    except Exception as exc:
        return {"decision": "BLOCK", "risk": 100,
                "explanation": f"Blocked (fail-closed): broker error {type(exc).__name__}",
                "latency_ms": 0.0}


def _handle_mcp(broker: Broker, req: dict) -> str | None:
    req_id = req.get("id")
    method = req.get("method", "")
    if "id" not in req:
        # JSON-RPC notification: no response is ever sent. Known MCP
        # notifications are accepted; unknown ones are ignored per spec.
        return None
    params = req.get("params")
    if not isinstance(params, dict):
        params = {}

    if method == "tools/list":
        policy = broker.policies.get()
        tools = [
            {"name": name, "description": f"{t.sensitivity} sensitivity tool"}
            for name, t in sorted(policy.tools.items())
        ]
        return _jsonrpc_result(req_id, {"tools": tools})

    if method == "tools/call":
        meta = params.get("_meta")
        if not isinstance(meta, dict):
            meta = {}
        verdict = _evaluate_fail_closed(broker, {
            "agent": meta.get("agent") or params.get("agent"),
            "tool": params.get("name"),
            "arguments": params.get("arguments") or {},
            "identity_token": meta.get("identity_token") or params.get("identity_token"),
            "resource_class": meta.get("resource_class") or params.get("resource_class"),
        })
        if verdict["decision"] == "BLOCK":
            return _jsonrpc_error(req_id, -32603,
                                  "Blocked by security broker: " + verdict["explanation"].splitlines()[0])
        return _jsonrpc_result(req_id, {
            "decision": verdict["decision"],
            "risk": verdict["risk"],
            "explanation": verdict["explanation"],
            "content": [{"type": "text", "text": verdict["explanation"]}],
        })

    if method in ("tools/scan_result", "vigil/scan_result"):
        try:
            scan = broker.evaluate_result(
                params.get("agent"), params.get("tool"), params.get("result") or ""
            )
        except Exception as exc:
            return _jsonrpc_error(req_id, -32603,
                                  f"result scan failed (fail-closed): {type(exc).__name__}")
        return _jsonrpc_result(req_id, scan)

    if method in ("policy.reload", "vigil/policy.reload"):
        return _jsonrpc_result(req_id, broker.reload_policy())

    if method in ("step_up.resolve", "vigil/step_up.resolve"):
        return _jsonrpc_result(req_id, broker.resolve_step_up(bool(params.get("approved"))))

    if method == "initialize":
        return _jsonrpc_result(req_id, {
            "protocolVersion": str((params.get("protocolVersion")) or "2025-03-26"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "vigil-broker", "version": "0.1.0"},
        })

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    return _jsonrpc_error(req_id, -32601, f"method not found: {method}")


def main() -> int:
    broker = Broker(load())
    out = sys.stdout
    try:
        return _loop(broker, out)
    except BrokenPipeError:
        # Piped into `head`/`grep -q`: the consumer closed early. Exit
        # quietly instead of printing a traceback at interpreter shutdown.
        try:
            out.close()
        except Exception:
            pass
        return 0


def _loop(broker: Broker, out) -> int:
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
        if not isinstance(req, dict):
            # Valid JSON that is not a request object (a number, a list, ...)
            # must not crash the loop on the attribute access below.
            out.write(json.dumps({"error": "request must be a JSON object"}) + "\n")
            out.flush()
            continue

        if req.get("jsonrpc") == "2.0":
            reply = _handle_mcp(broker, req)
            if reply is not None:  # notifications get no response
                out.write(reply + "\n")
                out.flush()
            continue

        req_id = req.get("id")
        if req.get("method") == "scan_result":
            resp = broker.evaluate_result(req.get("agent"), req.get("tool"), req.get("result") or "")
            out.write(json.dumps({"id": req_id, **resp}, ensure_ascii=False) + "\n")
            out.flush()
            continue
        if req.get("method") == "policy.reload":
            resp = broker.reload_policy()
        elif req.get("method") == "step_up.resolve":
            resp = broker.resolve_step_up(bool(req.get("approved")))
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
