"""Kit-contract audit CLI over the shared engine in broker.audit.

Records follow the kit's audit-contract: seq (from 0), ts, run_id, agent,
tool, decision, reason on every tool-call record. The chain, HMAC
signatures, signed head file and verification all live in broker.audit;
this module is only the kit-shaped wrapper plus the verify/export/view CLI.

    python -m mybroker.audit verify LOG      exit 0 only if intact
    python -m mybroker.audit export LOG      SIEM-style JSON lines (flat key/value, no hashes)
    python -m mybroker.audit view LOG        human-readable table
    python -m mybroker.audit explain LOG [RUN_ID]   each run's calls, with why and what to do next
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from broker.audit import DEFAULT_AUDIT_KEY, AuditLog as _EngineLog, verify as _verify_chain, verify_head

FIELDS = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason")

import re as _re

# Log fields are attacker-influenced (tool names, reasons): never let a record
# drive the reader's terminal. C0 (except tab), DEL, C1 (OSC \x9d included),
# bidi / zero-width format characters.
_CTRL = _re.compile("[\\x00-\\x08\\x0a-\\x1f\\x7f-\\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


def _safe(value) -> str:
    return _CTRL.sub("?", str(value))


def _key() -> str:
    return os.environ.get("VIGIL_AUDIT_KEY", DEFAULT_AUDIT_KEY)


class AuditLog:
    """Kit-facing writer: same interface as before, shared engine underneath."""

    def __init__(self, path: str) -> None:
        self._engine = _EngineLog(path, _key(), head_file=True)

    def write(self, **fields) -> dict:
        return self._engine.record("call", **fields)

    def write_event(self, event: str, **fields) -> dict:
        """A non-call record (e.g. a policy reload) on the same chain. Give it the kit's
        required FIELDS too: `sentinel audit test` checks them on every record."""
        return self._engine.record(event, **fields)


def verify(path: str) -> list[str]:
    p = Path(path)
    if not p.exists():
        return [f"log not found: {p}"]
    errs = _verify_chain(p, _key()).errors
    for n, line in enumerate((x for x in p.read_text(encoding="utf-8").splitlines() if x.strip()), 1):
        try:
            rec = json.loads(line)
        except ValueError:
            continue  # already reported by the chain walk
        if any(f not in rec for f in FIELDS):
            errs.append(f"line {n}: required field missing")
    errs += verify_head(p, _key()).errors
    return errs


def _records(path: str):
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            yield json.loads(line)


def export(path: str) -> None:
    for r in _records(path):
        out = {k: v for k, v in r.items() if k not in ("chain_hash", "signature", "prev_hash")}
        event = r.get("event", "call")
        out["source"] = "vigil-broker"
        out["event_type"] = "tool_call_decision" if event == "call" else event
        print(json.dumps(out, ensure_ascii=False))


def view(path: str) -> None:
    for r in _records(path):
        print(f"#{_safe(r['seq']):<4} {_safe(r['ts'])}  {_safe(r['decision']):<8} "
              f"{_safe(r['agent']):<9} {_safe(r['tool']):<22} {_safe(r['reason'])}")


def explain(path: str, run_id: str | None = None) -> None:
    from mybroker.explain import render_log
    p = Path(path)
    if p.exists():
        errs = verify(path)
        if errs:
            # Never present a tampered log as fact: say so first, then show it.
            sys.stdout.write(f"WARNING: audit chain verification FAILED ({len(errs)} problem(s)); "
                             "the log below may be tampered with. Run `python -m mybroker.audit verify` "
                             "for details.\n\n")
    sys.stdout.write(render_log(_records(path), run_id))


def main(argv=None) -> int:
    a = list(sys.argv[1:] if argv is None else argv)
    if len(a) == 3 and a[0] == "explain":
        explain(a[1], a[2])
        return 0
    if len(a) != 2 or a[0] not in ("verify", "export", "view", "explain"):
        print(__doc__)
        return 2
    if a[0] == "verify":
        errs = verify(a[1])
        for e in errs:
            print("  -", e)
        print("AUDIT: FAIL" if errs else "AUDIT: PASS")
        return 1 if errs else 0
    try:
        {"export": export, "view": view, "explain": explain}[a[0]](a[1])
    except BrokenPipeError:
        # Piped into `head`/`grep -q`: the consumer closed early. Exit
        # quietly like every well-behaved CLI instead of printing a traceback.
        try:
            sys.stdout.close()
        except Exception:
            pass
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
