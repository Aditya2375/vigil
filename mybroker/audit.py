"""Tamper-evident audit log for the Vigil Sentinel broker.

One JSON object per line. Required fields (audit-contract): seq (from 0), ts, run_id, agent, tool,
decision, reason. Each record also carries prev_hash and an HMAC signature over its canonical form, and a
signed head file records the last seq and hash so truncating the tail is detected too.

    python -m mybroker.audit verify LOG      exit 0 only if intact
    python -m mybroker.audit export LOG      SIEM-style JSON lines (flat key/value, no hashes)
    python -m mybroker.audit view LOG        human-readable table
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import threading
import time
from pathlib import Path

GENESIS = "0" * 64
FIELDS = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason")


def _key() -> bytes:
    return os.environ.get("VIGIL_AUDIT_KEY", "vigil-audit-dev-key").encode()


def _canon(rec: dict) -> bytes:
    return json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _mac(data: bytes) -> str:
    return hmac.new(_key(), data, hashlib.sha256).hexdigest()


def _head_path(p: Path) -> Path:
    return p.with_suffix(p.suffix + ".head")


class AuditLog:
    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._seq, self._prev = 0, GENESIS
        if self.path.exists() and self.path.stat().st_size:
            last = [json.loads(x) for x in self.path.read_text().splitlines() if x.strip()][-1]
            self._seq, self._prev = last["seq"] + 1, last["hash"]

    def write(self, **fields) -> dict:
        with self._lock:
            rec = {"seq": self._seq, "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
                   + f".{int(time.time() * 1000) % 1000:03d}Z", **fields, "prev_hash": self._prev}
            rec["hash"] = hashlib.sha256(_canon(rec)).hexdigest()
            rec["sig"] = _mac(rec["hash"].encode())
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            head = {"seq": rec["seq"], "hash": rec["hash"]}
            head["sig"] = _mac(_canon(head))
            _head_path(self.path).write_text(json.dumps(head))
            self._seq, self._prev = rec["seq"] + 1, rec["hash"]
            return rec


def verify(path: str) -> list[str]:
    p = Path(path)
    if not p.exists():
        return [f"log not found: {p}"]
    errs: list[str] = []
    prev, want, last = GENESIS, 0, None
    for n, line in enumerate((x for x in p.read_text().splitlines() if x.strip()), 1):
        try:
            rec = json.loads(line)
        except ValueError:
            errs.append(f"line {n}: not valid JSON")
            continue
        body = {k: v for k, v in rec.items() if k not in ("hash", "sig")}
        if any(f not in rec for f in FIELDS):
            errs.append(f"line {n}: required field missing")
        if rec.get("seq") != want:
            errs.append(f"line {n}: sequence break (expected {want}, got {rec.get('seq')}): record deleted, inserted or reordered")
        if rec.get("prev_hash") != prev:
            errs.append(f"line {n}: chain link broken")
        h = hashlib.sha256(_canon(body)).hexdigest()
        if rec.get("hash") != h:
            errs.append(f"line {n}: record content modified")
        elif not hmac.compare_digest(str(rec.get("sig")), _mac(h.encode())):
            errs.append(f"line {n}: signature invalid")
        prev, want, last = rec.get("hash", prev), (rec.get("seq") if isinstance(rec.get("seq"), int) else want) + 1, rec
    hp = _head_path(p)
    if hp.exists() and last is not None:
        try:
            head = json.loads(hp.read_text())
            sig = head.pop("sig", "")
            if not hmac.compare_digest(sig, _mac(_canon(head))):
                errs.append("head file signature invalid")
            elif head["seq"] != last.get("seq") or head["hash"] != last.get("hash"):
                errs.append("log tail does not match signed head: records truncated or replaced")
        except (ValueError, KeyError):
            errs.append("head file unreadable")
    return errs


def _records(path: str):
    for line in Path(path).read_text().splitlines():
        if line.strip():
            yield json.loads(line)


def export(path: str) -> None:
    for r in _records(path):
        out = {k: v for k, v in r.items() if k not in ("hash", "sig", "prev_hash")}
        out["source"], out["event_type"] = "vigil-broker", "tool_call_decision"
        print(json.dumps(out, ensure_ascii=False))


def view(path: str) -> None:
    for r in _records(path):
        print(f"#{r['seq']:<4} {r['ts']}  {r['decision']:<8} {r['agent']:<9} {r['tool']:<22} {r['reason']}")


def main(argv=None) -> int:
    a = list(sys.argv[1:] if argv is None else argv)
    if len(a) != 2 or a[0] not in ("verify", "export", "view"):
        print(__doc__)
        return 2
    if a[0] == "verify":
        errs = verify(a[1])
        for e in errs:
            print("  -", e)
        print("AUDIT: FAIL" if errs else "AUDIT: PASS")
        return 1 if errs else 0
    {"export": export, "view": view}[a[0]](a[1])
    return 0


if __name__ == "__main__":
    sys.exit(main())
