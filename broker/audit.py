"""Tamper-evident audit trail.

Every broker decision is appended as one JSON Line. Each record carries a
monotonic sequence number, the SHA-256 of the previous record, an HMAC
signature over its own canonical form, and its own chain hash:

    chain_hash(n) = sha256(chain_hash(n-1) || canonical(record_n))

Verification walks the whole file and re-derives every link, which detects:

  * modification  - a changed record no longer matches its own hash
  * insertion     - an injected line breaks the prev-hash linkage / signature
  * deletion      - a missing record breaks the chain for the next record
  * reordering    - out-of-order sequence numbers or chain links

The log stays human-readable JSON Lines, so it can be shipped to a SIEM as-is.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator

GENESIS = "0" * 64


def _canonical(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class AuditLog:
    """Append-only writer. One instance per broker process."""

    def __init__(self, path: str | os.PathLike[str], hmac_key: str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._key = hmac_key.encode("utf-8")
        self._seq, self._prev = self._resume()

    def _resume(self) -> tuple[int, str]:
        """Continue an existing log instead of silently restarting the chain."""
        if not self.path.exists() or self.path.stat().st_size == 0:
            return 0, GENESIS
        last_seq, last_hash = 0, GENESIS
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                last_seq = int(rec.get("seq", last_seq))
                last_hash = rec.get("chain_hash", last_hash)
        return last_seq, last_hash

    def _sign(self, payload: bytes) -> str:
        return hmac.new(self._key, payload, hashlib.sha256).hexdigest()

    def record(self, event: str, details: dict[str, Any]) -> dict[str, Any]:
        seq = self._seq + 1
        rec: dict[str, Any] = {
            "seq": seq,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{int((time.time()%1)*1000):03d}Z",
            "event": event,
            "details": details,
            "prev_hash": self._prev,
        }
        body = _canonical(rec)
        chain_hash = _sha256(self._prev.encode() + b"|" + body)
        rec["chain_hash"] = chain_hash
        rec["signature"] = self._sign(chain_hash.encode())
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        self._seq, self._prev = seq, chain_hash
        return rec


@dataclass
class VerifyResult:
    ok: bool
    records: int
    errors: list[str]


def _iter_lines(path: Path) -> Iterator[tuple[int, str]]:
    with path.open("r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            if raw.strip():
                yield lineno, raw.strip()


def verify(path: str | os.PathLike[str], hmac_key: str | None = None) -> VerifyResult:
    p = Path(path)
    errors: list[str] = []
    if not p.exists():
        return VerifyResult(False, 0, [f"audit log not found: {p}"])
    key = hmac_key.encode() if hmac_key else None
    prev_hash, prev_seq, count = GENESIS, 0, 0
    for lineno, line in _iter_lines(p):
        count += 1
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            errors.append(f"line {lineno}: not valid JSON")
            continue
        seq = rec.get("seq")
        if not isinstance(seq, int):
            errors.append(f"line {lineno}: missing integer seq")
            continue
        if seq != prev_seq + 1:
            errors.append(f"line {lineno}: sequence gap/jump (expected {prev_seq + 1}, got {seq})")
        if rec.get("prev_hash") != prev_hash:
            errors.append(f"line {lineno}: prev_hash mismatch (chain broken)")
        body = _canonical({k: rec[k] for k in ("seq", "ts", "event", "details", "prev_hash") if k in rec})
        chain = _sha256(prev_hash.encode() + b"|" + body)
        if rec.get("chain_hash") != chain:
            errors.append(f"line {lineno}: record content modified (chain hash mismatch)")
        if key is not None:
            sig = hmac.new(key, chain.encode(), hashlib.sha256).hexdigest()
            if rec.get("signature") != sig:
                errors.append(f"line {lineno}: signature mismatch")
        prev_hash, prev_seq = rec.get("chain_hash", prev_hash), seq
    return VerifyResult(not errors, count, errors)


def verify_main(argv: Iterable[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vigil-audit", description="Verify a Vigil hash-chained audit log")
    ap.add_argument("command", choices=["verify", "test"])
    ap.add_argument("path", nargs="?", default=os.environ.get("VIGIL_AUDIT_LOG", "audit/vigil-audit.jsonl"))
    ap.add_argument("--key", default=os.environ.get("VIGIL_HMAC_KEY", "vigil-dev-key"))
    args = ap.parse_args(list(argv) if argv is not None else None)

    if args.command == "test":
        return _self_test(args.key)

    result = verify(args.path, args.key)
    if result.ok:
        print(f"AUDIT: PASS ({result.records} records, chain intact)")
        return 0
    print(f"AUDIT: FAIL ({len(result.errors)} problem(s) in {result.records} records)")
    for e in result.errors[:20]:
        print(f"  - {e}")
    return 1


def _self_test(key: str) -> int:
    """Write a fresh log, then tamper with copies to prove detection works."""
    import tempfile

    tmp = Path(tempfile.mkdtemp(prefix="vigil-audit-test-"))
    good = tmp / "good.jsonl"
    log = AuditLog(good, key)
    for i in range(5):
        log.record("decision", {"i": i, "decision": "ALLOW"})
    checks: list[tuple[str, bool]] = [("clean log verifies", verify(good, key).ok)]

    lines = good.read_text().splitlines()

    mod = tmp / "modified.jsonl"
    r = json.loads(lines[2])
    r["details"]["decision"] = "BLOCK"
    lines[2] = json.dumps(r)
    mod.write_text("\n".join(lines) + "\n")
    checks.append(("modification detected", not verify(mod, key).ok))

    dele = tmp / "deleted.jsonl"
    dele.write_text("\n".join(lines[:2] + lines[3:]) + "\n")
    checks.append(("deletion detected", not verify(dele, key).ok))

    ins = tmp / "inserted.jsonl"
    fake = json.loads(lines[2])
    lines2 = lines[:2] + [json.dumps(fake)] + lines[2:]
    ins.write_text("\n".join(lines2) + "\n")
    checks.append(("insertion detected", not verify(ins, key).ok))

    reo = tmp / "reordered.jsonl"
    lines3 = lines[:]
    lines3[1], lines3[2] = lines3[2], lines3[1]
    reo.write_text("\n".join(lines3) + "\n")
    checks.append(("reordering detected", not verify(reo, key).ok))

    ok = all(passed for _, passed in checks)
    for name, passed in checks:
        print(f"  {'PASS' if passed else 'FAIL'}  {name}")
    print("AUDIT SELF-TEST:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(verify_main())
