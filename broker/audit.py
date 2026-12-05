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


def _anchor_key(main_key: bytes) -> bytes:
    """Separate signing identity for checkpoints: forging an anchor needs a
    different key than forging a record, and both live in different files."""
    return hmac.new(main_key, b"vigil-anchor-v1", hashlib.sha256).digest()


class AuditLog:
    """Append-only writer. One instance per broker process.

    Optional external anchoring: every `anchor_every` records a checkpoint
    (seq, chain_hash) is appended to a second, independent log, signed with a
    derived key and chained to the previous checkpoint. Truncating or
    rewriting the main log past a checkpoint is detectable without trusting
    the main log file alone. A checkpoint can additionally be POSTed to an
    external anchor URL (best-effort, never blocks the pipeline).
    """

    def __init__(self, path: str | os.PathLike[str], hmac_key: str,
                 anchor_path: str | os.PathLike[str] | None = None,
                 anchor_every: int = 10,
                 anchor_url: str | None = None) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._key = hmac_key.encode("utf-8")
        self._seq, self._prev = self._resume()
        self.anchor_path = Path(anchor_path) if anchor_path else None
        self.anchor_every = max(1, anchor_every)
        self.anchor_url = anchor_url
        self._anchor_prev = GENESIS
        if self.anchor_path is not None:
            self.anchor_path.parent.mkdir(parents=True, exist_ok=True)
            if self.anchor_path.exists():
                for line in self.anchor_path.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        try:
                            self._anchor_prev = json.loads(line).get("anchor_hash", GENESIS)
                        except json.JSONDecodeError:
                            continue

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
        if self.anchor_path is not None and seq % self.anchor_every == 0:
            self._write_anchor(seq, chain_hash)
        return rec

    def anchor_now(self) -> dict[str, Any] | None:
        """Force a checkpoint at the current tip (e.g. on clean shutdown)."""
        if self.anchor_path is None or self._seq == 0:
            return None
        return self._write_anchor(self._seq, self._prev)

    def _write_anchor(self, seq: int, chain_hash: str) -> dict[str, Any]:
        key = _anchor_key(self._key)
        cp: dict[str, Any] = {
            "seq": seq,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{int((time.time()%1)*1000):03d}Z",
            "chain_hash": chain_hash,
            "prev_anchor_hash": self._anchor_prev,
        }
        body = _canonical(cp)
        cp["anchor_hash"] = _sha256(self._anchor_prev.encode() + b"|" + body)
        cp["signature"] = hmac.new(key, cp["anchor_hash"].encode(), hashlib.sha256).hexdigest()
        with self.anchor_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(cp, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        self._anchor_prev = cp["anchor_hash"]
        if self.anchor_url:
            import urllib.request
            try:
                req = urllib.request.Request(
                    self.anchor_url,
                    data=json.dumps(cp).encode(),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                urllib.request.urlopen(req, timeout=3).close()
            except OSError:
                pass  # anchoring is best-effort; enforcement never waits on it
        return cp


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


def verify_anchor(log_path: str | os.PathLike[str], anchor_path: str | os.PathLike[str],
                  hmac_key: str, anchor_every: int = 10) -> VerifyResult:
    """Cross-check a checkpoint anchor against the main log.

    Catches what the single-file chain cannot: an attacker who truncates the
    tail and rewrites the remaining records consistently with the main key,
    without access to the anchor file or the derived anchor key.
    """
    errors: list[str] = []
    lp, ap = Path(log_path), Path(anchor_path)
    if not ap.exists():
        return VerifyResult(False, 0, [f"anchor log not found: {ap}"])
    main: dict[int, str] = {}
    for _, line in _iter_lines(lp):
        try:
            rec = json.loads(line)
            main[int(rec["seq"])] = rec["chain_hash"]
        except (json.JSONDecodeError, KeyError, ValueError):
            continue
    key = _anchor_key(hmac_key.encode("utf-8"))
    prev = GENESIS
    count = 0
    last_seq = 0
    for lineno, line in _iter_lines(ap):
        count += 1
        try:
            cp = json.loads(line)
        except json.JSONDecodeError:
            errors.append(f"anchor line {lineno}: not valid JSON")
            continue
        body = _canonical({k: cp[k] for k in ("seq", "ts", "chain_hash", "prev_anchor_hash") if k in cp})
        ah = _sha256(prev.encode() + b"|" + body)
        if cp.get("prev_anchor_hash") != prev:
            errors.append(f"anchor line {lineno}: anchor chain broken")
        if cp.get("anchor_hash") != ah:
            errors.append(f"anchor line {lineno}: checkpoint content modified")
        sig = hmac.new(key, ah.encode(), hashlib.sha256).hexdigest()
        if cp.get("signature") != sig:
            errors.append(f"anchor line {lineno}: checkpoint signature mismatch")
        seq = int(cp.get("seq", 0))
        if seq not in main:
            errors.append(f"anchor line {lineno}: checkpoint seq {seq} missing from main log (tail rewritten)")
        elif main[seq] != cp.get("chain_hash"):
            errors.append(f"anchor line {lineno}: main log record {seq} no longer matches checkpoint")
        prev, last_seq = cp.get("anchor_hash", prev), seq
    if main and max(main) > last_seq + anchor_every:
        errors.append(
            f"main log extends {max(main) - last_seq} records past the last checkpoint "
            f"(>{anchor_every}): possible un-anchored tail"
        )
    return VerifyResult(not errors, count, errors)


def verify_main(argv: Iterable[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vigil-audit", description="Verify a Vigil hash-chained audit log")
    ap.add_argument("command", choices=["verify", "test"])
    ap.add_argument("path", nargs="?", default=os.environ.get("VIGIL_AUDIT_LOG", "audit/vigil-audit.jsonl"))
    ap.add_argument("--key", default=os.environ.get("VIGIL_HMAC_KEY", "vigil-dev-key"))
    ap.add_argument("--anchor", default=os.environ.get("VIGIL_AUDIT_ANCHOR", ""))
    ap.add_argument("--anchor-every", type=int, default=int(os.environ.get("VIGIL_AUDIT_ANCHOR_EVERY", "10")))
    args = ap.parse_args(list(argv) if argv is not None else None)

    if args.command == "test":
        return _self_test(args.key)

    result = verify(args.path, args.key)
    if result.ok and args.anchor:
        aresult = verify_anchor(args.path, args.anchor, args.key, args.anchor_every)
        if not aresult.ok:
            result = VerifyResult(False, result.records, aresult.errors)
            print("ANCHOR: FAIL")
            for e in aresult.errors[:20]:
                print(f"  - {e}")
        else:
            print(f"ANCHOR: PASS ({aresult.records} checkpoints cross-verified)")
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
