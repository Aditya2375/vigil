import json

import pytest

from mybroker.audit import AuditLog, verify


def _log(tmp_path, n=6):
    p = tmp_path / "a.jsonl"
    log = AuditLog(str(p))
    for i in range(n):
        log.write(run_id="r", agent="finance", tool="t", decision="ALLOW", reason=str(i))
    return p


def test_clean_and_seq_starts_at_zero(tmp_path):
    p = _log(tmp_path)
    assert verify(str(p)) == []
    assert json.loads(p.read_text().splitlines()[0])["seq"] == 0


def test_tamper_modes_detected(tmp_path):
    p = _log(tmp_path)
    L = p.read_text().splitlines()
    cases = {
        "modify": L[:2] + [L[2].replace('"reason": "2"', '"reason": "x"')] + L[3:],
        "delete": L[:2] + L[3:],
        "insert": L[:3] + [L[2]] + L[3:],
        "reorder": L[:1] + [L[2], L[1]] + L[3:],
    }
    for name, lines in cases.items():
        q = tmp_path / f"{name}.jsonl"
        q.write_text("\n".join(lines) + "\n")
        assert verify(str(q)), name


def test_truncation_detected_with_head(tmp_path):
    p = _log(tmp_path)
    p.write_text("\n".join(p.read_text().splitlines()[:-1]) + "\n")
    assert verify(str(p))


def test_signed_head_write_failure_does_not_break_later_appends(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(str(path))
    fields = {"run_id": "r", "agent": "finance", "tool": "t", "decision": "ALLOW", "reason": "checked"}
    log.write(**fields)
    temp_head = tmp_path / "audit.jsonl.head.tmp"
    temp_head.mkdir()
    with pytest.raises(IsADirectoryError):
        log.write(**fields)
    assert verify(str(path))  # the signed head still names the preceding record

    temp_head.rmdir()
    assert log.write(**fields)["seq"] == 2
    assert verify(str(path)) == []


def test_anchor_cross_verification(tmp_path):
    import json
    from broker.audit import AuditLog, verify, verify_anchor

    log_path = tmp_path / "main.jsonl"
    anchor_path = tmp_path / "main.anchor.jsonl"
    log = AuditLog(str(log_path), "test-key", anchor_path=str(anchor_path), anchor_every=2)
    for i in range(6):
        log.record("decision", {"i": i})
    log.anchor_now()

    assert verify(log_path, "test-key").ok
    assert verify_anchor(log_path, anchor_path, "test-key", anchor_every=2).ok

    # Rewriting the tail consistently with the main key still fails the anchor.
    orig_lines = log_path.read_text().splitlines()
    tampered = tmp_path / "tampered.jsonl"
    rec = json.loads(orig_lines[3])
    rec["i"] = 999
    tampered_lines = orig_lines[:]
    tampered_lines[3] = json.dumps(rec)
    tampered.write_text("\n".join(tampered_lines) + "\n")
    assert not verify(tampered, "test-key").ok

    # A truncated main log that stays chain-consistent is caught by the anchor.
    truncated = tmp_path / "truncated.jsonl"
    truncated.write_text("\n".join(orig_lines[:5]) + "\n")
    assert verify(truncated, "test-key").ok  # single-file chain alone looks fine
    assert not verify_anchor(truncated, anchor_path, "test-key", anchor_every=2).ok

    # A forged checkpoint without the derived anchor key is caught.
    forged = tmp_path / "forged.anchor.jsonl"
    cp = json.loads(anchor_path.read_text().splitlines()[0])
    cp["chain_hash"] = "0" * 64
    forged.write_text(json.dumps(cp) + "\n")
    assert not verify_anchor(log_path, forged, "test-key", anchor_every=2).ok
