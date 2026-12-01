import json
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
