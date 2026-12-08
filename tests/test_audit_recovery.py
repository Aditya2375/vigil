"""Recovery and concurrency tests for the shared audit writer."""

def test_audit_resume_repairs_crash_torn_tail(tmp_path):
    """A crash mid-append leaves a partial final line; the next broker run
    must remove it instead of chaining onto a permanently unverifiable log."""
    from broker.audit import AuditLog, verify
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p, "key")
    log.record("decision", run_id="r", agent="a", tool="t", decision="ALLOW", reason="ok")
    log.record("decision", run_id="r", agent="a", tool="t", decision="BLOCK", reason="bad")
    with p.open("a", encoding="utf-8") as fh:  # simulated torn write
        fh.write('{"seq": 2, "ts": "2026-01-01T00:00:00.000Z", "even')
    log2 = AuditLog(p, "key")
    assert log2._seq == 2
    log2.record("decision", run_id="r", agent="a", tool="t", decision="ALLOW", reason="ok")
    result = verify(p, "key")
    assert result.ok, result.errors
    assert result.records == 3


def test_audit_resume_keeps_mid_log_corruption_for_verify(tmp_path):
    """Corruption with valid records after it is tampering, not a crash: the
    resume must not erase it, and verify() must flag it."""
    from broker.audit import AuditLog, verify
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p, "key")
    for i in range(3):
        log.record("decision", run_id="r", agent="a", tool="t", decision="ALLOW", reason=f"r{i}")
    lines = p.read_text(encoding="utf-8").splitlines(keepends=True)
    lines[1] = '{"seq": 1, "tampered": tru\n'
    p.write_text("".join(lines), encoding="utf-8")
    log2 = AuditLog(p, "key")
    log2.record("decision", run_id="r", agent="a", tool="t", decision="ALLOW", reason="r3")
    text = p.read_text(encoding="utf-8")
    assert "tampered" in text  # evidence preserved
    result = verify(p, "key")
    assert not result.ok


def test_audit_head_file_atomic_and_valid(tmp_path):
    from broker.audit import AuditLog, verify_head
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p, "key", head_file=True)
    for i in range(3):
        log.record("decision", run_id="r", agent="a", tool="t", decision="ALLOW", reason=f"r{i}")
    assert not (tmp_path / "audit.jsonl.head.tmp").exists()
    result = verify_head(p, "key")
    assert result.ok, result.errors


def test_audit_concurrent_writers_keep_chain_intact(tmp_path):
    """Two threads recording at once must never mint duplicate seqs or fork
    the chain: the writer serialises its read-modify-write."""
    import threading
    from broker.audit import AuditLog, verify
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p, "key")

    def writer(n):
        for i in range(25):
            log.record("decision", run_id=f"r{n}", agent=f"a{n}", tool="t",
                       decision="ALLOW", reason=f"{n}-{i}")

    threads = [threading.Thread(target=writer, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    result = verify(p, "key")
    assert result.ok, result.errors
    assert result.records == 100
