"""Non-curses logic of the terminal UI: tailing, filtering, rendering, scrolling."""

import json
import os

from dashboard import tui


def _rec(seq, decision="ALLOW", **kw):
    return {"seq": seq, "ts": "2026-12-06T10:11:12.345Z", "event": "decision",
            "agent": "agent-a", "tool": "read_file", "decision": decision,
            "risk": 10, "signals": [], **kw}


def _write(path, records, mode="w", trailing_newline=True):
    with open(path, mode, encoding="utf-8") as f:
        body = "\n".join(json.dumps(r) for r in records)
        f.write(body + ("\n" if trailing_newline else ""))


# -- LogTail -----------------------------------------------------------------

def test_tail_reads_only_appended_records(tmp_path):
    log = tmp_path / "a.jsonl"
    _write(log, [_rec(0), _rec(1)])
    t = tui.LogTail(str(log))
    assert t.poll() is True
    assert [r["seq"] for r in t.records] == [0, 1]
    assert t.poll() is False  # nothing new
    _write(log, [_rec(2)], mode="a")
    assert t.poll() is True
    assert [r["seq"] for r in t.records] == [0, 1, 2]


def test_tail_buffers_partial_trailing_line(tmp_path):
    log = tmp_path / "a.jsonl"
    full = json.dumps(_rec(0)) + "\n"
    half = json.dumps(_rec(1))
    log.write_text(full + half[:10], encoding="utf-8")
    t = tui.LogTail(str(log))
    t.poll()
    assert [r["seq"] for r in t.records] == [0]
    assert t.bad_lines == 0  # the half-written line is not counted as garbage
    with open(log, "a", encoding="utf-8") as f:
        f.write(half[10:] + "\n")
    t.poll()
    assert [r["seq"] for r in t.records] == [0, 1]


def test_tail_reloads_when_file_shrinks(tmp_path):
    log = tmp_path / "a.jsonl"
    _write(log, [_rec(0), _rec(1), _rec(2)])
    t = tui.LogTail(str(log))
    t.poll()
    before = t.reset_count
    _write(log, [_rec(9)])  # truncated and rewritten
    assert t.poll() is True
    assert t.reset_count == before + 1
    assert [r["seq"] for r in t.records] == [9]


def test_tail_reloads_when_file_replaced(tmp_path):
    log = tmp_path / "a.jsonl"
    _write(log, [_rec(0)])
    t = tui.LogTail(str(log))
    t.poll()
    other = tmp_path / "b.jsonl"
    _write(other, [_rec(5), _rec(6), _rec(7)])
    os.replace(other, log)
    t.poll()
    assert [r["seq"] for r in t.records] == [5, 6, 7]


def test_tail_counts_garbage_and_handles_missing_file(tmp_path):
    log = tmp_path / "a.jsonl"
    t = tui.LogTail(str(log))
    assert t.poll() is False and t.records == []
    log.write_text('{"seq": 0}\nnot json\n[1,2]\n', encoding="utf-8")
    t.poll()
    assert len(t.records) == 1 and t.bad_lines == 2
    log.unlink()
    assert t.poll() is True and t.records == []


# -- filtering and counts ----------------------------------------------------

def test_filter_flagged_decision_and_query():
    recs = [_rec(0, "ALLOW"), _rec(1, "BLOCK", agent="evil-bot"),
            _rec(2, "ALLOW_WITH_MONITORING", signals=["exfil_url"]),
            {"seq": 3, "event": "policy_reload", "version": 2}]
    assert [r["seq"] for r in tui.filter_records(recs, flagged_only=True)] == [1, 2]
    assert [r["seq"] for r in tui.filter_records(recs, decision="BLOCK")] == [1]
    assert [r["seq"] for r in tui.filter_records(recs, query="EVIL")] == [1]
    assert [r["seq"] for r in tui.filter_records(recs, query="exfil")] == [2]
    assert [r["seq"] for r in tui.filter_records(recs, query="reload")] == [3]


def test_search_ignores_integrity_fields():
    r = _rec(0, chain_hash="deadbeef", signature="cafe")
    assert not tui.matches(r, "deadbeef")
    assert not tui.matches(r, "cafe")


def test_decision_counts_only_count_decision_events():
    recs = [_rec(0, "BLOCK"), _rec(1, "BLOCK"), _rec(2, "ALLOW"),
            {"event": "result_scan", "decision": "BLOCK"}]
    c = tui.decision_counts(recs)
    assert c["BLOCK"] == 2 and c["ALLOW"] == 1 and c["STEP_UP_VALIDATION"] == 0


# -- rendering ---------------------------------------------------------------

def test_row_text_fits_width_and_aligns_with_header():
    r = _rec(42, "ALLOW_WITH_MONITORING", tool="x" * 60, signals=["a", "b"])
    for width in (50, 80, 120, 200):
        row, head = tui.row_text(r, width), tui.header_text(width)
        assert len(row) <= width and len(head) <= width
    row = tui.row_text(r, 200)
    head = tui.header_text(200)
    assert row.index("o MONITOR") == head.index("DECISION")  # icon + label under the heading
    assert "~" in row  # long tool name is visibly truncated
    assert row.rstrip().endswith("a, b")


def test_layout_fills_width_exactly_and_drops_columns_when_narrow():
    for width in (56, 60, 79, 80, 100, 140, 220):
        cols = tui.layout(width)
        used = sum(w for _k, _t, w, _a in cols) + len(cols) - 1
        assert used == width or (used > width and width < 60), (width, used)
        keys = [k for k, *_ in cols]
        assert {"seq", "time", "agent", "tool", "decision", "risk"} <= set(keys)
    assert "event" not in [k for k, *_ in tui.layout(70)]
    assert "signals" in [k for k, *_ in tui.layout(140)]


def test_unicode_rows_have_the_same_width_as_ascii_rows():
    r = _rec(7, "BLOCK", risk=83, signals=["exfil_url"])
    for width in (80, 120, 180):
        assert len(tui.row_text(r, width, tui.UNICODE)) == len(tui.row_text(r, width, tui.ASCII))


def test_risk_bar_and_sparkline():
    u = tui.UNICODE
    assert tui.risk_bar(100, 5, u) == "█████"
    assert tui.risk_bar(0, 5, u) == "     "
    assert tui.risk_bar(50, 5, u) == "██▌  "      # 2.5 cells: half block
    assert len(tui.risk_bar(37, 5, u)) == 5
    assert tui.risk_bar(None, 4, u) == "    "
    assert tui.risk_bar(60, 5, tui.ASCII) == "###  "
    assert tui.sparkline([0, 50, 100], 10, u) == "▁▅█"
    assert tui.sparkline(list(range(100)), 10, u) == tui.sparkline(list(range(90, 100)), 10, u)
    assert tui.risk_role(80) == "critical" and tui.risk_role(45) == "warning" and tui.risk_role(5) == "good"


def test_rendered_text_has_no_control_bytes():
    evil = "\x1b]52;c;cGF5bG9hZA==\x07\x9b2J\nX"
    r = _rec(0, agent=evil, tool=evil, signals=[evil], reason=evil)
    texts = [tui.row_text(r, 300), tui.row_text(r, 300, tui.UNICODE)] + tui.detail_lines(r, 80)
    for t in texts:
        assert not any(ord(ch) < 0x20 or ch in "\x7f\x9b" for ch in t), repr(t)


def test_detail_lines_wrap_and_put_integrity_last():
    r = {"seq": 1, "chain_hash": "h" * 64, "reason": "word " * 40}
    lines = tui.detail_lines(r, 60)
    assert all(len(line) <= 60 for line in lines)
    assert lines[0].strip().startswith("seq:")
    assert "chain_hash:" in lines[-1] or any("chain_hash:" in line for line in lines[-2:])


# -- view / scrolling --------------------------------------------------------

def test_view_follows_tail_until_user_scrolls_up():
    v = tui.View()
    v.clamp(100, 10)
    assert v.sel == 99 and v.top == 90 and v.follow
    v.move(-1, 100, 10)
    assert v.sel == 98 and not v.follow
    v.clamp(150, 10)  # new records arrive: selection stays put
    assert v.sel == 98
    v.end(150, 10)
    assert v.sel == 149 and v.follow


def test_view_paging_and_home_keep_selection_visible():
    v = tui.View(follow=False)
    v.clamp(100, 10)
    v.move(25, 100, 10)
    assert v.top <= v.sel < v.top + 10
    v.home(100, 10)
    assert v.sel == 0 and v.top == 0
    v.move(-5, 100, 10)
    assert v.sel == 0
    v.clamp(0, 10)
    assert v.sel == 0 and v.top == 0


# -- kit log vocabulary and honest verify (reviewer findings) -------------------

def _kit_rec(seq, decision, **kw):
    return {"seq": seq, "ts": "2026-12-07T03:04:05.678Z", "event": "call",
            "agent": "hr", "tool": "send_email", "decision": decision,
            "risk": 20, "signals": [], **kw}


def test_kit_vocabulary_normalised(tmp_path):
    log = tmp_path / "kit.jsonl"
    _write(log, [_kit_rec(0, "ALLOW"), _kit_rec(1, "MONITOR"),
                 _kit_rec(2, "STEP_UP"), _kit_rec(3, "BLOCK")])
    recs = tui.read_records(str(log))
    counts = tui.decision_counts(recs)
    assert counts == {"ALLOW": 1, "ALLOW_WITH_MONITORING": 1, "STEP_UP_VALIDATION": 1, "BLOCK": 1}
    assert len(tui.filter_records(recs, flagged_only=True)) == 3
    assert recs[1]["decision"] == "ALLOW_WITH_MONITORING"
    assert recs[1]["_kit_decision"] == "MONITOR"  # raw kit value kept (integrity fields show last)


def test_verify_message_honest_without_key(tmp_path, monkeypatch):
    from broker.audit import AuditLog
    monkeypatch.delenv("VIGIL_AUDIT_KEY", raising=False)
    monkeypatch.delenv("VIGIL_HMAC_KEY", raising=False)
    log = tmp_path / "a.jsonl"
    AuditLog(str(log), "k").record("decision", {"agent": "a", "tool": "t", "decision": "ALLOW"})
    ok, _label, kind, text = tui.verify_log_status(str(log))
    assert ok and kind == "ok"
    assert "HMAC" in text and "not checked" in text
    assert "HMAC intact" not in text


def test_verify_message_with_key_no_head(tmp_path, monkeypatch):
    from broker.audit import AuditLog
    monkeypatch.setenv("VIGIL_AUDIT_KEY", "k")
    log = tmp_path / "b.jsonl"
    AuditLog(str(log), "k").record("decision", {"agent": "a", "tool": "t", "decision": "ALLOW"})
    ok, _label, _kind, text = tui.verify_log_status(str(log))
    assert ok
    assert "HMAC intact" in text and "no signed .head" in text


def test_verify_message_with_key_and_head(tmp_path, monkeypatch):
    from broker.audit import AuditLog
    monkeypatch.setenv("VIGIL_AUDIT_KEY", "k")
    log = tmp_path / "c.jsonl"
    AuditLog(str(log), "k", head_file=True).record("decision", {"agent": "a", "tool": "t", "decision": "ALLOW"})
    ok, _label, _kind, text = tui.verify_log_status(str(log))
    assert ok
    assert "signed head intact" in text
