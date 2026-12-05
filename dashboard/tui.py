#!/usr/bin/env python3
"""Vigil terminal UI: a live, color-coded tail of the audit log with
filters and one-key chain verification. Zero dependencies beyond curses.

    python dashboard/tui.py [--log audit/vigil-audit.jsonl]

Keys:  a/all  f/flagged only  d/cycle decision filter  v/verify chain
       r/reload from disk  q/quit
"""

from __future__ import annotations

import argparse
import curses
import json
import os
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from broker import audit as audit_mod

DECISION_COLORS = {
    "ALLOW": 2,                    # green
    "ALLOW_WITH_MONITORING": 3,    # yellow
    "STEP_UP_VALIDATION": 4,       # blue
    "BLOCK": 1,                    # red
}
DECISION_CYCLE = [None, "ALLOW", "ALLOW_WITH_MONITORING", "STEP_UP_VALIDATION", "BLOCK"]


def read_records(log_path: str) -> list[dict]:
    p = Path(log_path)
    if not p.exists():
        return []
    out = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


# Audit content is attacker-influenced (tool names, arguments, reasons): a
# raw ESC or CSI byte in a record would let a log line drive the terminal
# (clipboard write, title spoof, screen clear). Render control bytes visible.
_CTRL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f\x9b]")


def _safe(value) -> str:
    return _CTRL.sub("?", str(value))


def row_text(r: dict) -> str:
    ts = _safe(r.get("ts", "")).replace("T", " ").replace("Z", "")[:23]
    bits = [f"{r.get('seq', ''):>5}", ts, f"{_safe(r.get('event', '')):<18}"]
    if r.get("agent"):
        bits.append(f"{_safe(r['agent']):<22}")
    if r.get("tool"):
        bits.append(f"{_safe(r['tool']):<20}")
    if r.get("decision"):
        bits.append(f"{_safe(r['decision']):<22}")
    if r.get("risk") is not None:
        bits.append(f"risk={r['risk']}")
    return " ".join(bits)


def run(stdscr, log_path: str) -> None:
    curses.curs_set(0)
    curses.start_color()
    try:
        curses.use_default_colors()
        bg = -1
    except curses.error:
        bg = curses.COLOR_BLACK  # terminal cannot do default colors
    for pair, fg in ((1, curses.COLOR_RED), (2, curses.COLOR_GREEN),
                     (3, curses.COLOR_YELLOW), (4, curses.COLOR_BLUE)):
        try:
            curses.init_pair(pair, fg, bg)
        except curses.error:
            pass  # monochrome terminal: rows fall back to plain text
    stdscr.timeout(2000)

    flagged_only = False
    decision_filter = None
    status = ""
    mtime = 0.0
    records: list[dict] = []

    while True:
        try:
            m = os.path.getmtime(log_path)
        except OSError:
            m = 0.0
        if m != mtime:
            mtime = m
            records = read_records(log_path)

        rows = [r for r in records
                if (not flagged_only or r.get("decision") in ("BLOCK", "STEP_UP_VALIDATION",
                                                              "ALLOW_WITH_MONITORING"))
                and (decision_filter is None or r.get("decision") == decision_filter)]

        stdscr.erase()
        h, w = stdscr.getmaxyx()
        if h < 5 or w < 40:
            stdscr.addnstr(0, 0, "terminal too small", max(0, w - 1))
            stdscr.refresh()
            if stdscr.getch() == ord("q"):
                return
            continue
        dec = [r for r in records if r.get("event") == "decision"]
        blocked = sum(1 for r in dec if r.get("decision") == "BLOCK")
        header = (f" Vigil audit tail - {log_path} | {len(records)} records, "
                  f"{len(dec)} decisions, {blocked} blocked "
                  f"| filter: {'flagged' if flagged_only else 'all'}"
                  f"{('/' + decision_filter) if decision_filter else ''} ")
        stdscr.addnstr(0, 0, header, w - 1, curses.A_REVERSE)

        for i, r in enumerate(rows[-(h - 3):], start=1):
            color = curses.color_pair(DECISION_COLORS.get(r.get("decision"), 0))
            stdscr.addnstr(i, 0, row_text(r), w - 1, color)

        stdscr.addnstr(h - 2, 0, status[: w - 1], curses.A_BOLD)
        stdscr.addnstr(h - 1, 0, " a all | f flagged | d decision | v verify chain | q quit "[: w - 1],
                       curses.A_REVERSE)
        stdscr.refresh()

        key = stdscr.getch()
        if key == ord("q"):
            return
        if key == ord("a"):
            flagged_only = False
            decision_filter = None
        elif key == ord("f"):
            flagged_only = not flagged_only
        elif key == ord("d"):
            idx = DECISION_CYCLE.index(decision_filter)
            decision_filter = DECISION_CYCLE[(idx + 1) % len(DECISION_CYCLE)]
        elif key == ord("v"):
            result = audit_mod.verify(log_path, os.environ.get("VIGIL_AUDIT_KEY") or None)
            status = (f"chain OK: {result.records} records verified" if result.ok
                      else "CHAIN BROKEN: " + "; ".join(_safe(e) for e in result.errors[:2]))
        elif key == ord("r"):
            mtime = 0.0
            status = f"reloaded {time.strftime('%H:%M:%S')}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", default=os.environ.get("VIGIL_AUDIT_LOG", "audit/vigil-audit.jsonl"))
    args = ap.parse_args()
    curses.wrapper(run, args.log)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
