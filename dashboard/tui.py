#!/usr/bin/env python3
"""Vigil terminal UI: a live, color-coded tail of the audit log with
navigation, search, a record detail pane and one-key chain verification.
Zero dependencies beyond curses.

    python dashboard/tui.py [--log audit/vigil-audit.jsonl]

Keys:
  up/down j/k  move        PgUp/PgDn  page        g/G  top / bottom (follow)
  Enter        details     /          search      Esc  clear search
  a  all       f  flagged only        d  cycle decision filter
  v  verify chain          r  reload from disk    ?  help     q  quit
"""

from __future__ import annotations

import argparse
import curses
import json
import os
import re
import sys
import textwrap
import time
from dataclasses import dataclass, field

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from broker import audit as audit_mod

DECISION_COLORS = {
    "ALLOW": 2,                    # green
    "ALLOW_WITH_MONITORING": 3,    # yellow
    "STEP_UP_VALIDATION": 4,       # blue
    "BLOCK": 1,                    # red
}
DECISION_SHORT = {
    "ALLOW": "ALLOW",
    "ALLOW_WITH_MONITORING": "MONITOR",
    "STEP_UP_VALIDATION": "STEP-UP",
    "BLOCK": "BLOCK",
}
DECISION_CYCLE = [None, "ALLOW", "ALLOW_WITH_MONITORING", "STEP_UP_VALIDATION", "BLOCK"]
FLAGGED = frozenset({"BLOCK", "STEP_UP_VALIDATION", "ALLOW_WITH_MONITORING"})
HIGH_RISK = 70  # risk at or above this is drawn bold
# Integrity fields are noise in search and detail views; verification owns them.
_HIDDEN_FIELDS = frozenset({"chain_hash", "prev_hash", "signature"})

# (title, width, extractor). Width None = take the remaining space.
COLUMNS = (
    ("SEQ", 5, lambda r: str(r.get("seq", ""))),
    ("TIME", 14, lambda r: _short_ts(r.get("ts", ""))),
    ("EVENT", 16, lambda r: r.get("event", "")),
    ("AGENT", 18, lambda r: r.get("agent", "")),
    ("TOOL", 18, lambda r: r.get("tool", "")),
    ("DECISION", 8, lambda r: DECISION_SHORT.get(r.get("decision"), r.get("decision", ""))),
    ("RISK", 4, lambda r: "" if r.get("risk") is None else str(r["risk"])),
    ("SIGNALS", None, lambda r: ",".join(map(str, r.get("signals") or []))),
)

HELP_LINES = [
    "Vigil audit TUI - keys",
    "",
    "  Up/Down, j/k     move selection",
    "  PgUp/PgDn        page up / down",
    "  g / Home         jump to first record",
    "  G / End          jump to last record and follow new ones",
    "  Enter            toggle detail pane for the selected record",
    "  /                search (agent, tool, event, signals...)",
    "  Esc              clear search",
    "  a                show all (clear every filter)",
    "  f                toggle flagged-only (monitor / step-up / block)",
    "  d                cycle decision filter",
    "  v                verify the audit hash chain",
    "  r                reload log from disk",
    "  ?                this help        q  quit",
    "",
    "  press any key to close",
]


# Audit content is attacker-influenced (tool names, arguments, reasons): a
# raw ESC or CSI byte in a record would let a log line drive the terminal
# (clipboard write, title spoof, screen clear). Render control bytes visible.
_CTRL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f\x9b]")


def _safe(value) -> str:
    return _CTRL.sub("?", str(value))


def _short_ts(ts) -> str:
    """'2026-12-06T10:11:12.345Z' -> '12-06 10:11:12'."""
    s = _safe(ts).replace("T", " ").replace("Z", "")
    return s[5:19] if len(s) >= 19 else s


def _fit(text: str, width: int) -> str:
    """Pad or truncate to exactly `width` cells, marking truncation with '~'."""
    if width <= 0:
        return ""
    if len(text) > width:
        return text[: width - 1] + "~" if width > 1 else text[:width]
    return text.ljust(width)


def row_text(r: dict, width: int = 200) -> str:
    """One table row, every cell sanitised and fitted to its column."""
    cells, used = [], 0
    for _title, w, get in COLUMNS:
        if w is None:
            w = max(0, width - used)
        cells.append(_fit(_safe(get(r)), w))
        used += w + 1
        if used >= width:
            break
    return " ".join(cells)[:width]


def header_text(width: int = 200) -> str:
    cells, used = [], 0
    for title, w, _get in COLUMNS:
        if w is None:
            w = max(0, width - used)
        cells.append(_fit(title, w))
        used += w + 1
        if used >= width:
            break
    return " ".join(cells)[:width]


def matches(r: dict, query: str) -> bool:
    """Case-insensitive substring match over the record's visible fields."""
    if not query:
        return True
    q = query.lower()
    for k, v in r.items():
        if k in _HIDDEN_FIELDS:
            continue
        if q in str(v).lower():
            return True
    return False


def filter_records(records: list[dict], *, flagged_only: bool = False,
                   decision: str | None = None, query: str = "") -> list[dict]:
    return [r for r in records
            if (not flagged_only or r.get("decision") in FLAGGED)
            and (decision is None or r.get("decision") == decision)
            and matches(r, query)]


def decision_counts(records: list[dict]) -> dict[str, int]:
    counts = {d: 0 for d in DECISION_COLORS}
    for r in records:
        d = r.get("decision")
        if r.get("event") == "decision" and d in counts:
            counts[d] += 1
    return counts


def detail_lines(r: dict, width: int) -> list[str]:
    """The full record as wrapped 'key: value' lines, integrity fields last."""
    width = max(20, width)
    keys = [k for k in r if k not in _HIDDEN_FIELDS] + [k for k in r if k in _HIDDEN_FIELDS]
    pad = min(18, max((len(_safe(k)) for k in keys), default=0))
    out: list[str] = []
    for k in keys:
        v = r[k]
        text = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
        label = f"{_safe(k):>{pad}}: "
        wrapped = textwrap.wrap(_safe(text), width - len(label)) or [""]
        out.append(label + wrapped[0])
        out.extend(" " * len(label) + line for line in wrapped[1:])
    return out


def read_records(log_path: str) -> list[dict]:
    """Read a whole log (kept for callers that want a one-shot snapshot)."""
    tail = LogTail(log_path)
    tail.poll()
    return tail.records


@dataclass
class LogTail:
    """Incremental JSONL reader.

    The audit log is append-only, so after the first read only the new bytes
    are parsed. A trailing line without a newline is buffered until the writer
    finishes it. If the file shrinks or is replaced (truncation, rotation, or
    tampering) everything is re-read and `reset_count` is bumped so the UI can
    say so.
    """

    path: str
    records: list[dict] = field(default_factory=list)
    reset_count: int = 0
    bad_lines: int = 0
    _offset: int = 0
    _ident: tuple[int, int] | None = None
    _partial: bytes = b""

    def _reset(self) -> None:
        self.records = []
        self._offset = 0
        self._partial = b""
        self.bad_lines = 0
        self.reset_count += 1

    def poll(self) -> bool:
        """Pick up changes on disk. Returns True if `records` changed."""
        try:
            st = os.stat(self.path)
        except OSError:
            if self.records or self._ident is not None:
                self._reset()
                self._ident = None
                return True
            return False
        ident = (st.st_dev, st.st_ino)
        changed = False
        if self._ident is not None and (ident != self._ident or st.st_size < self._offset):
            self._reset()
            changed = True
        self._ident = ident
        if st.st_size == self._offset:
            return changed
        with open(self.path, "rb") as f:
            f.seek(self._offset)
            data = f.read()
        self._offset += len(data)
        lines = (self._partial + data).split(b"\n")
        self._partial = lines.pop()
        for raw in lines:
            raw = raw.strip()
            if not raw:
                continue
            try:
                rec = json.loads(raw)
            except (json.JSONDecodeError, UnicodeDecodeError):
                self.bad_lines += 1
                continue
            if isinstance(rec, dict):
                self.records.append(rec)
                changed = True
            else:
                self.bad_lines += 1
        return changed

    def force_reload(self) -> None:
        self._reset()
        self._ident = None
        self.poll()


def _record_key(r: dict) -> tuple:
    return (r.get("seq"), r.get("ts"))


@dataclass
class View:
    """Selection / scroll state, independent of curses so it is testable."""

    sel: int = 0
    top: int = 0
    follow: bool = True

    def clamp(self, n_rows: int, height: int) -> None:
        height = max(1, height)
        if n_rows == 0:
            self.sel = self.top = 0
            return
        if self.follow:
            self.sel = n_rows - 1
        self.sel = max(0, min(self.sel, n_rows - 1))
        if self.sel < self.top:
            self.top = self.sel
        elif self.sel >= self.top + height:
            self.top = self.sel - height + 1
        self.top = max(0, min(self.top, max(0, n_rows - height)))

    def move(self, delta: int, n_rows: int, height: int) -> None:
        if n_rows == 0:
            return
        self.sel = max(0, min(self.sel + delta, n_rows - 1))
        self.follow = self.sel == n_rows - 1 and delta > 0
        self.clamp(n_rows, height)

    def home(self, n_rows: int, height: int) -> None:
        self.sel, self.follow = 0, False
        self.clamp(n_rows, height)

    def end(self, n_rows: int, height: int) -> None:
        self.follow = True
        self.clamp(n_rows, height)


def _put(win, y: int, x: int, text: str, attr: int = 0) -> None:
    """addnstr that never writes the bottom-right cell and never raises."""
    h, w = win.getmaxyx()
    if not (0 <= y < h) or x >= w - 1:
        return
    try:
        win.addnstr(y, x, text, w - 1 - x, attr)
    except curses.error:
        pass


def _draw_help(stdscr) -> None:
    h, w = stdscr.getmaxyx()
    bw = min(w - 2, max(len(s) for s in HELP_LINES) + 4)
    bh = min(h - 2, len(HELP_LINES) + 2)
    if bw < 20 or bh < 5:
        return
    win = curses.newwin(bh, bw, (h - bh) // 2, (w - bw) // 2)
    win.erase()
    win.box()
    for i, line in enumerate(HELP_LINES[: bh - 2], start=1):
        _put(win, i, 2, line, curses.A_BOLD if i == 1 else 0)
    win.refresh()


def _init_colors() -> None:
    # Monochrome terminals (TERM=vt100, some serial consoles): skip colors
    # entirely. init_pair raises ValueError, not curses.error, there.
    try:
        if not curses.has_colors():
            return
        curses.start_color()
    except curses.error:
        return
    try:
        curses.use_default_colors()
        bg = -1
    except curses.error:
        bg = curses.COLOR_BLACK  # terminal cannot do default colors
    for pair, fg in ((1, curses.COLOR_RED), (2, curses.COLOR_GREEN),
                     (3, curses.COLOR_YELLOW), (4, curses.COLOR_BLUE),
                     (5, curses.COLOR_CYAN)):
        try:
            curses.init_pair(pair, fg, bg)
        except (curses.error, ValueError):
            pass  # rows fall back to plain text


def _row_attr(r: dict) -> int:
    attr = curses.color_pair(DECISION_COLORS.get(r.get("decision"), 0))
    risk = r.get("risk")
    if isinstance(risk, (int, float)) and risk >= HIGH_RISK:
        attr |= curses.A_BOLD
    return attr


def run(stdscr, log_path: str) -> None:
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    _init_colors()
    stdscr.keypad(True)
    stdscr.timeout(500)

    tail = LogTail(log_path)
    view = View()
    flagged_only = False
    decision_filter: str | None = None
    query = ""
    search_buf: str | None = None   # not None while typing a search
    show_detail = False
    show_help = False
    status = ""
    selected_key: tuple | None = None
    seen_resets = 0
    last_sig: tuple | None = None

    while True:
        tail.poll()
        if tail.reset_count != seen_resets:
            status = (f"log shrank or was replaced - reloaded at {time.strftime('%H:%M:%S')} "
                      f"(press v to verify the chain)")
        seen_resets = tail.reset_count
        records = tail.records
        rows = filter_records(records, flagged_only=flagged_only,
                              decision=decision_filter, query=query)

        stdscr.erase()
        h, w = stdscr.getmaxyx()
        if h < 8 or w < 50:
            _put(stdscr, 0, 0, "terminal too small (need 50x8) - q to quit")
            stdscr.refresh()
            if stdscr.getch() == ord("q"):
                return
            continue

        # Layout: title, stats, column header, list..., [detail...], status, keybar.
        detail_h = max(6, (h - 5) * 2 // 5) if show_detail and rows else 0
        list_y = 3
        list_h = max(1, h - 5 - detail_h)

        # Keep the same record selected when new data or a filter change
        # shifts the rows under the cursor (but not on plain navigation).
        sig = (len(records), tail.reset_count, flagged_only, decision_filter, query)
        if sig != last_sig and selected_key is not None and not view.follow:
            for i, r in enumerate(rows):
                if _record_key(r) == selected_key:
                    view.sel = i
                    break
        last_sig = sig
        view.clamp(len(rows), list_h)
        selected_key = _record_key(rows[view.sel]) if rows else None

        # Title bar.
        filt = "flagged" if flagged_only else "all"
        if decision_filter:
            filt += "/" + DECISION_SHORT[decision_filter]
        if query:
            filt += f" /{_safe(query)}"
        mode = "FOLLOW" if view.follow else f"{view.sel + 1 if rows else 0}/{len(rows)}"
        title = f" Vigil audit tail - {_safe(log_path)} | filter: {filt} | {mode} "
        _put(stdscr, 0, 0, title.ljust(w), curses.A_REVERSE | curses.A_BOLD)

        # Stats bar: one colored count per decision.
        counts = decision_counts(records)
        _put(stdscr, 1, 0, f" {len(records)} records ")
        x = len(f" {len(records)} records ") + 1
        for d, n in counts.items():
            chunk = f" {DECISION_SHORT[d]} {n} "
            _put(stdscr, 1, x, chunk, curses.color_pair(DECISION_COLORS[d]) | curses.A_REVERSE)
            x += len(chunk) + 1
        if tail.bad_lines:
            _put(stdscr, 1, x + 1, f"{tail.bad_lines} unparseable line(s)",
                 curses.color_pair(1) | curses.A_BOLD)

        # Column header and rows.
        _put(stdscr, 2, 0, header_text(w - 1), curses.A_UNDERLINE | curses.A_BOLD)
        if not rows:
            msg = ("no records yet - waiting for the broker to write" if not records
                   else "no records match the current filter (a to clear)")
            _put(stdscr, list_y + 1, 2, msg, curses.A_DIM)
        for i, r in enumerate(rows[view.top: view.top + list_h]):
            idx = view.top + i
            attr = _row_attr(r)
            if idx == view.sel:
                attr |= curses.A_REVERSE
            _put(stdscr, list_y + i, 0, row_text(r, w - 1).ljust(w - 1), attr)

        # Detail pane.
        if detail_h and rows:
            dy = list_y + list_h
            sel = rows[view.sel]
            _put(stdscr, dy, 0, f"-- record seq {_safe(sel.get('seq', '?'))} ".ljust(w - 1, "-"),
                 curses.color_pair(5) | curses.A_BOLD)
            for j, line in enumerate(detail_lines(sel, w - 2)[: detail_h - 1], start=1):
                _put(stdscr, dy + j, 1, line)

        # Status line and key bar.
        if search_buf is not None:
            _put(stdscr, h - 2, 0, f"search: {_safe(search_buf)}_", curses.A_BOLD)
        else:
            _put(stdscr, h - 2, 0, status, curses.A_BOLD)
        keys = (" Enter search | Esc cancel " if search_buf is not None else
                " ?help  jk move  Enter detail  / search  f flagged  d decision  v verify  q quit ")
        _put(stdscr, h - 1, 0, keys.ljust(w), curses.A_REVERSE)
        stdscr.refresh()

        if show_help:
            _draw_help(stdscr)

        key = stdscr.getch()
        if key == -1:
            continue
        if key == curses.KEY_RESIZE:
            curses.update_lines_cols()
            continue
        if show_help:
            show_help = False
            continue

        # Search line editor (non-blocking, so the tail keeps updating).
        if search_buf is not None:
            if key in (10, 13, curses.KEY_ENTER):
                query, search_buf = search_buf.strip(), None
                view.follow = True
                status = f"search: {len(filter_records(records, query=query))} match(es)" if query else ""
            elif key == 27:
                search_buf = None
            elif key in (curses.KEY_BACKSPACE, 127, 8):
                search_buf = search_buf[:-1]
            elif 32 <= key < 127 and len(search_buf) < 80:
                search_buf += chr(key)
            continue

        n = len(rows)
        if key == ord("q"):
            return
        elif key in (curses.KEY_DOWN, ord("j")):
            view.move(1, n, list_h)
        elif key in (curses.KEY_UP, ord("k")):
            view.move(-1, n, list_h)
        elif key == curses.KEY_NPAGE:
            view.move(list_h, n, list_h)
        elif key == curses.KEY_PPAGE:
            view.move(-list_h, n, list_h)
        elif key in (curses.KEY_HOME, ord("g")):
            view.home(n, list_h)
        elif key in (curses.KEY_END, ord("G")):
            view.end(n, list_h)
        elif key in (10, 13, curses.KEY_ENTER):
            show_detail = not show_detail
        elif key == ord("/"):
            search_buf = query
        elif key == 27:
            if query:
                query, status = "", "search cleared"
            show_detail = False
        elif key == ord("?"):
            show_help = True
        elif key == ord("a"):
            flagged_only, decision_filter, query = False, None, ""
            status = "showing all records"
        elif key == ord("f"):
            flagged_only = not flagged_only
        elif key == ord("d"):
            idx = DECISION_CYCLE.index(decision_filter)
            decision_filter = DECISION_CYCLE[(idx + 1) % len(DECISION_CYCLE)]
        elif key == ord("v"):
            status = "verifying chain..."
            _put(stdscr, h - 2, 0, status.ljust(w - 1), curses.A_BOLD)
            stdscr.refresh()
            result = audit_mod.verify(log_path, os.environ.get("VIGIL_AUDIT_KEY") or None)
            stamp = time.strftime("%H:%M:%S")
            status = (f"[{stamp}] chain OK: {result.records} records verified" if result.ok
                      else f"[{stamp}] CHAIN BROKEN: " + "; ".join(_safe(e) for e in result.errors[:2]))
        elif key == ord("r"):
            tail.force_reload()
            seen_resets = tail.reset_count
            status = f"reloaded {time.strftime('%H:%M:%S')}"


def main() -> int:
    ap = argparse.ArgumentParser(description="Live terminal view of the Vigil audit log.")
    ap.add_argument("--log", default=os.environ.get("VIGIL_AUDIT_LOG", "audit/vigil-audit.jsonl"))
    args = ap.parse_args()
    os.environ.setdefault("ESCDELAY", "25")  # make Esc responsive (default is 1s)
    curses.wrapper(run, args.log)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
