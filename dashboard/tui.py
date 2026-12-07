#!/usr/bin/env python3
"""Vigil terminal UI: a live, color-coded tail of the audit log with
navigation, search, a record detail pane and one-key chain verification.
Zero dependencies beyond curses.

    python dashboard/tui.py [--log audit/vigil-audit.jsonl] [--ascii]

Keys:
  up/down j/k  move        PgUp/PgDn  page        g/G  top / bottom (follow)
  Enter        details     /          search      Esc  clear search
  a  all       f  flagged only        d  cycle decision filter
  v  verify chain          r  reload from disk    ?  help     q  quit

Unicode glyphs and 256 colors are used when the terminal supports them;
--ascii (or a non-UTF-8 locale) falls back to plain ASCII, and 8-color or
monochrome terminals get a reduced theme.
"""

from __future__ import annotations

import argparse
import curses
import json
import locale
import os
import re
import sys
import textwrap
import time
from dataclasses import dataclass, field

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from broker import audit as audit_mod

DECISIONS = ("ALLOW", "ALLOW_WITH_MONITORING", "STEP_UP_VALIDATION", "BLOCK")
DECISION_SHORT = {
    "ALLOW": "ALLOW",
    "ALLOW_WITH_MONITORING": "MONITOR",
    "STEP_UP_VALIDATION": "STEP-UP",
    "BLOCK": "BLOCK",
}
# Decision -> theme role. These are status colors (good .. critical), the same
# mapping the web dashboard uses, and they always travel with an icon + label.
DECISION_ROLE = {
    "ALLOW": "good",
    "ALLOW_WITH_MONITORING": "warning",
    "STEP_UP_VALIDATION": "serious",
    "BLOCK": "critical",
}
DECISION_CYCLE = [None, *DECISIONS]
FLAGGED = frozenset({"BLOCK", "STEP_UP_VALIDATION", "ALLOW_WITH_MONITORING"})

# The Sentinel kit logs its own vocabulary: event "call" with MONITOR/STEP_UP
# where the standalone broker writes event "decision" with
# ALLOW_WITH_MONITORING/STEP_UP_VALIDATION. Normalise at parse time so counts,
# filters, icons and colours work on kit logs too; the kit's raw value is kept
# in _kit_decision (hidden from search and the detail pane).
_KIT_DECISION = {"MONITOR": "ALLOW_WITH_MONITORING", "STEP_UP": "STEP_UP_VALIDATION"}
_DECISION_EVENTS = ("decision", "call")


def _normalise(r: dict) -> dict:
    if r.get("event") == "call":
        d = r.get("decision")
        if d in _KIT_DECISION:
            r["_kit_decision"] = d
            r["decision"] = _KIT_DECISION[d]
    return r


HIGH_RISK = 70   # risk bar turns critical at or above this
MID_RISK = 40    # ... and warning at or above this
# Integrity fields are noise in search and detail views; verification owns them.
_HIDDEN_FIELDS = frozenset({"chain_hash", "prev_hash", "signature", "_kit_decision"})


# ---------------------------------------------------------------------------
# glyphs
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Glyphs:
    icons: dict
    bar: str          # partial-block ramp for the risk bar, last = full cell
    spark: str        # 8-level sparkline ramp
    mix: dict         # fill per decision for the mix bar when there is no color
    sel: str
    dot: str
    sep: str
    logo: str
    more: str         # truncation marker
    enter: str
    updown: str
    box: str = ""     # "─│┌┐└┘" + scroll thumb; empty = use curses ACS line drawing
    rule: str = ""    # thin line for the decision-mix bar; empty = color blocks


UNICODE = Glyphs(
    icons={"ALLOW": "✓", "ALLOW_WITH_MONITORING": "◉", "STEP_UP_VALIDATION": "▲", "BLOCK": "✕"},
    bar="▏▎▍▌▋▊▉█", spark="▁▂▃▄▅▆▇█",
    mix={"ALLOW": "█", "ALLOW_WITH_MONITORING": "▓", "STEP_UP_VALIDATION": "▒", "BLOCK": "░"},
    sel="▌", dot="●", sep="│", logo="◆", more="…", enter="⏎", updown="↑↓",
    box="─│╭╮╰╯┃", rule="━",
)
ASCII = Glyphs(
    icons={"ALLOW": "+", "ALLOW_WITH_MONITORING": "o", "STEP_UP_VALIDATION": "^", "BLOCK": "x"},
    bar="#", spark=" .:-=+*#",
    mix={"ALLOW": "=", "ALLOW_WITH_MONITORING": "o", "STEP_UP_VALIDATION": "^", "BLOCK": "X"},
    sel=">", dot="*", sep="|", logo="#", more="~", enter="Enter", updown="j/k",
)


def pick_glyphs(force_ascii: bool = False) -> Glyphs:
    """Unicode only when the locale encodes UTF-8: Python's curses encodes
    every string with the locale codec, so a stray glyph on a Latin-1 locale
    raises instead of drawing."""
    if force_ascii:
        return ASCII
    enc = (locale.getpreferredencoding(False) or "").lower().replace("-", "")
    return UNICODE if enc == "utf8" else ASCII


# ---------------------------------------------------------------------------
# sanitising and cell formatting (pure, tested)
# ---------------------------------------------------------------------------

# Audit content is attacker-influenced (tool names, arguments, reasons): a
# raw ESC or CSI byte in a record would let a log line drive the terminal
# (clipboard write, title spoof, screen clear). Render control bytes visible.
# Covers C0 (except tab), DEL, the whole C1 range (OSC \x9d included) and the
# bidi / zero-width format characters that reorder or hide terminal text.
_CTRL = re.compile("[\\x00-\\x08\\x0a-\\x1f\\x7f-\\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


def _safe(value) -> str:
    return _CTRL.sub("?", str(value))


def _clock(ts) -> str:
    """'2026-12-06T10:11:12.345Z' -> '10:11:12'."""
    s = _safe(ts)
    return s[11:19] if len(s) >= 19 else s


def _fit(text: str, width: int, more: str = "~", align: str = "<") -> str:
    """Pad or truncate to exactly `width` cells, marking truncation."""
    if width <= 0:
        return ""
    if len(text) > width:
        return text[: width - 1] + more if width > 1 else text[:width]
    return text.rjust(width) if align == ">" else text.ljust(width)


def risk_bar(risk, width: int, g: Glyphs) -> str:
    """Horizontal bar, `width` cells for risk 100, with sub-cell precision
    when the glyph set has partial blocks."""
    if not isinstance(risk, (int, float)) or width <= 0:
        return " " * max(0, width)
    frac = max(0.0, min(1.0, risk / 100)) * width
    full = int(frac)
    steps = len(g.bar)
    part = int(round((frac - full) * steps)) if steps > 1 else 0
    out = g.bar[-1] * full
    if part and full < width:
        out += g.bar[part - 1]
    return out.ljust(width)


def sparkline(values: list, width: int, g: Glyphs, top: float = 100) -> str:
    vals = [v for v in values if isinstance(v, (int, float))][-width:]
    n = len(g.spark)
    return "".join(g.spark[min(n - 1, max(0, int(v / top * (n - 1) + 0.5)))] for v in vals)


def risk_role(risk) -> str:
    if not isinstance(risk, (int, float)):
        return "dim"
    return "critical" if risk >= HIGH_RISK else "warning" if risk >= MID_RISK else "good"


# Column layout. Fixed widths, plus flexible AGENT / TOOL / SIGNALS columns
# that share whatever the terminal leaves over.
_FIXED = (("seq", "SEQ", 5, ">"), ("time", "TIME", 8, "<"), ("event", "EVENT", 13, "<"),
          ("decision", "DECISION", 9, "<"), ("risk", "RISK", 9, "<"))
_ORDER = ("seq", "time", "event", "agent", "tool", "decision", "risk", "signals")


def layout(width: int) -> list[tuple[str, str, int, str]]:
    """[(key, title, width, align)] filling `width` cells, gaps included."""
    fixed = {k: (t, w, a) for k, t, w, a in _FIXED}
    keys = list(_ORDER)
    if width < 80:  # narrow terminal: EVENT is the most expendable column
        keys.remove("event")
        del fixed["event"]
    used = sum(w for _t, w, _a in fixed.values()) + (len(keys) - 1)
    free = max(0, width - used)
    agent = tool = max(8, free * 3 // 10)
    signals = free - agent - tool
    if signals < 8:  # not worth a column: give the room back
        keys.remove("signals")
        free += 1
        agent = max(8, free // 2)
        tool = max(8, free - agent)
        signals = 0
    flex = {"agent": ("AGENT", agent, "<"), "tool": ("TOOL", tool, "<"), "signals": ("SIGNALS", signals, "<")}
    out = []
    for k in keys:
        t, w, a = fixed[k] if k in fixed else flex[k]
        out.append((k, t, w, a))
    return out


def cell_segments(r: dict, key: str, width: int, g: Glyphs) -> list[tuple[str, str]]:
    """[(text, role)] for one cell, exactly `width` cells wide in total."""
    if key == "seq":
        return [(_fit(_safe(r.get("seq", "")), width, g.more, ">"), "dim")]
    if key == "time":
        return [(_fit(_clock(r.get("ts", "")), width, g.more), "dim")]
    if key == "event":
        ev = _safe(r.get("event", ""))
        return [(_fit(ev, width, g.more), "dim" if ev == "decision" else "accent")]
    if key in ("agent", "tool"):
        return [(_fit(_safe(r.get(key, "") or ""), width, g.more), "text")]
    if key == "decision":
        d = r.get("decision")
        if d in DECISION_SHORT:
            return [(_fit(f"{g.icons[d]} {DECISION_SHORT[d]}", width, g.more), DECISION_ROLE[d])]
        return [(_fit(_safe(d or ""), width, g.more), "dim")]
    if key == "risk":
        risk = r.get("risk")
        if not isinstance(risk, (int, float)):
            return [(" " * width, "text")]
        bw = max(1, width - 4)
        return [(risk_bar(risk, bw, g), risk_role(risk)), (f"{int(risk):>4}"[: width - bw], "text")]
    if key == "signals":
        sig = ", ".join(_safe(s) for s in (r.get("signals") or []))
        return [(_fit(sig, width, g.more), "dim")]
    return [(" " * width, "text")]


def row_text(r: dict, width: int = 200, g: Glyphs = ASCII) -> str:
    """One table row as plain text, every cell sanitised and fitted."""
    return " ".join("".join(t for t, _ in cell_segments(r, k, w, g))
                    for k, _t, w, _a in layout(width))[:width]


def header_text(width: int = 200) -> str:
    return " ".join(_fit(t, w, align=a) for _k, t, w, a in layout(width))[:width]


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
    counts = {d: 0 for d in DECISIONS}
    for r in records:
        d = r.get("decision")
        if r.get("event") in _DECISION_EVENTS and d in counts:
            counts[d] += 1
    return counts


def detail_pairs(r: dict, width: int) -> list[tuple[str, str, bool]]:
    """[(label, value_line, is_integrity)] - the record wrapped to `width`,
    integrity fields last. Continuation lines carry an empty label."""
    width = max(20, width)
    keys = [k for k in r if k not in _HIDDEN_FIELDS] + [k for k in r if k in _HIDDEN_FIELDS]
    pad = min(18, max((len(_safe(k)) for k in keys), default=0))
    out = []
    for k in keys:
        v = r[k]
        text = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
        wrapped = textwrap.wrap(_safe(text), max(8, width - pad - 2)) or [""]
        integ = k in _HIDDEN_FIELDS
        out.append((f"{_safe(k):>{pad}}", wrapped[0], integ))
        out.extend((" " * pad, line, integ) for line in wrapped[1:])
    return out


def detail_lines(r: dict, width: int) -> list[str]:
    """The full record as wrapped 'key: value' lines, integrity fields last."""
    return [f"{label}{':' if label.strip() else ' '} {value}" for label, value, _ in detail_pairs(r, width)]


def verify_log_status(log_path: str) -> tuple[bool, str, str, str]:
    """Verify the log and report exactly what was checked.

    Returns (ok, chain_label, status_kind, status_text). With no key in the
    environment only the hash chain is verified and the message says so;
    HMAC signatures and the signed .head file (tail-truncation guard) are
    checked when a key is set. Reads VIGIL_AUDIT_KEY, then VIGIL_HMAC_KEY
    (the standalone broker's variable)."""
    key = os.environ.get("VIGIL_AUDIT_KEY") or os.environ.get("VIGIL_HMAC_KEY") or None
    result = audit_mod.verify(log_path, key)
    if not result.ok:
        return (False, "CHAIN BROKEN", "err",
                "Chain broken: " + "; ".join(_safe(e) for e in result.errors[:2]))
    n = f"{result.records:,}"
    if key is None:
        return (True, "chain ok", "ok",
                f"Chain verified: {n} records, hash chain intact "
                "(no key set; HMAC signatures and signed head not checked)")
    if os.path.exists(log_path + ".head"):
        head = audit_mod.verify_head(log_path, key)
        if not head.ok:
            return (False, "HEAD BROKEN", "err",
                    "Signed head broken: " + "; ".join(_safe(e) for e in head.errors[:2]))
        return (True, "chain ok", "ok",
                f"Chain verified: {n} records, hash chain, HMAC and signed head intact")
    return (True, "chain ok", "ok",
            f"Chain verified: {n} records, hash chain and HMAC intact "
            "(no signed .head file; tail-truncation check unavailable)")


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
                self.records.append(_normalise(rec))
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


# ---------------------------------------------------------------------------
# theme
# ---------------------------------------------------------------------------

ROLES = ("text", "dim", "good", "warning", "serious", "critical", "accent")
# 256-color palette: status hues match the web dashboard; surfaces are the
# terminal's own background plus two raised greys for header and selection.
_P256 = {"text": 252, "dim": 244, "good": 78, "warning": 221, "serious": 209,
         "critical": 203, "accent": 75}
_P256_HEADER, _P256_SEL, _P256_BORDER = 236, 238, 240


class Theme:
    """Every attribute the UI draws with, resolved once for this terminal.

    fg[role]      role color on the normal background
    sel[role]     role color on the selection background
    hdr[role]     role color on the header bar background
    """

    def __init__(self) -> None:
        self.color = False
        none = {r: 0 for r in ROLES}
        self.fg, self.sel, self.hdr = dict(none), dict(none), dict(none)
        self.fg.update(dim=curses.A_DIM, critical=curses.A_BOLD, accent=curses.A_BOLD)
        self.sel = {r: curses.A_REVERSE | a for r, a in self.fg.items()}
        self.hdr = {r: curses.A_REVERSE | a for r, a in self.fg.items()}
        self.border = curses.A_DIM
        self.keycap = curses.A_REVERSE | curses.A_BOLD
        self.mix = {d: 0 for d in DECISIONS}
        try:
            if curses.has_colors():
                curses.start_color()
                self._colorize()
        except (curses.error, ValueError):
            pass  # monochrome: the attribute-only theme above stands

    def _colorize(self) -> None:
        try:
            curses.use_default_colors()
            bg = -1
        except curses.error:
            bg = curses.COLOR_BLACK
        n = 0

        def pair(fg: int, back: int, extra: int = 0) -> int:
            nonlocal n
            n += 1
            curses.init_pair(n, fg, back)
            return curses.color_pair(n) | extra

        if curses.COLORS >= 256:
            pal, hdr_bg, sel_bg, border = _P256, _P256_HEADER, _P256_SEL, _P256_BORDER
            dim_extra = 0
        else:
            c = curses
            pal = {"text": -1, "dim": -1, "good": c.COLOR_GREEN, "warning": c.COLOR_YELLOW,
                   "serious": c.COLOR_MAGENTA, "critical": c.COLOR_RED, "accent": c.COLOR_CYAN}
            hdr_bg = sel_bg = c.COLOR_BLUE
            border = -1
            dim_extra = curses.A_DIM
        bold = {"critical": curses.A_BOLD, "accent": curses.A_BOLD}
        for r in ROLES:
            extra = bold.get(r, 0) | (dim_extra if r == "dim" else 0)
            on_bar = pal[r] if pal[r] != -1 else curses.COLOR_WHITE
            self.fg[r] = pair(pal[r], bg, extra)
            self.sel[r] = pair(on_bar, sel_bg, extra & ~curses.A_DIM)
            # 8 colors: status hues on the blue bar are unreadable; the words
            # (LIVE, chain ok, CHAIN BROKEN) carry the meaning, so use white.
            hdr_fg = on_bar if curses.COLORS >= 256 or r in ("text", "dim") else curses.COLOR_WHITE
            self.hdr[r] = pair(hdr_fg, hdr_bg, (extra & ~curses.A_DIM) | (curses.A_BOLD if hdr_fg != on_bar else 0))
        self.border = pair(border, bg, dim_extra)
        self.keycap = pair(curses.COLOR_BLACK, pal["accent"], curses.A_BOLD)
        self.mix = {d: pair(pal[DECISION_ROLE[d]], pal[DECISION_ROLE[d]]) for d in DECISIONS}
        self.color = True


# ---------------------------------------------------------------------------
# drawing helpers
# ---------------------------------------------------------------------------

def _put(win, y: int, x: int, text: str, attr: int = 0) -> int:
    """addnstr that never writes the bottom-right cell and never raises.
    Returns the column after the text."""
    h, w = win.getmaxyx()
    if not (0 <= y < h) or x >= w - 1 or x < 0:
        return x + len(text)
    try:
        win.addnstr(y, x, text, w - 1 - x, attr)
    except curses.error:
        pass
    return x + len(text)


def _ch(win, y: int, x: int, ch, attr: int = 0) -> None:
    try:
        win.addch(y, x, ch, attr)
    except curses.error:
        pass  # the bottom-right cell raises after drawing; nothing to do


def _box(win, y: int, x: int, h: int, w: int, attr: int, g: Glyphs, title: str = "",
         title_attr: int = 0, right: str = "", right_attr: int = 0) -> None:
    """Rounded Unicode box when the terminal speaks UTF-8; otherwise the
    terminal's own alternate-charset line drawing. Optional title on the
    left and a note on the right of the top edge."""
    if h < 2 or w < 4:
        return
    if g.box:
        hz, vt, tl, tr, bl, br = g.box[:6]
        _put(win, y, x, tl + hz * (w - 2) + tr, attr)
        for yy in range(y + 1, y + h - 1):
            _put(win, yy, x, vt, attr)
            _ch(win, yy, x + w - 1, vt, attr)
        _put(win, y + h - 1, x, bl + hz * (w - 2), attr)
        _ch(win, y + h - 1, x + w - 1, br, attr)
    else:
        try:
            win.hline(y, x + 1, curses.ACS_HLINE | attr, w - 2)
            win.hline(y + h - 1, x + 1, curses.ACS_HLINE | attr, w - 2)
            win.vline(y + 1, x, curses.ACS_VLINE | attr, h - 2)
            win.vline(y + 1, x + w - 1, curses.ACS_VLINE | attr, h - 2)
        except curses.error:
            pass
        _ch(win, y, x, curses.ACS_ULCORNER, attr)
        _ch(win, y, x + w - 1, curses.ACS_URCORNER, attr)
        _ch(win, y + h - 1, x, curses.ACS_LLCORNER, attr)
        _ch(win, y + h - 1, x + w - 1, curses.ACS_LRCORNER, attr)
    if title:
        _put(win, y, x + 2, f" {title} "[: max(0, w - 4)], title_attr)
    if right and len(right) + len(title) + 10 < w:
        _put(win, y, x + w - len(right) - 4, f" {right} ", right_attr)


def _segments(win, y: int, x: int, segs, limit: int) -> int:
    """Draw [(text, attr)] left to right, stopping at column `limit`."""
    for text, attr in segs:
        if x >= limit:
            break
        _put(win, y, x, text[: max(0, limit - x)], attr)
        x += len(text)
    return x


# ---------------------------------------------------------------------------
# screen sections
# ---------------------------------------------------------------------------

@dataclass
class UIState:
    flagged_only: bool = False
    decision: str | None = None
    query: str = ""
    search_buf: str | None = None   # not None while typing a search
    show_detail: bool = False
    show_help: bool = False
    status: tuple[str, str] = ("info", "")   # (kind, text)
    chain: tuple[str, str] | None = None     # (kind, text) of the last verify


def _draw_header(scr, w: int, t: Theme, g: Glyphs, log_path: str, view: View,
                 n_rows: int, ui: UIState) -> None:
    _put(scr, 0, 0, " " * (w - 1), t.hdr["text"])
    x = _segments(scr, 0, 1, [(f"{g.logo} ", t.hdr["accent"]), ("VIGIL", t.hdr["text"] | curses.A_BOLD),
                              ("  audit monitor ", t.hdr["dim"])], w - 1)
    right: list[tuple[str, int]] = []
    if view.follow:
        right.append((f"{g.dot} LIVE", t.hdr["good"] | curses.A_BOLD))
    else:
        right.append((f"{g.sep}{g.sep} SCROLL {view.sel + 1 if n_rows else 0}/{n_rows}", t.hdr["warning"] | curses.A_BOLD))
    if ui.chain:
        kind, text = ui.chain
        icon = g.icons["ALLOW"] if kind == "ok" else g.icons["BLOCK"]
        right.append((f"{icon} {text}", t.hdr["good" if kind == "ok" else "critical"] | curses.A_BOLD))
    else:
        right.append(("chain unchecked (v)", t.hdr["dim"]))
    right.append((time.strftime("%H:%M:%S"), t.hdr["dim"]))
    rtext = "   ".join(s for s, _ in right)
    rx = w - 2 - len(rtext)
    path = _safe(log_path)
    room = rx - x - 4
    if room > 8:
        if len(path) > room:
            path = g.more + path[-(room - 1):]
        _put(scr, 0, x, f"{g.sep} {path}", t.hdr["dim"])
    if rx > x:
        for i, (s, a) in enumerate(right):
            rx = _put(scr, 0, rx, s, a)
            if i < len(right) - 1:
                rx = _put(scr, 0, rx, "   ", t.hdr["text"])


def _draw_stats(scr, y: int, w: int, t: Theme, g: Glyphs, records: list[dict], bad: int) -> None:
    counts = decision_counts(records)
    segs: list[tuple[str, int]] = [(f" {len(records):,}", t.fg["text"] | curses.A_BOLD),
                                   (" records ", t.fg["dim"]), (g.sep, t.border), ("  ", 0)]
    for d in DECISIONS:
        segs += [(f"{g.icons[d]} {DECISION_SHORT[d]} ", t.fg[DECISION_ROLE[d]]),
                 (f"{counts[d]:,}", t.fg["text"] | curses.A_BOLD), ("   ", 0)]
    if bad:
        segs += [(f"{g.icons['BLOCK']} {bad} unparseable", t.fg["critical"])]
    end = _segments(scr, y, 0, segs, w - 1)
    # Sparkline of recent decision risk, right-aligned, if there is room.
    risks = [r.get("risk") for r in records if r.get("event") in _DECISION_EVENTS]
    room = w - 2 - end - 8
    if room >= 10 and risks:
        n = min(40, room)
        spark = sparkline(risks, n, g)
        x = w - 2 - len(spark) - 6
        x = _put(scr, y, x, "risk ", t.fg["dim"])
        last = next((v for v in reversed(risks) if isinstance(v, (int, float))), None)
        _put(scr, y, x, spark, t.fg[risk_role(last)] if last is not None else t.fg["dim"])


def _draw_mix(scr, y: int, w: int, t: Theme, g: Glyphs, records: list[dict]) -> None:
    counts = decision_counts(records)
    total = sum(counts.values())
    width = w - 3
    if not total or width < 10:
        _put(scr, y, 1, ("." if g is ASCII else "·") * width, t.border)
        return
    # Largest-remainder rounding so the parts fill the bar exactly, and any
    # non-zero decision gets at least one cell.
    raw = {d: counts[d] / total * width for d in DECISIONS}
    cells = {d: (max(1, int(raw[d])) if counts[d] else 0) for d in DECISIONS}
    while sum(cells.values()) < width:
        d = max(DECISIONS, key=lambda k: raw[k] - cells[k] if counts[k] else -1)
        cells[d] += 1
    while sum(cells.values()) > width:
        d = max(DECISIONS, key=lambda k: cells[k])
        cells[d] -= 1
    x = 1
    for d in DECISIONS:
        n = cells[d]
        if not n:
            continue
        if g.rule and t.color:
            _put(scr, y, x, g.rule * n, t.fg[DECISION_ROLE[d]] & ~curses.A_BOLD)
        elif t.color:
            _put(scr, y, x, " " * n, t.mix[d])
        else:
            _put(scr, y, x, g.mix[d] * n, t.fg[DECISION_ROLE[d]])
        x += n


def _draw_table(scr, y: int, x0: int, h: int, w: int, t: Theme, g: Glyphs, rows: list[dict],
                records: list[dict], view: View, ui: UIState) -> None:
    filt = "flagged" if ui.flagged_only else "all"
    if ui.decision:
        filt += f" {g.sep} {DECISION_SHORT[ui.decision]}"
    right = f"/{_safe(ui.query)}" if ui.query else ""
    _box(scr, y, x0, h, w, t.border, g, f"Events {g.sep} {filt} {g.sep} {len(rows):,}",
         t.fg["text"] | curses.A_BOLD, right, t.fg["accent"])
    inner = w - 4
    cols = layout(inner)
    _put(scr, y + 1, x0 + 3, header_text(inner), t.fg["dim"] | curses.A_BOLD)
    list_h = h - 3
    if not rows:
        msg = ("Waiting for the broker to write its first record..." if not records
               else "No records match the current filter. Press a to clear it.")
        _put(scr, y + 2 + list_h // 2, x0 + max(2, (w - len(msg)) // 2), msg, t.fg["dim"])
        return
    for i, r in enumerate(rows[view.top: view.top + list_h]):
        idx = view.top + i
        selected = idx == view.sel
        pal = t.sel if selected else t.fg
        ry = y + 2 + i
        if selected:
            _put(scr, ry, x0 + 1, " " * (w - 2), pal["text"])
            _put(scr, ry, x0 + 1, g.sel, pal["accent"])
        x = x0 + 3
        for k, _title, cw, _a in cols:
            segs = [(text, pal[role] | (curses.A_BOLD if k == "decision" and role == "critical" else 0))
                    for text, role in cell_segments(r, k, cw, g)]
            _segments(scr, ry, x, segs, x0 + w - 1)
            x += cw + 1
    # Scroll position indicator on the right border.
    if len(rows) > list_h:
        pos = int(view.top / max(1, len(rows) - list_h) * (list_h - 1))
        _ch(scr, y + 2 + pos, x0 + w - 1, g.box[6] if g.box else curses.ACS_CKBOARD, t.fg["accent"])


def _draw_detail(scr, y: int, x0: int, h: int, w: int, t: Theme, g: Glyphs, r: dict) -> None:
    d = r.get("decision")
    title = f"Record #{_safe(r.get('seq', '?'))}"
    _box(scr, y, x0, h, w, t.border, g, title, t.fg["text"] | curses.A_BOLD,
         f"{g.icons[d]} {DECISION_SHORT[d]}" if d in DECISION_SHORT else "",
         t.fg[DECISION_ROLE[d]] if d in DECISION_ROLE else 0)
    pairs = detail_pairs(r, w - 6)
    for j, (label, value, integ) in enumerate(pairs[: h - 2]):
        ly = y + 1 + j
        x = _put(scr, ly, x0 + 2, label, t.fg["dim"])
        _put(scr, ly, x, "  " + value, t.fg["dim"] if integ else t.fg["text"])
    if len(pairs) > h - 2:
        _put(scr, y + h - 1, x0 + w - 14, f" +{len(pairs) - (h - 2)} more ", t.fg["dim"])


def _draw_footer(scr, h: int, w: int, t: Theme, g: Glyphs, ui: UIState) -> None:
    # Status / search line.
    if ui.search_buf is not None:
        x = _put(scr, h - 2, 1, " / ", t.keycap)
        _put(scr, h - 2, x + 1, _safe(ui.search_buf) + "_", t.fg["text"] | curses.A_BOLD)
    elif ui.status[1]:
        kind, text = ui.status
        icon, role = {"ok": (g.icons["ALLOW"], "good"), "err": (g.icons["BLOCK"], "critical"),
                      "warn": ("!", "warning")}.get(kind, (g.dot, "dim"))
        x = _put(scr, h - 2, 1, icon + " ", t.fg[role])
        _put(scr, h - 2, x, text, t.fg["text"] if kind != "info" else t.fg["dim"])
    # Key bar: key caps in the accent color, labels dim.
    keys = ([(g.enter, "apply"), ("Esc", "cancel")] if ui.search_buf is not None else
            [("?", "help"), (g.updown, "move"), (g.enter, "detail"), ("/", "search"),
             ("f", "flagged"), ("d", "decision"), ("v", "verify"), ("q", "quit")])
    # Out of room: drop hints from the middle, never "help" or "quit".
    while len(keys) > 2 and sum(len(k) + len(lb) + 5 for k, lb in keys) >= w - 2:
        keys.pop(-2)
    x = 1
    for k, label in keys:
        x = _put(scr, h - 1, x, f" {k} ", t.keycap)
        x = _put(scr, h - 1, x, f" {label}  ", t.fg["dim"])


HELP = [
    ("Navigate", [("Up / Down  j / k", "move selection"), ("PgUp / PgDn", "page up / down"),
                  ("g  Home", "first record"), ("G  End", "last record, follow live")]),
    ("Inspect", [("Enter", "toggle the detail pane"), ("/", "search every visible field"),
                 ("Esc", "clear search / close detail")]),
    ("Filter", [("a", "show all, clear every filter"), ("f", "flagged only (monitor, step-up, block)"),
                ("d", "cycle decision filter")]),
    ("Audit", [("v", "verify chain (+ HMAC/head with key)"), ("r", "reload log from disk"), ("q", "quit")]),
]


def _draw_help(scr, t: Theme, g: Glyphs) -> None:
    h, w = scr.getmaxyx()
    lines = sum(len(items) + 2 for _s, items in HELP) + 1
    bw, bh = min(w - 4, 58), min(h - 2, lines + 2)
    if bw < 30 or bh < 6:
        return
    y0, x0 = (h - bh) // 2, (w - bw) // 2
    for yy in range(y0, y0 + bh):
        _put(scr, yy, x0, " " * bw, t.fg["text"])
    _box(scr, y0, x0, bh, bw, t.fg["accent"], g, "Keys", t.fg["accent"], "any key closes", t.fg["dim"])
    y = y0 + 1
    for section, items in HELP:
        if y >= y0 + bh - 2:
            break
        y += 1
        _put(scr, y, x0 + 3, section.upper(), t.fg["dim"] | curses.A_BOLD)
        y += 1
        for k, desc in items:
            if y >= y0 + bh - 1:
                break
            _put(scr, y, x0 + 5, k.ljust(18), t.fg["accent"])
            _put(scr, y, x0 + 24, desc, t.fg["text"])
            y += 1


# ---------------------------------------------------------------------------
# main loop
# ---------------------------------------------------------------------------

MIN_W, MIN_H = 60, 12


def run(stdscr, log_path: str, glyphs: Glyphs = UNICODE) -> None:
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    t = Theme()
    g = glyphs
    stdscr.keypad(True)
    stdscr.timeout(500)

    tail = LogTail(log_path)
    view = View()
    ui = UIState()
    selected_key: tuple | None = None
    seen_resets = 0
    last_sig: tuple | None = None
    last_layout: tuple | None = None

    while True:
        tail.poll()
        if tail.reset_count != seen_resets:
            ui.status = ("warn", f"Log shrank or was replaced; reloaded at {time.strftime('%H:%M:%S')}. "
                                 "Press v to verify the chain.")
            ui.chain = None
        seen_resets = tail.reset_count
        records = tail.records
        rows = filter_records(records, flagged_only=ui.flagged_only, decision=ui.decision, query=ui.query)

        stdscr.erase()
        h, w = stdscr.getmaxyx()
        if h < MIN_H or w < MIN_W:
            msg = f"Terminal too small: {w}x{h}, need {MIN_W}x{MIN_H}. q quits."
            _put(stdscr, h // 2, max(0, (w - len(msg)) // 2), msg, t.fg["warning"])
            stdscr.refresh()
            if stdscr.getch() == ord("q"):
                return
            continue

        # Layout: header, stats, [mix bar], table box, [detail box], status, keys.
        show_mix = h >= 18
        top = 3 if show_mix else 2
        body_h = h - top - 2
        side = ui.show_detail and rows and w >= 150
        bottom = ui.show_detail and rows and not side
        detail_w = min(64, w // 3) if side else 0
        detail_h = max(7, body_h * 2 // 5) if bottom else 0
        table_w = w - detail_w
        table_h = body_h - detail_h
        list_h = max(1, table_h - 3)

        # Keep the same record selected when new data or a filter change
        # shifts the rows under the cursor (but not on plain navigation).
        sig = (len(records), tail.reset_count, ui.flagged_only, ui.decision, ui.query)
        if sig != last_sig and selected_key is not None and not view.follow:
            for i, r in enumerate(rows):
                if _record_key(r) == selected_key:
                    view.sel = i
                    break
        last_sig = sig
        view.clamp(len(rows), list_h)
        selected_key = _record_key(rows[view.sel]) if rows else None

        # A layout change moves whole regions; repaint from scratch instead of
        # letting curses patch it with scroll tricks some terminals mishandle.
        lay = (h, w, side, bottom, ui.show_help, ui.flagged_only, ui.decision, ui.query)
        if lay != last_layout:
            stdscr.clear()
            last_layout = lay

        _draw_header(stdscr, w, t, g, log_path, view, len(rows), ui)
        _draw_stats(stdscr, 1, w, t, g, records, tail.bad_lines)
        if show_mix:
            _draw_mix(stdscr, 2, w, t, g, records)
        _draw_table(stdscr, top, 0, table_h, table_w, t, g, rows, records, view, ui)
        if side:
            _draw_detail(stdscr, top, table_w, table_h, detail_w, t, g, rows[view.sel])
        elif bottom:
            _draw_detail(stdscr, top + table_h, 0, detail_h, w, t, g, rows[view.sel])
        _draw_footer(stdscr, h, w, t, g, ui)
        if ui.show_help:
            _draw_help(stdscr, t, g)
        stdscr.refresh()

        key = stdscr.getch()
        if key == -1:
            continue
        if key == curses.KEY_RESIZE:
            curses.update_lines_cols()
            continue
        if ui.show_help:
            ui.show_help = False
            continue

        # Search line editor (non-blocking, so the tail keeps updating).
        if ui.search_buf is not None:
            if key in (10, 13, curses.KEY_ENTER):
                ui.query, ui.search_buf = ui.search_buf.strip(), None
                view.follow = True
                n = len(filter_records(records, query=ui.query))
                ui.status = ("info", f"{n:,} record{'s' if n != 1 else ''} match '{ui.query}'") if ui.query else ("info", "")
            elif key == 27:
                ui.search_buf = None
            elif key in (curses.KEY_BACKSPACE, 127, 8):
                ui.search_buf = ui.search_buf[:-1]
            elif 32 <= key < 127 and len(ui.search_buf) < 80:
                ui.search_buf += chr(key)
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
            ui.show_detail = not ui.show_detail
        elif key == ord("/"):
            ui.search_buf = ui.query
        elif key == 27:
            if ui.query:
                ui.query, ui.status = "", ("info", "Search cleared")
            ui.show_detail = False
        elif key == ord("?"):
            ui.show_help = True
        elif key == ord("a"):
            ui.flagged_only, ui.decision, ui.query = False, None, ""
            ui.status = ("info", "Showing all records")
        elif key == ord("f"):
            ui.flagged_only = not ui.flagged_only
        elif key == ord("d"):
            idx = DECISION_CYCLE.index(ui.decision)
            ui.decision = DECISION_CYCLE[(idx + 1) % len(DECISION_CYCLE)]
        elif key == ord("v"):
            _put(stdscr, h - 2, 1, f"{g.dot} Verifying hash chain...".ljust(w - 3), t.fg["dim"])
            stdscr.refresh()
            ok, chain_label, kind, text = verify_log_status(log_path)
            stamp = time.strftime("%H:%M:%S")
            ui.chain = (("ok" if ok else "err"), f"{chain_label} {stamp}" if ok else chain_label)
            ui.status = (kind, text)
        elif key == ord("r"):
            tail.force_reload()
            seen_resets = tail.reset_count
            ui.status = ("info", f"Reloaded from disk at {time.strftime('%H:%M:%S')}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Live terminal view of the Vigil audit log.")
    ap.add_argument("--log", default=os.environ.get("VIGIL_AUDIT_LOG", "audit/vigil-audit.jsonl"))
    ap.add_argument("--ascii", action="store_true", help="plain ASCII glyphs (no Unicode)")
    args = ap.parse_args()
    locale.setlocale(locale.LC_ALL, "")  # ncursesw needs this to draw UTF-8
    glyphs = pick_glyphs(args.ascii)
    os.environ.setdefault("ESCDELAY", "25")  # make Esc responsive (default is 1s)
    curses.wrapper(run, args.log, glyphs)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
