#!/usr/bin/env python3
"""Vigil SOC dashboard (bonus feature).

Real-time view of the broker's audit log: decision mix, risk over time,
per-agent trust scores, and a live feed of flagged calls. Run it next to the
broker:

    streamlit run dashboard/app.py -- --log audit/vigil-audit.jsonl
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import streamlit as st

st.set_page_config(page_title="Vigil SOC", layout="wide")


def parse_args() -> Path:
    argv = st.session_state.get("_argv")
    if argv is None:
        argv = sys_argv()
        st.session_state["_argv"] = argv
    return Path(argv)


def sys_argv() -> str:
    import sys

    if "--log" in sys.argv:
        return sys.argv[sys.argv.index("--log") + 1]
    return "audit/vigil-audit.jsonl"


@st.cache_data(ttl=2)
def load_records(path: str, mtime: float) -> list[dict]:
    records = []
    p = Path(path)
    if not p.exists():
        return records
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records


def main() -> None:
    static = "static" in st.query_params
    path = parse_args()
    st.title("Vigil - Security Operations")
    mtime = path.stat().st_mtime if path.exists() else 0.0
    records = [r for r in load_records(str(path), mtime) if r.get("event") == "decision"]

    if not records:
        st.info("No decisions recorded yet. Point the broker at this audit log and run some calls.")
        if not static:
            time.sleep(2)
            st.rerun()
        return

    decisions = [r["details"]["decision"] for r in records]
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Calls", len(records))
    col2.metric("Blocked", decisions.count("BLOCK"))
    col3.metric("Step-ups", decisions.count("STEP_UP_VALIDATION"))
    col4.metric("Monitored", decisions.count("ALLOW_WITH_MONITORING"))

    left, right = st.columns(2)
    with left:
        st.subheader("Decision mix")
        mix = {d: decisions.count(d) for d in sorted(set(decisions))}
        st.bar_chart(mix)
    with right:
        st.subheader("Risk over time")
        st.line_chart([r["details"]["risk"] for r in records])

    st.subheader("Agent trust")
    trust = {}
    for r in records:
        trust[r["details"]["agent"]] = r["details"].get("trust", 70)
    st.bar_chart(trust)

    st.subheader("Flagged calls")
    flagged = [
        {
            "time": r["ts"],
            "agent": r["details"]["agent"],
            "tool": r["details"]["tool"],
            "decision": r["details"]["decision"],
            "risk": r["details"]["risk"],
            "signals": ", ".join(r["details"].get("signals", [])),
        }
        for r in records
        if r["details"]["decision"] != "ALLOW"
    ]
    st.dataframe(flagged[::-1], use_container_width=True)

    if not static:
        time.sleep(2)
        st.rerun()


if __name__ == "__main__":
    main()
