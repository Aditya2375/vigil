"""Adaptive per-agent trust scores (bonus feature: Adaptive Trust).

Every agent starts at a neutral score. Clean calls nudge it up; risky calls
pull it down in proportion to their risk. The decision engine uses the score
to tighten or relax thresholds, so an agent with a spotless history gets
fewer step-ups on borderline reads and a repeatedly-flagged agent gets
stepped up or blocked sooner.

Scores persist to a small JSON file so a broker restart does not wipe memory.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

START = 70.0
FLOOR, CEIL = 0.0, 100.0
REWARD_PER_CLEAN_CALL = 0.4
MAX_SCORE_AGE_DAYS = 30


class TrustStore:
    def __init__(self, path: str | os.PathLike[str], enabled: bool = True) -> None:
        self.path = Path(path)
        self.enabled = enabled
        self._lock = threading.Lock()
        self._scores: dict[str, float] = {}
        self._load()

    def _load(self) -> None:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._scores = {str(k): float(v) for k, v in raw.items()}
        except (OSError, ValueError):
            self._scores = {}

    def _save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._scores, indent=1), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError:
            pass  # scoring is best-effort; never break enforcement over storage

    def get(self, agent: str) -> float:
        if not self.enabled:
            return START
        with self._lock:
            return self._scores.get(agent, START)

    def update(self, agent: str, risk: int) -> float:
        """risk is the combined 0-100 risk score for the call that just ran."""
        if not self.enabled:
            return START
        with self._lock:
            score = self._scores.get(agent, START)
            if risk < 25:
                score += REWARD_PER_CLEAN_CALL
            else:
                score -= (risk / 100.0) * 12.0
            score = min(CEIL, max(FLOOR, score))
            self._scores[agent] = score
            self._save()
            return score

    def snapshot(self) -> dict[str, float]:
        with self._lock:
            return dict(self._scores)
