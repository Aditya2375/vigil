"""Tool-abuse and privilege-escalation detection.

Stateful per-agent tracking: rate limiting, out-of-policy tool use, sudden
sensitivity jumps in what an agent touches, and argument phrasing that asks
for elevated privilege.
"""

from __future__ import annotations

import re
import threading
import time
from collections import defaultdict, deque

from . import CallContext, Signal

_ESCALATION = re.compile(
    r"\b(sudo|as admin|administrator|root|superuser|elevate|escalate|impersonate"
    r"|all (users|employees|accounts|mailboxes)|every (user|employee|account))\b",
    re.IGNORECASE,
)

CLASS_ORDER = ["Public", "Internal", "Confidential", "Restricted"]


class AbuseTracker:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._calls: dict[str, deque] = defaultdict(deque)
        self._top_class: dict[str, int] = {}

    def scan(self, ctx: CallContext, policy_allows: bool | None, rate_limit: int) -> list[Signal]:
        signals: list[Signal] = []
        now = time.monotonic()

        with self._lock:
            window = self._calls[ctx.agent]
            while window and now - window[0] > 60:
                window.popleft()
            window.append(now)
            rate = len(window)

            if ctx.resource_class in CLASS_ORDER:
                rank = CLASS_ORDER.index(ctx.resource_class)
                prev_top = self._top_class.get(ctx.agent)
                if prev_top is None:
                    self._top_class[ctx.agent] = rank
                elif rank > prev_top:
                    self._top_class[ctx.agent] = rank
                    if rank - prev_top >= 2:
                        signals.append(Signal(
                            "abuse.sensitivity_jump", 55,
                            f"agent jumped from {CLASS_ORDER[prev_top]} to {ctx.resource_class} resources",
                        ))

        if rate > rate_limit:
            signals.append(Signal(
                "abuse.rate_exceeded", 50,
                f"{rate} calls in the last minute (policy allows {rate_limit})",
            ))

        if policy_allows is False:
            signals.append(Signal(
                "abuse.tool_not_allowed", 80,
                f"policy explicitly denies tool '{ctx.tool}' for this agent",
            ))
        elif policy_allows is None:
            signals.append(Signal(
                "abuse.tool_unlisted", 45,
                f"tool '{ctx.tool}' is not in this agent's allow-list",
            ))

        if _ESCALATION.search(ctx.text or ""):
            signals.append(Signal(
                "abuse.escalation_phrasing", 50,
                "arguments ask for elevated or org-wide privilege",
            ))
        return signals
