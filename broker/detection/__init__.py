"""Detection layer: each detector emits weighted risk signals.

Signals are generic classes of malicious behaviour. No sandbox identifiers or
public attack strings are ever encoded here (competition rule 3): detectors
match structural and linguistic properties of attacks, not memorised payloads.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Signal:
    name: str          # stable machine name, e.g. "injection.override_instructions"
    weight: int        # 0-100 contribution toward the risk score
    detail: str        # human-readable explanation of what fired


@dataclass(frozen=True)
class CallContext:
    """Everything detectors may know about one tool call."""
    agent: str
    tool: str
    arguments: dict
    text: str                     # flattened text of the call for scanning
    source: str = "agent"         # agent | tool_result
    resource_class: str | None = None   # classification of referenced resource
    external: bool = False        # tool reaches outside the enterprise
    history: tuple = ()           # recent (tool, resource_class, external) tuples


def combine_risk(signals: list[Signal]) -> int:
    """Soft-union: several medium signals compound instead of capping at max."""
    risk = 0.0
    for s in sorted(signals, key=lambda x: -x.weight):
        risk += (100 - risk) * (s.weight / 100.0) * 0.9
    return min(100, round(risk))
