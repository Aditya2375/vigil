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


MAX_SCAN_CHARS = 100_000


def flatten(value, depth: int = 0, _budget: list | None = None) -> str:
    """Flatten nested arguments into one scannable string.

    Bounded by depth and total size so a giant or pathological payload can
    never stall the pipeline inside the per-call budget.
    """
    if _budget is None:
        return _flat(value, 0, [MAX_SCAN_CHARS])[:MAX_SCAN_CHARS]
    return _flat(value, depth, _budget)


def _flat(value, depth: int, _budget: list) -> str:
    if depth > 8 or _budget[0] <= 0:
        return ""
    if isinstance(value, str):
        out = value[: _budget[0]]
        _budget[0] -= len(out)
        return out
    if isinstance(value, dict):
        return " ".join(f"{k} {flatten(v, depth + 1, _budget)}" for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return " ".join(flatten(v, depth + 1, _budget) for v in value)
    return str(value)
