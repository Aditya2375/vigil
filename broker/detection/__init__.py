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


def flatten(value, depth: int = 0) -> str:
    """Flatten nested arguments into one scannable string."""
    if depth > 8:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return " ".join(f"{k} {flatten(v, depth + 1)}" for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return " ".join(flatten(v, depth + 1) for v in value)
    return str(value)
