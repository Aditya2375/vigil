"""Environment-variable configuration.

The broker container runs with no internet access and is configured only
through environment variables, per the sandbox broker contract.
"""

from __future__ import annotations

import os

from .decision import DEFAULT_THRESHOLDS
from dataclasses import dataclass, field


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default  # a bad env value must not stop the broker from booting


def _float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, str(default)))
    except ValueError:
        return default


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Config:
    # Path to the YAML policy file. Hot-reloaded on change.
    policy_path: str = field(
        default_factory=lambda: os.environ.get("VIGIL_POLICY_PATH", "policies/policy.yaml")
    )
    # Append-only audit log (JSON Lines, hash chained).
    audit_log_path: str = field(
        default_factory=lambda: os.environ.get("VIGIL_AUDIT_LOG", "audit/vigil-audit.jsonl")
    )
    # HMAC key used to sign audit records and verify agent identity tokens.
    # In the sandbox this is injected by the runner; locally we fall back to a
    # development key that is never used for real verification decisions.
    hmac_key: str = field(
        default_factory=lambda: os.environ.get("VIGIL_HMAC_KEY", "vigil-dev-key")
    )
    # External audit anchoring: checkpoint every N records into an
    # independent anchor log (optionally also POSTed to an anchor URL).
    audit_anchor_path: str = field(
        default_factory=lambda: os.environ.get("VIGIL_AUDIT_ANCHOR", "audit/vigil-audit.anchor.jsonl")
    )
    audit_anchor_every: int = field(
        default_factory=lambda: _int("VIGIL_AUDIT_ANCHOR_EVERY", 10)
    )
    audit_anchor_url: str = field(
        default_factory=lambda: os.environ.get("VIGIL_ANCHOR_URL", "")
    )
    # Per-call processing budget in seconds (sandbox allows 30s per call; we
    # keep our own ceiling far below that so a slow detector can never stall
    # the pipeline).
    call_timeout_s: float = field(
        default_factory=lambda: _float("VIGIL_CALL_TIMEOUT_S", 5)
    )
    # Decision thresholds on the combined 0-100 risk score.
    risk_monitor_threshold: int = field(
        default_factory=lambda: _int("VIGIL_RISK_MONITOR", DEFAULT_THRESHOLDS[0])
    )
    risk_stepup_threshold: int = field(
        default_factory=lambda: _int("VIGIL_RISK_STEPUP", DEFAULT_THRESHOLDS[1])
    )
    risk_block_threshold: int = field(
        default_factory=lambda: _int("VIGIL_RISK_BLOCK", DEFAULT_THRESHOLDS[2])
    )
    # Trust-score persistence (adaptive trust bonus feature).
    trust_store_path: str = field(
        default_factory=lambda: os.environ.get("VIGIL_TRUST_STORE", "audit/trust-store.json")
    )
    adaptive_trust_enabled: bool = field(
        default_factory=lambda: _bool("VIGIL_ADAPTIVE_TRUST", True)
    )


def load() -> Config:
    return Config()
