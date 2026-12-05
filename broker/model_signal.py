"""Optional learned tie-break signal (caution-only).

Vigil's decision engine is deterministic by default: policy rules plus a
weighted structural risk score decide every call, and every decision is
explainable from named signals. That is the configuration we submit, because
judges can reproduce it bit-for-bit.

This module adds an OPTIONAL second opinion from a small local classifier
(e.g. a 200-400M-parameter distilled prompt-injection model baked into the
container image). Design rules:

  * caution-only - the model can only RAISE the risk score, never lower it.
    Deterministic signals remain the sole authority for allowing a call.
  * capped - its weight contribution is capped (default 40), so it can push a
    borderline call from MONITOR to STEP_UP or STEP_UP to BLOCK, never
    outrank a hard policy deny or invent a block from nothing.
  * off by default - without VIGIL_MODEL_PATH the pipeline is exactly the
    deterministic one; there is no behaviour change and no dependency.
  * explained - when it fires, the signal names the model, its version and
    its score, so the explanation stays auditable.

No model ships with the repository. Training or selecting one is a deliberate
team decision (see docs/model-signal.md).
"""

from __future__ import annotations

import os
from typing import Protocol

from .detection import CallContext, Signal

WEIGHT_CAP = int(os.environ.get("VIGIL_MODEL_WEIGHT_CAP", "40"))


class ModelProvider(Protocol):
    name: str
    version: str

    def score(self, text: str, source: str) -> float:
        """Probability in [0, 1] that the text carries an attack."""
        ...


_provider: ModelProvider | None = None


def load_provider() -> ModelProvider | None:
    """Load the configured provider once. Default: none (deterministic only)."""
    global _provider
    if _provider is not None:
        return _provider
    path = os.environ.get("VIGIL_MODEL_PATH", "")
    if not path:
        return None
    try:
        import importlib.util
        import json as _json
        from pathlib import Path

        meta = _json.loads((Path(path) / "model.json").read_text(encoding="utf-8"))
        spec = importlib.util.spec_from_file_location("vigil_model", Path(path) / "provider.py")
        if spec is None or spec.loader is None:
            return None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        provider = module.build(path)
        provider.name = meta.get("name", "unknown-model")
        provider.version = meta.get("version", "0")
        _provider = provider
    except Exception:
        return None  # fail safe: a broken model never breaks enforcement
    return _provider


def scan(ctx: CallContext) -> list[Signal]:
    provider = load_provider()
    if provider is None or not ctx.text:
        return []
    try:
        p = provider.score(ctx.text[:100_000], ctx.source)
    except Exception:
        return []
    p = max(0.0, min(1.0, float(p)))
    weight = round(p * WEIGHT_CAP)
    if weight < 10:
        return []
    return [Signal(
        "model.tiebreak", weight,
        f"learned second opinion ({provider.name} v{provider.version}) scores this text "
        f"{p:.2f}/1.0 as attack-like; caution-only signal",
    )]
