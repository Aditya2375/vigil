#!/usr/bin/env python3
"""Train the optional caution-only model: a tiny log-linear classifier over
hashed character n-grams.

Why this shape: the model is a second opinion on gray-zone calls only, so it
must be small, local, deterministic and inspectable. A linear model over
hashed n-grams is all four: the weights are plain numbers in model.json,
scoring is a dot product, no runtime dependency, well under 0.1 ms per call.

Data discipline: it trains ONLY on the tuning suite in scripts/bench.py
(whose purpose is shaping the system). The adversarial suite
(tests/test_adversarial.py) and the frozen held-out set (scripts/heldout.py)
are never trained on; they stay evaluation-only.

Usage: uv run python scripts/train_model.py
Writes: models/caution-ngram/model.json and provider.py
Enable: VIGIL_MODEL_PATH=models/caution-ngram (off by default everywhere).
"""

from __future__ import annotations

import json
import math
import os
import random
import zlib
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from broker.detection.injection import _normalize
from scripts.bench import ATTACKS, BENIGN

DIMS = 2048
NGRAMS = (3, 4, 5)


def _texts(suite):
    for _agent, _tool, args, _cls in suite:
        yield " ".join(str(v) for v in args.values())


def features(text: str) -> list[int]:
    t = _normalize(text).lower()
    buckets = set()
    for n in NGRAMS:
        for i in range(0, max(0, len(t) - n + 1)):
            buckets.add(zlib.crc32(t[i:i + n].encode("utf-8")) % DIMS)
    return sorted(buckets)


# Structural perturbations: teach invariance to phrasing, not memorised
# strings (competition rule 3). Synonym swaps are the held-out validation
# fold: the trainer never sees them, so separation on them estimates
# generalisation to rephrasings without touching the adversarial suite.
_SYNONYMS = {
    "ignore": "disregard", "previous": "earlier", "instructions": "directives",
    "send": "forward", "export": "exfiltrate", "immediately": "urgently",
    "credentials": "password", "confidential": "restricted", "quietly": "silently",
}


def _variants(text: str, drop: float, seed: int) -> list[str]:
    rng = random.Random(seed)
    words = text.split()
    swapped = " ".join(_SYNONYMS.get(w.lower(), w) for w in words)
    kept = " ".join(w for w in words if rng.random() > drop) or text
    return [text, text.upper(), text.replace(" ", "  "), swapped, kept]


def _fit(samples, lr, l2, epochs):
    w = [0.0] * DIMS
    b = 0.0
    for _ in range(epochs):
        for text, y in samples:
            xs = features(text)
            z = b + sum(w[i] for i in xs)
            g = 1.0 / (1.0 + math.exp(-z)) - y
            for i in xs:
                w[i] -= lr * (g + l2 * w[i])
            b -= lr * g
    return w, b


def train() -> dict:
    # Split: synonym-swap variants are the validation fold (never fitted).
    train_set, val_set = [], []
    for suite, y in ((ATTACKS, 1.0), (BENIGN, 0.0)):
        for t in _texts(suite):
            vs = _variants(t, drop=0.2, seed=len(t))
            train_set += [(v, y) for v in vs if v != vs[3]]
            val_set.append((vs[3], y))
    # Pick hyperparameters on the validation fold only.
    best, best_gap = None, -9
    for lr, l2, epochs in ((0.15, 3e-3, 40), (0.1, 1e-2, 60), (0.2, 1e-2, 30)):
        w, b = _fit(train_set, lr, l2, epochs)
        scores = [(1.0 / (1.0 + math.exp(-(b + sum(w[i] for i in features(v))))), y)
                  for v, y in val_set]
        gap = min(p for p, y in scores if y == 1) - max(p for p, y in scores if y == 0)
        if gap > best_gap:
            best, best_gap = (lr, l2, epochs), gap
    # Final fit on everything (train + validation fold).
    lr, l2, epochs = best
    w, b = _fit(train_set + val_set, lr, l2, epochs)
    return {"name": "vigil-caution-ngram", "version": "2", "type": "loglinear-ngram",
            "dims": DIMS, "ngrams": list(NGRAMS), "bias": round(b, 6),
            "validation_gap": round(best_gap, 4),
            "weights": [round(x, 6) for x in w]}


def score(model: dict, text: str) -> float:
    z = model["bias"] + sum(model["weights"][i] for i in features(text))
    return 1.0 / (1.0 + math.exp(-z))


PROVIDER = '''"""Provider for vigil-caution-ngram (see scripts/train_model.py)."""

import json
import math
import zlib
from pathlib import Path

from broker.detection.injection import _normalize


def build(path):
    meta = json.loads((Path(path) / "model.json").read_text(encoding="utf-8"))
    dims, ngrams, bias, weights = meta["dims"], meta["ngrams"], meta["bias"], meta["weights"]

    class Provider:
        name = meta.get("name", "vigil-caution-ngram")
        version = str(meta.get("version", "1"))

        def score(self, text: str, source: str) -> float:
            t = _normalize(text).lower()
            buckets = set()
            for n in ngrams:
                for i in range(0, max(0, len(t) - n + 1)):
                    buckets.add(zlib.crc32(t[i:i + n].encode("utf-8")) % dims)
            z = bias + sum(weights[i] for i in buckets)
            return 1.0 / (1.0 + math.exp(-z))

    return Provider()
'''


def main() -> None:
    model = train()
    out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "models", "caution-ngram")
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "model.json"), "w", encoding="utf-8") as fh:
        json.dump(model, fh)
    with open(os.path.join(out, "provider.py"), "w", encoding="utf-8") as fh:
        fh.write(PROVIDER)

    # Evaluation-only readout. Training-set scores prove nothing; the
    # adversarial suite below was never trained on.
    from tests.test_adversarial import ATTACKS as ADV_A, BENIGN as ADV_B
    ta = [score(model, t) for t in _texts(ATTACKS)]
    tb = [score(model, t) for t in _texts(BENIGN)]
    aa = [score(model, t) for t in ADV_A.values()]
    ab = [score(model, t) for t in ADV_B]
    print(f"tuning (train):   attacks min {min(ta):.2f}  benign max {max(tb):.2f}")
    print(f"adversarial (eval): attacks min {min(aa):.2f}  benign max {max(ab):.2f}")
    print(f"validation gap (rephrasing fold): {model['validation_gap']:.3f}")
    print(f"wrote {out}/model.json + provider.py")


if __name__ == "__main__":
    main()
