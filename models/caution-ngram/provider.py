"""Provider for vigil-caution-ngram (see scripts/train_model.py)."""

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
