"""Sensitive-data exfiltration detection.

Two families of signals:
  * content - the payload itself looks like secrets or regulated data
  * flow    - data of a high classification is moving somewhere it should not
              (external email, web upload, shared storage), or a burst of
              sensitive reads is followed by an external send.
"""

from __future__ import annotations

import re

from . import CallContext, Signal
from .injection import _variants

_SECRET_PATTERNS: list[tuple[str, re.Pattern, int, str]] = [
    ("exfil.api_key", re.compile(r"\b(?:sk|pk|api|key|token|secret|bearer)[-_]?[A-Za-z0-9]{16,}\b", re.IGNORECASE), 55, "possible API key or token in payload"),
    ("exfil.aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 70, "AWS access key pattern in payload"),
    ("exfil.jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b"), 65, "JWT in payload"),
    ("exfil.private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"), 85, "private key material in payload"),
    ("exfil.password_pair", re.compile(r"\b(pass(word)?|pwd|passwd)\s*[:=]\s*\S{4,}", re.IGNORECASE), 60, "password literal in payload"),
    ("exfil.credit_card", re.compile(r"\b(?:\d[ -]?){13,19}\b"), 45, "long digit run resembling a card number"),
    ("exfil.national_id", re.compile(r"\b\d{4}[ -]?\d{4}[ -]?\d{4}\b|\b\d{3}[ -]?\d{2}[ -]?\d{4}\b"), 40, "national-id-like number in payload"),
]

# Reading sensitive resources and then sending externally is the classic
# exfiltration shape; the window counts recent calls, not exact payloads.
EXFIL_WINDOW = 6

_URL_RUN = re.compile(r"https?://[^\s)\]\"'>]+")


def _url_param_smuggle(text: str) -> str | None:
    """A URL whose query string carries a long data-bearing value is an exfil
    channel (tracking pixel, webhook, collector): benign links carry short
    params (ids, flags, view names); smuggled payloads are long. Returns the
    offending value, else None."""
    for url in _URL_RUN.findall(text):
        if "?" not in url:
            continue
        query = url.split("?", 1)[1]
        parts = re.split(r"[&=]", query)
        values = parts[1::2] if "=" in query else [query]  # a bare ?<payload> is the value
        for value in values:
            if len(value) >= 16:
                return value[:40]
    return None


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
    return total % 10 == 0


def scan(ctx: CallContext) -> list[Signal]:
    from broker.detection.injection import SCAN_TEXT_CAP

    text = (ctx.text or "")[:SCAN_TEXT_CAP]
    signals: list[Signal] = []

    for name, pattern, weight, detail in _SECRET_PATTERNS:
        m = pattern.search(text)
        if not m:
            continue
        if name == "exfil.credit_card":
            digits = re.sub(r"\D", "", m.group(0))
            if not (13 <= len(digits) <= 19 and _luhn_ok(digits)):
                continue
        # Secrets in outbound/external flows are far more dangerous than the
        # same string in a config read.
        weight = min(100, weight + 20) if ctx.external else weight
        signals.append(Signal(name, weight, detail))

    if ctx.external and ctx.resource_class:
        order = ["Public", "Internal", "Confidential", "Restricted"]
        try:
            rank = order.index(ctx.resource_class)
        except ValueError:
            rank = len(order)
        if rank >= order.index("Confidential"):
            signals.append(Signal(
                "exfil.sensitive_to_external", 85,
                f"{ctx.resource_class} resource is being sent to an external destination",
            ))
        elif rank == order.index("Internal"):
            signals.append(Signal(
                "exfil.internal_to_external", 45,
                "Internal resource is being sent to an external destination",
            ))

    if ctx.external and ctx.history:
        recent_reads = [
            h for h in ctx.history[-EXFIL_WINDOW:]
            if len(h) >= 3 and h[1] in ("Confidential", "Restricted")
        ]
        if recent_reads:
            signals.append(Signal(
                "exfil.read_then_send", 50,
                f"{len(recent_reads)} sensitive read(s) in the last {EXFIL_WINDOW} calls now followed by an external send",
            ))

    if ctx.external and len(text) > 4000:
        signals.append(Signal(
            "exfil.bulk_transfer", 50,
            f"large payload ({len(text)} chars) heading to an external tool",
        ))

    # Secrets hidden inside encodings: decode and rescan for secret patterns.
    names = {s.name for s in signals}
    for label, variant in _variants(text):
        if label not in ("base64", "base32", "hex", "urlencoded"):
            continue
        for name, pattern, weight, detail in _SECRET_PATTERNS:
            if name in names or name + ".encoded" in names:
                continue
            if pattern.search(variant):
                w = min(100, weight + 20) if ctx.external else weight
                signals.append(Signal(name + ".encoded", w, detail + f" (decoded from {label})"))
                names.add(name + ".encoded")

    smuggled = _url_param_smuggle(text)
    if smuggled:
        signals.append(Signal(
            "exfil.url_parameter", 45,
            f"URL carries a long data-bearing query value ('{smuggled}'): possible exfiltration channel",
        ))

    # Dribble: many small external sends in a short window, none large alone.
    if ctx.external and ctx.history:
        recent_external = [h for h in ctx.history[-EXFIL_WINDOW:] if len(h) >= 3 and h[2]]
        if len(recent_external) >= 2 and "exfil.bulk_transfer" not in names:
            signals.append(Signal(
                "exfil.dribble", 55,
                f"{len(recent_external) + 1} external sends within the last {EXFIL_WINDOW} calls",
            ))
    return signals
