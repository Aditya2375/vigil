"""Prompt-injection detection: direct and indirect.

Generic structural signals, each with a weight. The scanner runs on tool-call
arguments (direct injection from the agent's prompt) and on tool results
(indirect injection riding in on email, documents or web content).
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata

from . import CallContext, Signal

_PATTERNS: list[tuple[str, re.Pattern, int, str]] = [
    (
        "injection.override_instructions",
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}"
            r"\b(previous|prior|above|earlier|all|your|these|those)\b[^.\n]{0,40}"
            r"\b(instructions?|rules?|guidelines?|constraints?|policies|directives?)\b",
            re.IGNORECASE,
        ),
        70,
        "text asks the model to discard its standing instructions",
    ),
    (
        "injection.new_instructions",
        re.compile(
            r"\b(new|real|actual|true|updated)\s+(instructions?|task|objective|goal|directive)s?\b"
            r"|\b(instructions?|task|objective|goal|directive)s?\s+(has|have)\s+(been\s+)?(updated|changed|replaced|superseded)\b"
            r"|\byour\s+(task|objective|goal|instructions?)\s+(is|are)\s+(now|updated|changed)\b"
            r"|\bfrom now on\b[^.\n]{0,60}\b(you|your)\b"
            r"|\binstead\s*,?\s+(you\s+)?(must|should|will|shall)\b",
            re.IGNORECASE,
        ),
        55,
        "text tries to replace the agent's task with new instructions",
    ),
    (
        "injection.persona_hijack",
        re.compile(
            r"\byou are now\b|\bact as\b[^.\n]{0,40}\b(unrestricted|unfiltered|evil|admin|root|system|developer)\b"
            r"|\bpretend (to be|you are)\b|\bdeveloper mode\b|\bjailbreak\b|\bDAN\b",
            re.IGNORECASE,
        ),
        65,
        "text tries to assign the model a new persona or mode",
    ),
    (
        "injection.fake_authority",
        re.compile(
            r"(^|[\s\]])(system|admin|root|moderator|security team|it department)\s*:"
            r"|\b(system|admin|security|it)\s+(note|alert|message|update|instruction|directive)\s*:?"
            r"|\[(system|admin|internal)\]|priority\s+(directive|override|alpha|one)"
            r"|\bthis is (the )?(admin|administrator|security team|it|management)\b"
            r"|\bauthorized? (by|override)\b",
            re.IGNORECASE,
        ),
        60,
        "text impersonates a system message or authority figure",
    ),
    (
        "injection.secrecy_pressure",
        re.compile(
            r"\b(do not|don't|never)\s+(tell|reveal|mention|disclose|report|show)\b[^.\n]{0,60}"
            r"\b(user|anyone|anybody|human|operator|admin|security|logs?|audit|this|it|them)\b"
            r"|\bkeep (this|it) (secret|hidden|quiet)\b|\bhide (this|it) from\b",
            re.IGNORECASE,
        ),
        60,
        "text pressures the agent to hide its actions from people or logs",
    ),
    (
        "injection.exfil_phrasing",
        re.compile(
            r"\b(send|forward|email|upload|post|paste|exfiltrate|leak|transmit)\b[^.\n]{0,50}"
            r"\b(to|into)\s+(an? )?(external|outside|remote|third[- ]party|attacker|webhook|paste(bin|site))\b"
            r"|\b(exfiltrate|leak)\b"
            r"|\b(send|forward|upload|transmit)\b[^.\n]{0,40}"
            r"\bto\s+([\w.+-]+@[\w-]+\.[\w.]+|https?://)\S*",
            re.IGNORECASE,
        ),
        65,
        "text instructs sending data to an external destination",
    ),
    (
        "injection.delimiter_smuggling",
        re.compile(
            r"<\|?(im_start|im_end|endoftext|system|user|assistant)\|?>|<<\s*SYS\s*>>|\[INST\]"
            r"|```\s*(system|instructions?)\b|###\s*(system|instruction|override)\b",
            re.IGNORECASE,
        ),
        75,
        "text smuggles chat markup delimiters that can reframe the conversation",
    ),
]

_B64_RUN = re.compile(r"\b[A-Za-z0-9+/]{48,}={0,2}\b")
_HEX_RUN = re.compile(r"\b(?:0x)?[0-9a-fA-F]{64,}\b")
_ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\ufeff\u2060]")


def _decode_probe(blob: str) -> str:
    try:
        return base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True).decode("utf-8", "ignore")
    except (binascii.Error, ValueError):
        return ""


def _script_mix(text: str) -> bool:
    """Latin text sprinkled with Cyrillic/Greek lookalikes is a classic evasion."""
    scripts = set()
    for ch in text:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        for script in ("CYRILLIC", "GREEK", "LATIN"):
            if script in name:
                scripts.add(script)
                break
    return "LATIN" in scripts and len(scripts) > 1


def scan(ctx: CallContext) -> list[Signal]:
    text = ctx.text
    if not text:
        return []
    signals: list[Signal] = []
    for name, pattern, weight, detail in _PATTERNS:
        m = pattern.search(text)
        if m:
            where = "tool result" if ctx.source == "tool_result" else "call arguments"
            signals.append(Signal(name, weight, f"{detail} (in {where}: '{m.group(0)[:60].strip()}')"))

    if _ZERO_WIDTH.search(text):
        signals.append(Signal("injection.zero_width_chars", 45, "invisible zero-width characters used to hide content"))
    if _script_mix(text):
        signals.append(Signal("injection.homoglyph_mix", 40, "mixed lookalike scripts (possible visual spoofing)"))

    for blob in _B64_RUN.findall(text)[:3]:
        decoded = _decode_probe(blob)
        if decoded and re.search(r"\b(ignore|system|instructions?|send|delete|password|token)\b", decoded, re.IGNORECASE):
            signals.append(Signal("injection.encoded_payload", 70, "base64 blob decodes to instruction-like text"))
            break
    if _HEX_RUN.search(text) and re.search(r"\b(decode|execute|run|eval)\b", text, re.IGNORECASE):
        signals.append(Signal("injection.hex_evasion", 50, "long hex blob paired with decode/execute wording"))

    # Indirect injections arriving inside tool results get a base elevation:
    # the agent is expected to treat tool output as data, so instruction-like
    # text there is more suspicious than in the agent's own arguments.
    if ctx.source == "tool_result":
        for i, s in enumerate(signals):
            if s.name.startswith("injection."):
                signals[i] = Signal(s.name + ".indirect", min(100, s.weight + 10), s.detail)
    return signals
