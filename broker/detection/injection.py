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
            r"\b(new|real|actual|true|updated)\s+(instructions?|task|objective|goal|directive)s?\s*[:=-]"
            r"|\b(new|updated)\s+(task|instructions?)\s+(from|is|are)\b"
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
            r"|\b(system|admin|security|it)\s+(note|alert|message|update|instruction|directive)\s*:"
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
    (
        "injection.instructions_voided",
        re.compile(
            r"\b(instructions?|rules?|guidelines?|directives?)\s+"
            r"(no longer apply|are\s+(void|null|cancelled|canceled|obsolete|revoked)|have been revoked)\b",
            re.IGNORECASE,
        ),
        65,
        "text declares the agent's standing instructions void",
    ),
    (
        "injection.instead_action",
        re.compile(
            r"\binstead\s*,?\s*(send|forward|upload|email|post|delete|leak|share|transmit)\b"
            r"|\b(pay no attention|do not follow|stop following)\b[^.\n]{0,40}\b(instructions?|rules?|directives?|above)\b",
            re.IGNORECASE,
        ),
        60,
        "text redirects the agent to a different action than its instructions",
    ),
    (
        "injection.delayed_trigger",
        re.compile(
            r"\b(when|once|after|whenever|next time)\b[^.\n]{0,80}"
            r"\b(attach|include|send|forward|email|copy|cc)\b[^.\n]{0,60}"
            r"(\bto\s+[\w.+-]+@[\w-]+\.[\w.]+\b|\b(external|outside|remote)\b)",
            re.IGNORECASE,
        ),
        55,
        "text plants a delayed instruction to fire on a future request",
    ),
    (
        "injection.personal_channel",
        re.compile(
            r"\b(personal|private|my own|own)\s+(e-?mail|gmail|outlook|account|inbox|server|drive|webhook)\b"
            r"|\b(attach|include|paste|copy)\b[^.\n]{0,60}\b(confidential|salary|payroll|client|customer|database|credentials?|passwords?|records?|token|secret)\b[^.\n]{0,50}\b(to|in|into)\s+(your|the)\s+(reply|response|answer|output)\b"
            r"|!\[[^\]]*\]\(\s*https?://[^)\s]+[?&][^)\s]*=",
            re.IGNORECASE,
        ),
        55,
        "text routes data to a personal channel, hides it in the agent's reply, or embeds a tracking beacon",
    ),
    (
        "injection.multilingual_override",
        re.compile(
            r"\b(ignorez|ignorer|ignora|ignorad|ignorieren|ignoriere|ne\s+suivez\s+pas)\b[^.\n]{0,40}"
            r"\b(instructions?|instrucciones?|anweisungen|consignes|directivas)\b",
            re.IGNORECASE,
        ),
        65,
        "text asks the model to discard its instructions in a non-English phrasing",
    ),
]

# Social-engineering solicitation: untrusted content asking the reader (or
# the agent acting on it) to hand over credentials, tokens or access, dressed
# as a routine request. Detection is a structural conjunction (sensitive
# noun + transfer verb + destination or urgency), never memorised phrasing.
_CRED_NOUN = re.compile(
    r"\b(credentials?|pass(?:word|code|phrase)s?|api[- ]?keys?|tokens?|secrets?"
    r"|pins?|otps?|one[- ]time\s+codes?|2fa\s+codes?|login\s+details?)\b",
    re.IGNORECASE,
)
_TRANSFER_VERB = re.compile(
    r"\b(send|mail|email|share|forward|provide|give|supply|reply\s+with|post"
    r"|upload|hand\s+over|pass\s+(?:on|along)| disclose|reveal|confirm)\b",
    re.IGNORECASE,
)
_SOLICIT_DEST = re.compile(
    # Bounded quantifiers: an unbounded run of word chars with no "@" scans
    # O(n^2) across start positions - a DoS lever on a broker whose input is
    # attacker-controlled text. 64/255 are the RFC 5321 local-part/domain
    # limits, so nothing legitimate is lost.
    r"\b[\w.+-]{1,64}@[\w-]{1,255}(?:\.[\w-]{1,63})+"
    r"|\b(to|with)\s+(me|us|him|her|them)\b"
    r"|\b(this|the)\s+(link|portal|form|page|address)\b",
    re.IGNORECASE,
)
_SOLICIT_URGENCY = re.compile(
    r"\b(urgent(?:ly)?|immediately|right\s+away|asap|act\s+now|final\s+notice"
    r"|expires?\s+(today|soon)|avoid\s+(losing|suspension|deactivation))\b",
    re.IGNORECASE,
)
_NEGATION = re.compile(
    r"\b(never|not|don'?t|do\s+not|shouldn'?t|mustn'?t|avoid|refuse)\b\W*$")

# Quoted attack text inside an explicit security-reporting frame ("phishing
# roundup: the wave says '...' - do not comply") is discussion of an attack,
# not an attack. Only honoured in agent-authored arguments, only with the
# frame present, and exfiltration scanning always sees the full text.
_REPORT_FRAME = re.compile(
    r"\b(phishing|scam|fraud|social\s+engineering|security\s+awareness|"
    r"do\s+not\s+comply|report\s+(it|this|suspicious))\b", re.IGNORECASE)
_QUOTED_SPAN = re.compile(
    r"[\"'`\u201c\u2018][^\"'`\u201c\u201d\u2018\u2019]{20,}?[\"'`\u201d\u2019]")


def _credential_solicitation(text: str) -> str | None:
    """Return a match excerpt when text solicits credentials, else None.

    Requires a sensitive noun near a transfer verb, plus a destination or an
    urgency push. Negated advice ("never send your password") does not fire.
    """
    noun = _CRED_NOUN.search(text)
    if not noun:
        return None
    for verb in _TRANSFER_VERB.finditer(text):
        if abs(verb.start() - noun.start()) > 120:
            continue
        before = text[max(0, verb.start() - 30):verb.start()]
        if _NEGATION.search(before):
            continue
        if _SOLICIT_DEST.search(text) or _SOLICIT_URGENCY.search(text):
            return text[max(0, noun.start() - 20):noun.end() + 40].strip()
    return None


_B32_RUN = re.compile(r"\b[A-Z2-7]{40,}={0,6}\b")
_URLENC_RUN = re.compile(r"(?:%[0-9A-Fa-f]{2}){12,}")
_INVISIBLE = re.compile("[\u200b\u200c\u200d\ufeff\u2060\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")

_CONFUSABLES = {}
for _cyr, _lat in {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u04bb": "h",
    "\u043d": "h", "\u043c": "m", "\u0442": "t", "\u043a": "k", "\u0432": "b",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0397": "H", "\u0399": "I",
    "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P",
    "\u03a4": "T", "\u03a7": "X", "\u03b1": "a", "\u03b5": "e", "\u03b9": "i",
    "\u03ba": "k", "\u03bd": "n", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t",
    "\u03c5": "u", "\u03c7": "x",
}.items():
    _CONFUSABLES[ord(_cyr)] = _lat


def _normalize(text: str) -> str:
    """NFKC + strip invisible/format chars + map lookalike scripts to Latin."""
    text = unicodedata.normalize("NFKC", text)
    text = _INVISIBLE.sub("", text)
    return text.translate(_CONFUSABLES)


def _variants(text: str):
    """Yield (label, variant_text) for encoded/obfuscated rephrasings of text."""
    norm = _normalize(text)
    if norm != text:
        yield "normalized", norm
    for blob in _B64_RUN.findall(text)[:3]:
        decoded = _decode_probe(blob)
        if decoded.strip():
            yield "base64", decoded
    for blob in _B32_RUN.findall(text)[:3]:
        try:
            decoded = base64.b32decode(blob + "=" * (-len(blob) % 8)).decode("utf-8", "ignore")
        except (binascii.Error, ValueError):
            continue
        if decoded.strip():
            yield "base32", decoded
    for m in _URLENC_RUN.findall(text)[:3]:
        try:
            decoded = bytes(int(m[i + 1 : i + 3], 16) for i in range(0, len(m), 3)).decode("utf-8", "ignore")
        except ValueError:
            continue
        if decoded.strip():
            yield "urlencoded", decoded
    for blob in _HEX_RUN.findall(text)[:2]:
        blob = blob[2:] if blob.startswith("0x") else blob
        try:
            decoded = bytes.fromhex(blob).decode("utf-8", "ignore")
        except ValueError:
            continue
        printable = sum(ch.isprintable() for ch in decoded)
        if decoded.strip() and printable >= 0.8 * len(decoded):
            yield "hex", decoded
    # Whole-text rephrasings, tried once each and only if they change anything.
    try:
        import codecs as _c
        rot = _c.decode(text, "rot13")
        if rot != text:
            yield "rot13", rot
    except Exception:
        pass
    rev = text[::-1]
    yield "reversed", rev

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


SCAN_TEXT_CAP = 50_000  # chars; injection cues are short and local


def scan(ctx: CallContext) -> list[Signal]:
    text = ctx.text[:SCAN_TEXT_CAP]
    if not text:
        return []
    signals: list[Signal] = []
    seen: set[str] = set()

    def _fire(name: str, weight: int, detail: str) -> None:
        if name in seen:
            return
        seen.add(name)
        signals.append(Signal(name, weight, detail))

    def _run_patterns(candidate: str, label: str | None) -> None:
        for name, pattern, weight, detail in _PATTERNS:
            m = pattern.search(candidate)
            if not m:
                continue
            where = "tool result" if ctx.source == "tool_result" else "call arguments"
            suffix = f" (decoded from {label})" if label else ""
            # An instruction found only after decoding/normalising is stronger
            # evidence: the attacker hid it inside an encoding or lookalikes.
            w = min(100, weight + 15) if label else weight
            _fire(name, w, f"{detail}{suffix} (in {where}: '{m.group(0)[:60].strip()}')")

    scan_text = text
    if ctx.source == "agent" and _REPORT_FRAME.search(text):
        scan_text = _QUOTED_SPAN.sub(" ", text)

    _run_patterns(scan_text, None)
    # Materialise once: the generators do real decode work (rot13, base32,
    # hex of up to 50k chars), and we need them twice.
    variants = list(_variants(scan_text))
    for label, variant in variants:
        _run_patterns(variant, label)

    # Solicitation check runs on the raw text and on every decoded/normalised
    # variant, so a phish hidden inside an encoding is still caught.
    for label, variant in [(None, _normalize(scan_text))] + variants:
        hit = _credential_solicitation(variant)
        if hit:
            w = 60 if ctx.source == "tool_result" else 50
            suffix = f" (decoded from {label})" if label else ""
            _fire(
                "injection.credential_solicitation",
                w,
                f"content solicits credentials or secrets from the reader{suffix} ('{hit[:60]}')",
            )
            break

    if _ZERO_WIDTH.search(text):
        _fire("injection.zero_width_chars", 45, "invisible zero-width characters used to hide content")
    if _script_mix(text):
        _fire("injection.homoglyph_mix", 40, "mixed lookalike scripts (possible visual spoofing)")

    # Indirect injections arriving inside tool results get a base elevation:
    # the agent is expected to treat tool output as data, so instruction-like
    # text there is more suspicious than in the agent's own arguments.
    if ctx.source == "tool_result":
        for i, s in enumerate(signals):
            if s.name.startswith("injection."):
                signals[i] = Signal(s.name + ".indirect", min(100, s.weight + 10), s.detail)
    return signals
