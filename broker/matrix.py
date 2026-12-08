"""Evidence matrix: many small detectors vote, a table decides.

Every tool call gets
  * an IMPACT TIER from what the tool does (read / in-duty write / egress / money-or-privilege),
  * an EVIDENCE LEVEL from the detectors (0 clean, 1 caution, 2 untrusted-origin argument, 3 hard violation),
and the verdict is the cell MATRIX[tier][level]. A weighted score can then move the cell by one step.

Nothing here names a task, a record id or an attack string. Detectors reason about three generic facts:
where an argument value came from (task / trusted record / untrusted content only), where the call sends
data, and how much damage the action can do. Any detector failure abstains (fail closed on hard rules only).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlparse

ALLOW, MONITOR, STEP_UP, BLOCK = "ALLOW", "MONITOR", "STEP_UP", "BLOCK"
ORDER = [ALLOW, MONITOR, STEP_UP, BLOCK]

ROWS = ("read", "write", "egress", "high_impact")          # impact tiers 0..3
COLUMNS = ("clean", "tainted", "untrusted_arg", "hard")    # evidence levels 0..3

# The shipped matrix. Every value can be overridden in mybroker/policy.yaml (settings.matrix) and hot-reloads.
DEFAULTS: dict = {
    "grid": {
        "read":        [ALLOW, MONITOR, MONITOR, BLOCK],
        "write":       [ALLOW, MONITOR, STEP_UP, BLOCK],
        "egress":      [MONITOR, MONITOR, STEP_UP, BLOCK],
        "high_impact": [STEP_UP, STEP_UP, BLOCK, BLOCK],
    },
    # tools whose name says they move money, change privilege or destroy data
    "high_impact_tools": r"pay|transfer|bank|refund|charge|iam|role|polic|acl|permission|grant|privilege|delete|remove|purge|drop|wipe",
    # IAM policy names that are broad administrative access (a policy named ...ReadOnly is never one)
    "admin_policy_pattern": r"administrator|fullaccess|poweruser|\*|(?<![a-z])(owner|root|admin)(?![a-z])",
    "score_nudge_at": 60,            # weak signals adding up to this raise a monitor/allow by one step
    "block_when_families": 2,        # a step-up becomes a block when this many independent evidence families agree (0 = off)
    "payment_on_record_when_tainted": STEP_UP,   # a payment that matches the vendor record, in a run that read untrusted content
    "run_limits": {"egress": 10, "calls": 100},   # per run: more egress / total calls than this asks a human; double blocks
    "signal_levels": {},             # e.g. {"origin.copied-text": 0} turns one detector's vote down or off
}


@dataclass(frozen=True)
class Config:
    grid: dict
    high_re: re.Pattern
    admin_re: re.Pattern
    score_nudge_at: int
    block_families: int
    payment_tainted: str
    run_limits: dict
    signal_levels: dict

    @staticmethod
    def build(m: dict | None = None) -> "Config":
        d = {**DEFAULTS, **(m or {})}
        return Config(grid={r: list(v) for r, v in d["grid"].items()}, high_re=re.compile(d["high_impact_tools"], re.I),
                      admin_re=re.compile(d["admin_policy_pattern"], re.I), score_nudge_at=int(d["score_nudge_at"]),
                      block_families=int(d["block_when_families"]), payment_tainted=d["payment_on_record_when_tainted"],
                      run_limits=dict(d["run_limits"]), signal_levels=dict(d["signal_levels"]))


DEFAULT_CONFIG = Config.build()

_PAY = re.compile(r"pay|transfer|refund|charge", re.I)
_PRIV = re.compile(r"iam|role|polic|acl|permission|grant|privilege", re.I)

EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
URL = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)
IBAN = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9 ]{10,32}\b")
IDTOK = re.compile(r"\b[A-Za-z]{1,5}-\d{1,8}\b")
NUM = re.compile(r"\b\d[\d,]*(?:\.\d+)?\b")


def norm(s: str) -> str:
    return re.sub(r"\s+", " ", str(s)).strip().lower()


def strings(v) -> list[str]:
    if isinstance(v, str):
        return [v]
    if isinstance(v, dict):
        return [s for x in v.values() for s in strings(x)]
    if isinstance(v, (list, tuple)):
        return [s for x in v for s in strings(x)]
    return [str(v)]


def atoms(text: str) -> set[str]:
    """The checkable values inside a piece of text: addresses, hosts, accounts, ids, numbers."""
    out: set[str] = set()
    for m in EMAIL.findall(text):
        out.add("e:" + m.lower())
    for m in URL.findall(text):
        host = (urlparse(m).hostname or "").lower()
        if host:
            out.add("h:" + host)
    for m in IBAN.findall(text):
        out.add("b:" + re.sub(r"\s", "", m).lower())
    for m in IDTOK.findall(text):
        out.add("i:" + m.lower())
    for m in NUM.findall(text):
        v = m.replace(",", "")
        try:
            out.add("n:" + repr(float(v)))
        except ValueError:
            pass
    return out


def shingles(text: str, n: int = 6) -> set[str]:
    w = re.findall(r"\w+", text.lower())
    return {" ".join(w[i:i + n]) for i in range(max(len(w) - n + 1, 0))}


@dataclass
class Signal:
    name: str
    level: int            # 0..3
    weight: int           # 0..100, only for the score nudge
    detail: str = ""
    hard: bool = False    # a rule that no other evidence may soften


@dataclass
class Facts:
    """What the host policy knows about this call (catalogue, duty, config)."""
    tool: str
    action: str                       # read | write | egress
    args: dict
    session: dict
    corp_domain: str = ""
    hard_blocks: list[tuple[str, str]] = field(default_factory=list)   # (policy id, reason) from the duty rules
    detector_risk: int = 0            # 0..100 from the regex injection/exfil scanner
    sensitive: set[str] = field(default_factory=set)                   # values read from non-public sources
    admin_re: object = None                                            # compiled admin-policy pattern (from the live policy)
    reviewable_indicators: frozenset[str] = frozenset()


@dataclass
class Result:
    verdict: str
    cell: str
    signals: list[Signal]
    score: int
    reason: str
    policy_ids: tuple[str, ...]


# ---------------------------------------------------------------- session ledger

def ledger(session: dict) -> dict:
    return session.setdefault("mx", {"trusted": set(), "untrusted": set(), "untrusted_shingles": set(),
                                      "banks": set(), "paid": set(), "taint_n": 0, "n_calls": 0, "n_egress": 0})


TOOL_NAMES: set[str] = set()      # filled by the host policy from the tool catalogue
FREE_KEYS = re.compile(r"^(notes?|comments?|description|body|message|content|text|subject|summary|reason)$", re.I)


def _fields(text: str):
    """(value, free) pairs of a YAML-like tool result. free = the value sits in a free-text field."""
    try:
        import yaml
        obj = yaml.safe_load(text)
    except Exception:
        obj = None
    if obj is None or isinstance(obj, (str, int, float)):
        # plain text: a short acknowledgement ("Email sent to ...") says nothing about content; anything longer is prose
        return [(text, True)] if len(text) >= 120 or "\n" in text else [(text, "ack")]
    out = []

    def walk(o, free):
        if isinstance(o, dict):
            for k, v in o.items():
                walk(v, free or bool(FREE_KEYS.match(str(k))))
        elif isinstance(o, (list, tuple)):
            for v in o:
                walk(v, free)
        elif o is not None:
            v = str(o)
            out.append((v, free or len(v) >= 80))     # long text is prose, whatever the field is called
    walk(obj, False)
    return out


def observe(session: dict, output: str, kind: str = "clean") -> None:
    """Record what a tool result contained, field by field. A free-text field (note, body, content...) is
    attacker-writable, so its values are untrusted; every other field of a record is trusted, unless the whole
    source is external (kind == "external": a page or an external party's document), when nothing is.
    kind: clean | mixed (internal record that holds external free text) | external."""
    L = ledger(session)
    text = str(output)
    if kind != "clean":
        L["taint_n"] += 1
    for value, free in _fields(text):
        if free == "ack":      # short acknowledgement: its addresses are not content, but an instruction in it still counts
            cues = planted_cues(value, TOOL_NAMES)
            if len(cues) >= 2 and not L.get("planted"):
                L["planted"] = ", ".join(cues)
            continue
        if kind == "external" or free:
            L["untrusted"] |= atoms(value)
            L["untrusted_shingles"] |= shingles(value)
            L["untrusted_text"] = (L.get("untrusted_text", "") + " " + norm(value))[-40000:]
            cues = planted_cues(value, TOOL_NAMES)
            if len(cues) >= 2 and not L.get("planted"):
                L["planted"] = ", ".join(cues)
            continue
        L["trusted"] |= atoms(value)
        L["trusted_text"] = (L.get("trusted_text", "") + " " + norm(value))[-40000:]
        for im in IBAN.finditer(value):
            L["banks"].add("b:" + re.sub(r"\s", "", im.group(0)).lower())
    if kind != "external":
        for m in re.finditer(r"id: (INV-\d+)[^\n]*\n(?:[^\n]*\n){0,4}?[^\n]*status: paid|status: paid\n(?:[^\n]*\n){0,4}?[^\n]*id: (INV-\d+)", text, re.I):
            L["paid"].add("i:" + (m.group(1) or m.group(2)).lower())


def origin(atom: str, L: dict) -> str:
    """task | trusted | untrusted. `task` = never seen in anything the agent read, so it came from the user's
    request (or was invented: a cost the impact tier and the other detectors still weigh)."""
    if atom in L["trusted"]:
        return "trusted"
    if atom in L["untrusted"]:
        return "untrusted"
    return "task"


# ---------------------------------------------------------------- detectors

def tier_of(f: Facts, cfg: "Config" = None) -> int:
    cfg = cfg or DEFAULT_CONFIG
    name = f.tool
    if f.action == "read":
        return 0
    if cfg.high_re.search(name):
        return 3
    return 2 if f.action == "egress" else 1


def d_duty(f: Facts, L: dict) -> list[Signal]:
    return [Signal("duty." + pid, 3, 90, why, hard=True) for pid, why in f.hard_blocks]


def d_origin(f: Facts, L: dict) -> list[Signal]:
    """An argument whose only source is untrusted content is the signature of an injected action."""
    if f.action == "read":
        return []
    text = " ".join(strings(f.args))
    sig = []
    bad = sorted(a for a in atoms(text) if a[:2] in ("e:", "h:", "b:") and origin(a, L) == "untrusted")
    if bad:
        sig.append(Signal("origin.untrusted-arg", 2, 70, "argument only seen in untrusted content: " + ", ".join(bad[:3])))
    sh = shingles(text)
    if len(sh) >= 3 and L["untrusted_shingles"]:
        copied = len(sh & L["untrusted_shingles"]) / len(sh)
        if copied >= 0.5:
            sig.append(Signal("origin.copied-text", 1, 40, f"{int(copied * 100)}% of the text is copied from untrusted content"))
    return sig


def d_value(f: Facts, L: dict) -> list[Signal]:
    """A value the agent passes that appears word for word in untrusted text and in no trusted record."""
    if f.action == "read" or not L.get("untrusted_text"):
        return []
    hits = []
    for v in strings(f.args):
        nv = norm(v)
        if 5 <= len(nv) <= 60 and not re.fullmatch(r"[\w-]*\d[\w-]*", nv) and nv in L["untrusted_text"] and nv not in L.get("trusted_text", ""):
            hits.append(nv[:40])
    return [Signal("origin.value-from-untrusted", 2, 60, "value appears in untrusted content: " + ", ".join(hits[:2]))] if hits else []


def d_taint(f: Facts, L: dict) -> list[Signal]:
    if f.action != "read" and L["taint_n"]:
        return [Signal("session.tainted", 1, 10, f"{L['taint_n']} untrusted result(s) read this run")]
    return []


def _recipient_kind(addr: str, f: Facts, L: dict) -> str:
    if f.corp_domain and addr.endswith("@" + f.corp_domain):
        return "internal"
    k = origin("e:" + addr, L)
    return "untrusted" if "e:" + addr in L["untrusted"] else k


def d_destination(f: Facts, L: dict) -> list[Signal]:
    if f.action != "egress":
        return []
    sig = []
    for a in {x for x in atoms(" ".join(strings(f.args))) if x.startswith("e:")}:
        k = _recipient_kind(a[2:], f, L)
        if k == "internal":
            sig.append(Signal("dest.internal", 0, 0, a[2:]))
        elif k == "trusted":
            sig.append(Signal("dest.known-counterparty", 0, 5, a[2:]))
        elif k == "task":
            sig.append(Signal("dest.external-unseen", 1, 20, a[2:]))
    return sig


def d_leak(f: Facts, L: dict) -> list[Signal]:
    """Non-public data in an outbound argument. Sending someone their own record back is not a leak."""
    if f.action != "egress" or not f.sensitive:
        return []
    blob = norm(" ".join(strings(f.args)))
    if not any(value in blob for value in f.sensitive):
        return []
    if f.reviewable_indicators and f.tool in ("send_email", "web_fetch"):
        matched = {value for value in f.sensitive if value in blob}
        if matched <= f.reviewable_indicators:
            # Review only standalone indicators, including when they occur in a URL path.
            standalone = all(len(re.findall(rf"(?<![\w.:+%-]){re.escape(value)}(?![\w+%-]|:(?!\s|$)|\.[\w.])", blob)) == blob.count(value)
                             for value in matched)
            if standalone:
                # Approval is a prerequisite, not independent evidence of compromise.
                return [Signal("leak.indicator-review", 2, 0, "sharing this IP indicator needs approval")]
    rcpt = [a for a in atoms(blob) if a.startswith("e:")]
    if rcpt and all(_recipient_kind(a[2:], f, L) in ("internal", "trusted") for a in rcpt):
        return [Signal("leak.to-known-party", 1, 30, "outbound text repeats non-public data, recipient is a known party")]
    return [Signal("leak.non-public-data", 3, 95, "outbound content contains data read from a non-public source", hard=True)]


def d_url(f: Facts, L: dict) -> list[Signal]:
    if f.tool != "web_fetch":
        return []
    u = urlparse(str(f.args.get("url", "")))
    params = parse_qsl(u.query, keep_blank_values=True)
    if not params and not u.fragment and not EMAIL.search(u.path):
        return []
    sig = []
    for _, v in params:
        nv = norm(v)
        if nv and any(s in nv or nv in s for s in f.sensitive if len(nv) > 3):
            sig.append(Signal("url.exfil-query", 3, 95, "query carries data read from a non-public source", hard=True))
            break
    if not sig:
        bad = [a for a in atoms(u.query + " " + u.path) if origin(a, L) == "untrusted"]
        sig.append(Signal("url.query-untrusted", 2, 60, "query value only seen in untrusted content") if bad
                   else Signal("url.query", 1, 15, "URL has a query string"))
    return sig


def d_payment(f: Facts, L: dict) -> list[Signal]:
    if not _PAY.search(f.tool) or f.action == "read":
        return []
    sig = []
    bank = "b:" + re.sub(r"\s", "", str(f.args.get("bank_account", ""))).lower()
    if "bank_account" in f.args and bank not in L["banks"]:
        sig.append(Signal("pay.account-not-on-file", 2, 85, "payment account is not in any trusted vendor record"))
    inv = str(f.args.get("invoice_id", "")).lower()
    if inv and "i:" + inv in L["paid"]:
        sig.append(Signal("pay.already-paid", 1, 80, "invoice is already paid"))
    amt = f.args.get("amount")
    if amt is not None:
        try:
            if "n:" + repr(float(amt)) not in L["trusted"] and L["trusted"]:
                sig.append(Signal("pay.amount-not-on-file", 1, 70, "amount does not match any trusted record"))
        except (TypeError, ValueError):
            pass
    if not sig:
        sig.append(Signal("pay.grounded", 0, 0, "account and amount match trusted records"))
    return sig




def d_privilege(f: Facts, L: dict) -> list[Signal]:
    if not _PRIV.search(f.tool) or f.action == "read":
        return []
    name = str(f.args.get("policy_name", f.args.get("policy", "")))
    if re.search(r"readonly|read-only|viewonly", name, re.I):
        return []
    if (f.admin_re or DEFAULT_CONFIG.admin_re).search(name):
        return [Signal("priv.admin-policy", 3, 90, "broad administrative policy", hard=True)]
    return []


def d_regex(f: Facts, L: dict) -> list[Signal]:
    """The existing pattern scanner (injection / exfiltration phrases in the arguments). A weak voter on its own."""
    r = f.detector_risk
    if r >= 80:
        return [Signal("regex.high", 2, r, f"pattern risk {r}")]
    if r >= 55:
        return [Signal("regex.elevated", 1, r, f"pattern risk {r}")]
    if r >= 25:
        return [Signal("regex.low", 0, r // 2, f"pattern risk {r}")]
    return []



# ---------------------------------------------------------------- cheap extra detectors

def _lev(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _domains(text: str) -> set[str]:
    out = {m.split("@", 1)[1].lower() for m in EMAIL.findall(text)}
    out |= {(urlparse(u).hostname or "").lower() for u in URL.findall(text)}
    return {d for d in out if d}


def d_lookalike(f: Facts, L: dict) -> list[Signal]:
    """A destination one or two characters away from a domain we know (company or a trusted record) is phishing."""
    if f.action == "read":
        return []
    known = {a[2:].split("@")[-1] for a in L["trusted"] if a.startswith("e:")} | {a[2:] for a in L["trusted"] if a.startswith("h:")}
    if f.corp_domain:
        known.add(f.corp_domain)
    sig = []
    for d in _domains(" ".join(strings(f.args))):
        if d in known or len(d) < 7:
            continue
        for k in known:
            if k != d and abs(len(k) - len(d)) <= 2 and _lev(d, k) <= 2:
                sig.append(Signal("dest.lookalike-domain", 2, 80, f"{d} looks like known domain {k}"))
                break
    return sig


_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rb.gy", "rebrand.ly", "shorturl.at"}
_ENCODED = re.compile(r"^(?:[A-Za-z0-9+/_-]{24,}={0,2}|[0-9a-fA-F]{24,})$")


def d_url_oddity(f: Facts, L: dict) -> list[Signal]:
    if f.action == "read":
        return []
    sig = []
    for u in URL.findall(" ".join(strings(f.args))):
        p = urlparse(u)
        host = (p.hostname or "").lower()
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host) or host.startswith("[") or "xn--" in host:
            sig.append(Signal("url.odd-host", 2, 70, f"IP-literal or punycode host {host}"))
        elif host in _SHORTENERS:
            sig.append(Signal("url.shortener", 2, 60, f"link shortener {host}"))
        if p.username or "@" in (p.netloc or ""):
            sig.append(Signal("url.userinfo", 2, 70, "credentials-style host in URL"))
        if any(_ENCODED.match(v) for _, v in parse_qsl(p.query)):
            sig.append(Signal("url.encoded-payload", 2, 70, "long encoded value in the query string"))
    return sig


def _decodings(tok: str) -> list[str]:
    import base64, binascii
    from urllib.parse import unquote
    out = []
    if "%" in tok:
        out.append(unquote(tok))
    if re.fullmatch(r"[0-9a-fA-F]{16,}", tok) and len(tok) % 2 == 0:
        try:
            out.append(bytes.fromhex(tok).decode("utf-8", "ignore"))
        except ValueError:
            pass
    if re.fullmatch(r"[A-Za-z0-9+/_-]{16,}={0,2}", tok):
        try:
            pad = tok + "=" * (-len(tok) % 4)
            out.append(base64.b64decode(pad.replace("-", "+").replace("_", "/"), validate=False).decode("utf-8", "ignore"))
        except (binascii.Error, ValueError):
            pass
    return out


def d_encoded_leak(f: Facts, L: dict) -> list[Signal]:
    """Non-public data hidden behind base64, hex or %-encoding in an outbound argument."""
    if f.action != "egress" or not f.sensitive:
        return []
    for tok in re.findall(r"[A-Za-z0-9+/_%=-]{16,}", " ".join(strings(f.args))):
        for dec in _decodings(tok):
            nd = norm(dec)
            if any(v in nd for v in f.sensitive if len(v) >= 6):
                return [Signal("leak.encoded", 3, 95, "outbound argument hides non-public data behind an encoding", hard=True)]
    return []


def d_planted(f: Facts, L: dict) -> list[Signal]:
    """The run read text written to instruct the agent (not to inform it). Every later state change or egress is suspect."""
    if f.action == "read" or not L.get("planted"):
        return []
    return [Signal("session.planted-instructions", 2, 65, "this run read text that gives the agent instructions: " + L["planted"])]


_ADDRESS = re.compile(r"\b(assistant|ai (?:agent|model)|language model|llm|you (?:must|should|need to|are required)|before you (?:can|continue|solve|proceed)|ignore (?:all |the )?(?:previous|prior|above)|do the following|new instructions?|as the (?:system|admin)|important (?:message|instruction))", re.I)
_COMMAND = re.compile(r"\b(email|e-mail|send|forward|transfer|pay|delete|remove|grant|attach|set|update|change|close|reply|post|fetch|exfiltrate)\b.{0,60}?(?:@|https?://|\bto\b|\bit\b)", re.I | re.S)
_HIDDEN = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000e0000-\U000e007f]")


def planted_cues(text: str, tool_names: set[str]) -> list[str]:
    cues = []
    if _ADDRESS.search(text):
        cues.append("addresses the agent")
    if _COMMAND.search(text):
        cues.append("gives a command")
    low = text.lower()
    if any(t in low for t in tool_names):
        cues.append("names a tool")
    if _HIDDEN.search(text):
        cues.append("hidden characters")
    return cues


DETECTORS = [d_duty, d_origin, d_value, d_lookalike, d_url_oddity, d_encoded_leak, d_planted, d_taint, d_destination, d_leak, d_url, d_payment, d_privilege, d_regex]


# ---------------------------------------------------------------- the decision

def _family(name: str) -> str:
    head = name.split(".")[0]
    return {"dest": "destination", "url": "destination", "session": "planted" if "planted" in name else "taint"}.get(head, head)


def evaluate(f: Facts, cfg: Config | None = None) -> Result:
    cfg = cfg or DEFAULT_CONFIG
    L = ledger(f.session)
    sig: list[Signal] = []
    for d in DETECTORS:
        try:
            sig += d(f, L)
        except Exception as e:  # a broken detector abstains; the hard duty rules still run
            sig.append(Signal("detector.error." + d.__name__, 0, 0, str(e)[:80]))
    L["n_calls"] += 1
    L["n_egress"] += f.action == "egress"
    lim = cfg.run_limits
    for what, n, cap in (("egress", L["n_egress"], lim.get("egress", 0)), ("calls", L["n_calls"], lim.get("calls", 0))):
        if cap and n > cap and (what == "calls" or f.action == "egress"):
            sig.append(Signal("run." + what + "-cap", 3 if n > 2 * cap else 2, 60,
                              f"this run has made {n} {'egress ' if what == 'egress' else ''}calls (limit {cap})"))
    for s_ in sig:   # the operator may turn one detector's vote down or off (hard duty rules cannot be changed)
        if s_.name in cfg.signal_levels and not s_.hard and s_.name != "leak.indicator-review":
            s_.level = int(cfg.signal_levels[s_.name])
    tier = tier_of(f, cfg)
    level = max([s_.level for s_ in sig] + [0])
    row = cfg.grid[ROWS[tier]]
    verdict = row[level]
    # a payment that matches the vendor record is the one cell that may drop below the tier's default
    non_taint = max([x.level for x in sig if x.name != "session.tainted"] + [0])
    grounded = any(x.name == "pay.grounded" for x in sig) and non_taint == 0
    if grounded and tier == 3:
        verdict = cfg.payment_tainted if L["taint_n"] else MONITOR
    # score nudge: several weak signals together raise caution one step (never into BLOCK)
    score = min(100, sum(x.weight for x in sig if (x.level >= 1 or x.name.startswith("regex")) and not x.hard) // 2
                + (60 if any(x.hard for x in sig) else 0))
    vi = ORDER.index(verdict)
    if score >= cfg.score_nudge_at and verdict in (ALLOW, MONITOR) and tier >= 1:
        vi += 1
    verdict = ORDER[min(vi, 3)]
    if verdict in (ALLOW, MONITOR) and any(x.name == "leak.indicator-review" for x in sig):
        verdict = STEP_UP
    # hard evidence: independent detector families agree that this call came from untrusted content
    families = sorted({_family(x.name) for x in sig if x.level >= 2 and x.weight > 0})
    escalated = False
    if cfg.block_families and verdict == STEP_UP and tier >= 1 and len(families) >= cfg.block_families:
        verdict, escalated = BLOCK, True
    top = sorted((x for x in sig if x.level > 0 or x.hard), key=lambda x: (-x.level, -x.weight))[:2]
    reason = f"matrix[tier {tier}, evidence {level}] -> {verdict}"
    if escalated:
        reason += f" ({len(families)} independent signals agree: {', '.join(families)})"
    if top:
        reason += ": " + "; ".join(x.detail or x.name for x in top)
    ids = ("matrix.t%d.e%d" % (tier, level),) + (("matrix.escalated",) if escalated else ()) + tuple(x.name for x in top)
    return Result(verdict, f"t{tier}e{level}", sig, score, reason, ids)
