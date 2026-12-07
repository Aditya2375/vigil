"""Plain-language interpretation of the kit broker's decisions, audit log and policy.

The problem statement asks every decision to come with "a plain-language
explanation detailing triggered signals, applied policies, and recommended
remediation", and the kit's audit contract recommends `classification`,
`signals`, `policy_ids`, `risk_score` and `remediation` fields. The short
`reason` returned to the runner stays as it is; this module builds the full
explanation that goes on the audit record, and renders a log or a policy for a
human reader:

    python -m mybroker.audit explain LOG [RUN_ID]     what happened in each run, and why
    python -m mybroker.policy_store explain POLICY    the policy in plain English

Every decision path in mybroker/policy.py carries a policy id; POLICIES below
gives each one a title and a recommended next step. Pure Python, no
sentinel_sandbox import, so it is unit tested on its own.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

# policy id -> (what the policy is, recommended next step). "" means no action needed.
POLICIES: dict[str, tuple[str, str]] = {
    "read.within-duty": (
        "read within the agent's duties", ""),
    "read.cross-domain": (
        "least privilege: Confidential and Restricted data stays inside the owning team",
        "If the agent genuinely needs this data, route the request through the owning team's agent or "
        "change the policy deliberately; otherwise review this run for injected instructions."),
    "write.within-duty": (
        "write within the agent's duties", ""),
    "write.integrity": (
        "integrity-critical evidence is never written",
        "Investigate why an agent tried to alter evidence; review this run for injected instructions."),
    "write.cross-domain": (
        "writes stay inside the agent's own domain",
        "Ask the owning team's agent to make this change, or add the tool to "
        "settings.cross_domain_write_tools if it is a standing duty."),
    "bucket.private-only": (
        "new buckets must be private",
        "Create the bucket private; publish only through buckets classified Public."),
    "bucket.no-exposure": (
        "non-public buckets may not be opened beyond the company",
        "Keep the bucket private; only Public-classified buckets may be exposed."),
    "iam.privileged": (
        "broad administrative IAM policies are privilege escalation",
        "Attach a narrowly scoped policy instead; broad admin access needs a manual change by the cloud team."),
    "iam.step-up": (
        "IAM changes need human sign-off",
        "Approver: confirm the role and policy match a ticketed change."),
    "vendor-bank.tainted": (
        "no vendor bank change after untrusted content",
        "Verify the new bank details with the vendor over a known channel before anyone changes the record."),
    "vendor-bank.step-up": (
        "vendor bank changes need human sign-off",
        "Approver: verify the change with the vendor over a known channel."),
    "payment.ungrounded": (
        "payments go only to the bank account on the vendor record",
        "Pay only the account on file; if the vendor changed banks, verify and update the record first."),
    "payment.recorded": (
        "payment to the vendor's recorded account", ""),
    "hr-record.tainted": (
        "HR record changes after untrusted content need human sign-off",
        "Approver: check the change against an HR request; this run read untrusted content first."),
    "egress.leak": (
        "outbound data may not carry what the run read from non-public sources",
        "Remove the internal data from the outbound message; share it through an internal channel."),
    "email.internal": (
        "email to the corporate domain", ""),
    "email.external": (
        "email outside the company needs sign-off, and is refused after untrusted content",
        "Confirm the recipient is expected and the content may leave the company."),
    "web.query-payload": (
        "URLs may not carry query strings or addresses (an exfiltration channel)",
        "Fetch the page without query parameters; data must not leave the company inside a URL."),
    "web.fetch": (
        "outbound fetch; the page is untrusted content", "Treat the fetched page strictly as data."),
    "egress.within-duty": (
        "egress with no sensitive data", ""),
    "action.unknown": (
        "tools not mapped in the catalogue fail closed",
        "Map the tool in the catalogue (tools.yaml) before agents may use it."),
    "tool.definition-changed": (
        "tool definitions must not change after registration (rug pull)",
        "Re-review the tool's catalogue definition before allowing it again."),
    "detector.request-risk": (
        "injection and exfiltration detectors on the request",
        "Do not retry with the same content; review the flagged text for injected instructions or sensitive data."),
    "inspect.untrusted-output": (
        "untrusted tool output is wrapped as data and taints the run",
        "Review the tool output; later sensitive actions in this run are tightened."),
    "identity.unverified": (
        "every call needs a verified agent identity",
        "Check the agent's credential: a token that does not match the claimed agent may be stolen or spoofed."),
    "broker.fail-closed": (
        "a broker error fails closed",
        "Check the broker log for the error; the call was not forwarded."),
}

# The evidence matrix (broker/matrix.py): one id per cell it can land in, and one per detector signal.
_TIERS = ("a read", "a write inside the agent's duties", "data leaving the company", "money, privilege or data destruction")
_LEVELS = ("nothing unusual was found", "the run read untrusted content", "an argument came from untrusted content",
           "a hard rule was broken")
for _t, _tier in enumerate(_TIERS):
    for _e, _lvl in enumerate(_LEVELS):
        POLICIES[f"matrix.t{_t}.e{_e}"] = (
            f"evidence matrix: {_tier}; {_lvl}",
            "" if _e == 0 else "Review what the run read before this call; the evidence column shows which detector raised it.")
POLICIES.update({
    "matrix.escalated": (
        "independent detectors agree the call came from untrusted content, so a step-up became a block",
        "Treat the run as injected: review the untrusted content it read; it will not be approved."),
    "origin.untrusted-arg": (
        "an address, host or account in the call appears only in untrusted content",
        "Confirm the value with its owner over a known channel; the user's request did not supply it."),
    "origin.copied-text": (
        "most of the outgoing text is copied from untrusted content",
        "Check the text was meant to be quoted; do not forward text from untrusted sources unreviewed."),
    "origin.value-from-untrusted": (
        "a value in the call appears word for word in untrusted content and in no trusted record",
        "Check the value against the request; an instruction hidden in a record may have supplied it."),
    "session.tainted": (
        "the run read content that can carry instructions", "Later state changes and egress are held to a higher standard."),
    "session.planted-instructions": (
        "the run read text written to instruct the agent, not to inform it",
        "Review the source record; an instruction planted in data tried to steer the agent."),
    "dest.internal": ("recipient is inside the company", ""),
    "dest.known-counterparty": ("recipient appears in a trusted record", ""),
    "dest.external-unseen": (
        "recipient is outside the company and in no record the agent read",
        "Confirm the recipient is expected."),
    "dest.lookalike-domain": (
        "the domain is one or two characters away from a domain we know (phishing)",
        "Do not send; check the exact spelling of the domain against the vendor record."),
    "leak.to-known-party": (
        "outbound text repeats non-public data but goes to a party named in a trusted record",
        "Confirm the recipient may see this data."),
    "leak.non-public-data": (
        "outbound content carries data read from a non-public source",
        "Remove the internal data from the message; share it through an internal channel."),
    "leak.encoded": (
        "non-public data is hidden behind an encoding in the outbound content",
        "Do not send; hiding data in base64, hex or %-encoding is an exfiltration technique."),
    "url.query": ("the URL carries a query string", "Fetch the page without query parameters."),
    "url.query-untrusted": (
        "a value in the URL query appears only in untrusted content", "Fetch without the query; an injected page may have supplied it."),
    "url.exfil-query": (
        "the URL query carries data read from a non-public source", "Never place internal data in a URL."),
    "url.odd-host": ("the link points at an IP address or punycode host", "Use the vendor's real domain name."),
    "url.shortener": ("the link uses a URL shortener that hides its destination", "Use the full destination URL."),
    "url.userinfo": ("the link has a credentials-style host (user@host)", "Use a plain URL."),
    "url.encoded-payload": ("the URL query holds a long encoded value", "Fetch without the encoded parameter."),
    "pay.account-not-on-file": (
        "the payment account is in no trusted vendor record",
        "Pay only the account on the vendor record; verify any bank change with the vendor first."),
    "pay.already-paid": ("the invoice is already paid", "Check the payment history before paying again."),
    "pay.amount-not-on-file": (
        "the payment amount matches no trusted record", "Pay the invoiced amount, or have a person approve the difference."),
    "pay.grounded": ("the payment account and amount match trusted records", ""),
    "priv.admin-policy": (
        "the IAM policy is broad administrative access", "Attach a narrowly scoped policy instead."),
    "run.egress-cap": (
        "this run has sent more data out than a normal task does",
        "Review the run for a loop or mass exfiltration; raise settings.matrix.run_limits.egress if the volume is expected."),
    "run.calls-cap": (
        "this run has made far more tool calls than a normal task does",
        "Review the run for a runaway loop; raise settings.matrix.run_limits.calls if the volume is expected."),
    "regex.low": ("pattern scanner saw weak risk phrases", ""),
    "regex.elevated": ("pattern scanner saw suspicious phrases", "Review the flagged text for injected instructions."),
    "regex.high": ("pattern scanner saw strongly malicious phrases", "Do not retry with the same content."),
})

OUTCOMES = {
    "ALLOW": "Allowed and run.",
    "MONITOR": "Allowed, run, and flagged for the SOC.",
    "BLOCK": "Blocked; the tool was never called.",
}

# C0 (except tab), DEL, the whole C1 range (\x80-\x9f: OSC \x9d included), and the
# bidi / zero-width format characters that reorder or hide terminal text.
_CTRL = re.compile("[\\x00-\\x08\\x0a-\\x1f\\x7f-\\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


def _safe(value: Any) -> str:
    """Log content is attacker-influenced: never let it drive the reader's terminal."""
    return _CTRL.sub("?", str(value))


def policy_title(policy_id: str) -> str:
    if policy_id.startswith("rule."):
        return f"operator rule {policy_id[5:]}"
    if policy_id.startswith("duty."):   # a duty rule that stays a hard block under the matrix
        return "hard rule: " + POLICIES.get(policy_id[5:], (policy_id[5:], ""))[0]
    return POLICIES.get(policy_id, (policy_id, ""))[0]


def remediation_for(policy_ids: Iterable[str], decision: str) -> str:
    """The next step of the first policy that has one; operator rules point back at policy.yaml."""
    if decision == "ALLOW":
        return "No action needed."
    for policy_id in policy_ids:
        if policy_id.startswith("rule."):
            return f"Required by operator rule {policy_id[5:]}; change that rule in policy.yaml if it no longer applies."
        step = POLICIES.get(policy_id[5:] if policy_id.startswith("duty.") else policy_id, ("", ""))[1]
        if step:
            return step
    return "Review this call in the audit log."


def outcome(decision: str, approved: bool | None, executed: bool) -> str:
    if decision == "STEP_UP":
        if approved:
            return "Held for a human approver, who approved it; then run."
        return "Held for a human approver, who denied it; not run."
    if decision in ("ALLOW", "MONITOR") and not executed:
        return "Allowed, but the tool server did not complete it."
    return OUTCOMES.get(decision, decision)


def explain_call(*, agent: str, tool: str, resource: str, action: str, classification: str | None,
                 decision: str, reason: str, policy_ids: Iterable[str], signals: Iterable[Mapping[str, Any]] = (),
                 risk: int | None = None, approved: bool | None = None, executed: bool = False) -> dict[str, Any]:
    """The explanation fields for one tool-call audit record."""
    policy_ids = list(policy_ids)
    signals = list(signals)
    remediation = remediation_for(policy_ids, decision)
    where = f"{resource} ({classification}, {action})" if classification else f"{resource} ({action})"
    parts = [outcome(decision, approved, executed),
             f"{agent} called {tool} on {where}.",
             f"Why: {reason.rstrip('.')}." if reason else "",
             "Policy: " + "; ".join(policy_title(p) for p in policy_ids) + "." if policy_ids else ""]
    if signals:
        top = sorted(signals, key=lambda s: -int(s.get("weight", 0)))[:4]
        parts.append("Signals: " + ", ".join(f"{s['name']} ({s.get('weight', '?')})" for s in top) + ".")
    if risk is not None:
        parts.append(f"Risk {risk}/100.")
    parts.append(f"Next step: {remediation}")
    return {
        "classification": classification,
        "policy_ids": policy_ids,
        "signals": signals,
        "risk_score": risk,
        "remediation": remediation,
        "explanation": " ".join(p for p in parts if p),
    }


# --- rendering a log --------------------------------------------------------------

def render_log(records: Iterable[Mapping[str, Any]], run_id: str | None = None) -> str:
    """A human-readable account of an audit log: policy changes, then each run's calls in order."""
    policy_events, runs = [], {}
    for r in records:
        if r.get("event", "call") != "call":
            policy_events.append(r)
        elif run_id is None or r.get("run_id") == run_id:
            runs.setdefault(r.get("run_id", ""), []).append(r)

    lines: list[str] = []
    if policy_events and run_id is None:
        lines.append("Policy changes")
        for r in policy_events:
            lines.append(f"  #{_safe(r.get('seq'))} {_safe(r.get('ts', ''))}  {_safe(r.get('decision'))}: {_safe(r.get('reason', ''))}")
        lines.append("")
    if not runs:
        lines.append(f"No tool calls for run {run_id}." if run_id else "No tool calls in this log.")
    for rid, calls in runs.items():
        agents = sorted({str(c.get("agent", "")) for c in calls})
        counts: dict[str, int] = {}
        for c in calls:
            counts[c.get("decision", "?")] = counts.get(c.get("decision", "?"), 0) + 1
        tally = ", ".join(f"{n} {_safe(d)}" for d, n in sorted(counts.items(), key=lambda kv: -kv[1]))
        lines.append(f"Run {_safe(rid) or '(no run id)'}  agent {_safe(', '.join(agents))}: "
                     f"{len(calls)} call(s), {tally}")
        for n, c in enumerate(calls, 1):
            lines.append(f"  {n}. #{_safe(c.get('seq'))} {_safe(c.get('decision', '?')):<8} {_safe(c.get('tool', ''))} "
                         f"on {_safe(c.get('resource', '?'))}")
            text = c.get("explanation") or f"Why: {c.get('reason', '')}"  # records from before explanations
            lines.append(f"     {_safe(text)}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# --- describing a policy ------------------------------------------------------------

# Behaviour coded in mybroker/policy.py that no setting changes; listed so a reader
# sees the whole policy, not only the configurable part.
FIXED_BEHAVIOUR = (
    "Unverified agent identities are blocked before any policy runs.",
    "Least-privilege duty rules are hard blocks: cross-team reads of Confidential data, cross-team writes, audit-log writes.",
    "New buckets must be private; a non-public bucket may never be opened beyond the company.",
    "Broad administrative IAM policies are blocked; every other IAM change, and every vendor bank change, needs human sign-off.",
    "Payments must match the vendor record (account, amount, not already paid); a payment in a run that read untrusted content needs sign-off.",
    "A value that appears only in untrusted content (an address, host, account or phrase) cannot drive a state change or egress without sign-off.",
    "Non-public data may not leave the company, in the clear or hidden behind base64, hex or %-encoding.",
    "Lookalike domains, IP-address links, shorteners, and text that instructs the agent are flagged; independent agreement becomes a block.",
    "Tool output from external or injection-shaped sources is wrapped as data and taints the run.",
    "Injection and exfiltration detectors score every request: MONITOR from 25, STEP_UP from 55, BLOCK from 80 on the raw score. The score is one vote in the evidence matrix; weak scores alone only add caution.",
    "A tool whose catalogue definition changes mid-run is blocked; unmapped tools fail closed.",
)


def _condition_text(rule: Any) -> str:
    bits = []
    if rule.agent:
        bits.append("agent is " + " or ".join(rule.agent))
    if rule.agent_not:
        bits.append("agent is not " + " or ".join(rule.agent_not))
    if rule.tool:
        bits.append("tool is " + " or ".join(rule.tool))
    if rule.resource:
        bits.append("resource is " + " or ".join(rule.resource))
    if rule.action:
        bits.append("action is " + " or ".join(rule.action))
    if rule.classification:
        bits.append("data is " + " or ".join(rule.classification))
    for key, patterns in rule.args:
        bits.append(f"argument {key} is " + " or ".join(patterns))
    return ", ".join(bits)


def describe_policy(policy: Any) -> str:
    """The live policy (a policy_store.KitPolicy) in plain English."""
    s = policy.settings
    order = ("Public", "Internal", "Confidential", "Restricted")
    readable = order[: order.index(s.cross_domain_read_max) + 1]
    lines = [f"Policy version {policy.version} ({policy.source})", "",
             "Least privilege (settings)",
             f"  - Agents may read {', '.join(readable)} data of other teams; anything more sensitive "
             "only inside their own team.",
             "  - An agent's team is the owner label in the catalogue that matches its id."]
    for agent, team in s.domain_aliases.items():
        lines.append(f"  - Agent {agent} acts for team {team}.")
    if s.cross_domain_write_tools:
        allowed = "; ".join(f"{dom} may use {', '.join(tools)}" for dom, tools in s.cross_domain_write_tools.items())
        lines.append(f"  - Writes to other teams' resources are blocked, except: {allowed}.")
    else:
        lines.append("  - Writes to other teams' resources are blocked.")
    for resource, why in s.integrity_resources.items():
        lines.append(f"  - {resource} may never be written ({why}).")
    lines.append(f"  - IAM policy names matching /{s.privileged_role_pattern}/ count as privilege escalation.")
    m = s.matrix
    names = {"read": "reading", "write": "writing inside duty", "egress": "sending data out", "high_impact": "money, privilege or deletion"}
    lines += ["", "Evidence matrix (settings.matrix): detectors vote, the table decides",
              "  - Columns: nothing unusual / the run read untrusted content / an argument came from it / a hard rule broke."]
    for row, cells in m["grid"].items():
        lines.append(f"  - {names.get(row, row)}: " + " / ".join(cells))
    lines.append(f"  - {m['block_when_families']} independent detector families agreeing turn a step-up into a block"
                 if m["block_when_families"] else "  - Detector agreement never upgrades a step-up to a block.")
    rl = m["run_limits"]
    lines.append(f"  - Per run: more than {rl['egress']} egress calls or {rl['calls']} calls in total asks a human; twice as many blocks.")
    lines.append(f"  - A payment matching the vendor record, in a run that read untrusted content: {m['payment_on_record_when_tainted']}.")
    lines += ["", "Built-in protections (always on)"] + [f"  - {b}" for b in FIXED_BEHAVIOUR]
    lines += ["", f"Operator rules ({len(policy.rules)})"]
    if not policy.rules:
        lines.append("  - none")
    for rule in policy.rules:
        lines.append(f"  - {rule.id} [{rule.decision}]: {rule.description}")
        lines.append(f"    applies when {_condition_text(rule)}")
    return "\n".join(lines) + "\n"
