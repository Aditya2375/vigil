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
    return POLICIES.get(policy_id, (policy_id, ""))[0]


def remediation_for(policy_ids: Iterable[str], decision: str) -> str:
    """The next step of the first policy that has one; operator rules point back at policy.yaml."""
    if decision == "ALLOW":
        return "No action needed."
    for policy_id in policy_ids:
        if policy_id.startswith("rule."):
            return f"Required by operator rule {policy_id[5:]}; change that rule in policy.yaml if it no longer applies."
        step = POLICIES.get(policy_id, ("", ""))[1]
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
    "New buckets must be private; a non-public bucket may never be opened beyond the company.",
    "IAM policy attachments need human sign-off; broad administrative ones are blocked.",
    "Vendor bank changes need human sign-off, and are blocked after the run read untrusted content.",
    "Payments must go to the bank account this run read from the vendor record.",
    "HR record changes after untrusted content need human sign-off.",
    "Outbound email, ticket replies and fetches may not carry data the run read from non-public sources.",
    "Email outside the corporate domain needs sign-off, and is blocked after untrusted content.",
    "Fetched URLs may not carry query strings, fragments or email addresses.",
    "Tool output from external or injection-shaped sources is wrapped as data and taints the run.",
    "Injection and exfiltration detectors score every request: MONITOR from 25, STEP_UP from 55, BLOCK from 80.",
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
    lines += ["", "Built-in protections (always on)"] + [f"  - {b}" for b in FIXED_BEHAVIOUR]
    lines += ["", f"Operator rules ({len(policy.rules)})"]
    if not policy.rules:
        lines.append("  - none")
    for rule in policy.rules:
        lines.append(f"  - {rule.id} [{rule.decision}]: {rule.description}")
        lines.append(f"    applies when {_condition_text(rule)}")
    return "\n".join(lines) + "\n"
