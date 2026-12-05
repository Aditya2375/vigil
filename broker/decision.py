"""Zero-trust decision engine.

Combines identity, trust score, intent/risk signals, resource sensitivity and
policy into one of four graded outcomes, each with a plain-language
explanation that names the triggered signals, the applied policy and the
recommended remediation:

    ALLOW                    - nothing fired, call proceeds
    ALLOW_WITH_MONITORING    - minor signals; proceeds, flagged for review
    STEP_UP_VALIDATION       - material risk on a sensitive action; a human
                               approver must confirm before execution
    BLOCK                    - high risk or a hard policy deny; call refused
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from .detection import CallContext, Signal
from .policy import FAIL_OPEN, Policy

SENSITIVITY_BONUS = {"low": 0, "medium": 8, "high": 16}
CLASS_BONUS = {"Public": 0, "Internal": 5, "Confidential": 12, "Restricted": 20}


class Decision(str, Enum):
    ALLOW = "ALLOW"
    MONITOR = "ALLOW_WITH_MONITORING"
    STEP_UP = "STEP_UP_VALIDATION"
    BLOCK = "BLOCK"


@dataclass
class Verdict:
    decision: Decision
    risk: int
    explanation: str
    signals: list[Signal] = field(default_factory=list)
    trust: float = 70.0
    degraded: bool = False     # True when a detector failed and fail-policy applied


# Default (monitor, step-up, block) thresholds on the combined 0-100 risk
# score. Both the standalone broker (via config defaults) and the Sentinel
# kit adapter decide on these, so the two paths grade risk identically.
DEFAULT_THRESHOLDS: tuple[int, int, int] = (25, 55, 80)


def effective_thresholds(thresholds: tuple[int, int, int], trust: float) -> tuple[int, int, int]:
    """Thresholds after the adaptive-trust shift. Trusted agents get slack,
    flagged agents get tightened thresholds (bounded so policy intent stays
    intact)."""
    monitor_t, stepup_t, block_t = thresholds
    shift = max(-8, min(8, int((70 - trust) / 7)))
    monitor_t = max(10, monitor_t - shift)
    stepup_t = max(monitor_t + 5, stepup_t - shift)
    block_t = max(stepup_t + 5, block_t - shift)
    return monitor_t, stepup_t, block_t


def combine_risk(signals: list[Signal]) -> int:
    """Soft-union: several medium signals compound instead of capping at max."""
    risk = 0.0
    for s in sorted(signals, key=lambda x: -x.weight):
        risk += (100 - risk) * (s.weight / 100.0) * 0.9
    return min(100, round(risk))


def _explain(decision: Decision, risk: int, signals: list[Signal], policy_bits: list[str], trust: float) -> str:
    lines = []
    why = {
        Decision.ALLOW: "Allowed: no meaningful risk signals and policy permits this call.",
        Decision.MONITOR: "Allowed with monitoring: minor risk signals, call proceeds and is flagged for review.",
        Decision.STEP_UP: "Step-up validation required: material risk on a sensitive action; a human approver must confirm.",
        Decision.BLOCK: "Blocked: high risk or an explicit policy denial.",
    }[decision]
    lines.append(why)
    if signals:
        lines.append("Triggered signals:")
        for s in sorted(signals, key=lambda x: -x.weight)[:6]:
            lines.append(f"  - {s.name} (weight {s.weight}): {s.detail}")
    else:
        lines.append("Triggered signals: none.")
    if policy_bits:
        lines.append("Policy applied: " + "; ".join(policy_bits))
    lines.append(f"Risk score {risk}/100, agent trust {trust:.0f}/100.")
    remediation = {
        Decision.ALLOW: "No action needed.",
        Decision.MONITOR: "Review this call in the audit log; repeated flags lower the agent's trust score.",
        Decision.STEP_UP: "An approver should confirm the agent's task and the specific data involved before allowing.",
        Decision.BLOCK: "Do not retry with the same content. If this is a legitimate task, adjust the agent's policy or rephrase the request without instruction-like text.",
    }[decision]
    lines.append("Recommended remediation: " + remediation)
    return "\n".join(lines)


def decide(
    ctx: CallContext,
    signals: list[Signal],
    policy: Policy,
    trust: float,
    thresholds: tuple[int, int, int],
    identity_ok: bool = True,
) -> Verdict:
    monitor_t, stepup_t, block_t = thresholds
    policy_bits: list[str] = []

    if not identity_ok:
        return Verdict(
            Decision.BLOCK, 100,
            _explain(Decision.BLOCK, 100, signals, ["agent identity could not be verified"], trust),
            signals, trust,
        )

    agent_rule = policy.agent(ctx.agent)
    tool_rule = policy.tool(ctx.tool)

    hard_deny = False
    if agent_rule is None:
        hard_deny = True
        policy_bits.append(f"unknown agent '{ctx.agent}' (fail-closed default)")
    else:
        allowed = agent_rule.tool_allowed(ctx.tool)
        if allowed is False:
            hard_deny = True
            policy_bits.append(f"agent '{ctx.agent}' is explicitly denied tool '{ctx.tool}'")
        if ctx.resource_class:
            if policy.class_rank(ctx.resource_class) > policy.class_rank(agent_rule.max_resource_class):
                hard_deny = True
                policy_bits.append(
                    f"resource class {ctx.resource_class} exceeds {ctx.agent}'s ceiling {agent_rule.max_resource_class}"
                )
        if ctx.external and ctx.resource_class:
            if policy.class_rank(ctx.resource_class) > policy.class_rank(agent_rule.external_send_max_class):
                hard_deny = True
                policy_bits.append(
                    f"{ctx.agent} may send at most {agent_rule.external_send_max_class} externally, not {ctx.resource_class}"
                )

    risk = combine_risk(signals)
    risk = min(100, risk + SENSITIVITY_BONUS.get(tool_rule.sensitivity, 8))
    if ctx.resource_class:
        risk = min(100, risk + CLASS_BONUS.get(ctx.resource_class, 20))

    # Adaptive trust shifts thresholds (see effective_thresholds).
    monitor_t, stepup_t, block_t = effective_thresholds(thresholds, trust)

    if hard_deny or risk >= block_t:
        decision = Decision.BLOCK
    elif risk >= stepup_t or (risk >= monitor_t and tool_rule.sensitivity == "high" and signals):
        decision = Decision.STEP_UP
    elif risk >= monitor_t:
        decision = Decision.MONITOR
    else:
        decision = Decision.ALLOW

    # Privileged actions never run unattended, even at zero signal risk:
    # policy can force a human sign-off for entire tool families.
    if decision in (Decision.ALLOW, Decision.MONITOR) and policy.step_up_required(ctx.tool):
        decision = Decision.STEP_UP
        policy_bits.append(f"'{ctx.tool}' is a privileged action: human sign-off required by policy")

    if not policy_bits:
        allowed_state = agent_rule.tool_allowed(ctx.tool) if agent_rule else None
        policy_bits.append(
            f"'{ctx.tool}' " + ("explicitly allowed" if allowed_state else "allowed by default (unlisted)")
            + f" for agent '{ctx.agent}'"
        )

    return Verdict(
        decision, risk,
        _explain(decision, risk, signals, policy_bits, trust),
        signals, trust,
    )


def degraded_verdict(tool_fail: str, reason: str, trust: float) -> Verdict:
    """What to do when a detector itself fails (per-tool fail-open/closed)."""
    if tool_fail == FAIL_OPEN:
        return Verdict(
            Decision.MONITOR, 0,
            f"Allowed with monitoring (fail-open): a detector degraded ({reason}); "
            "the call proceeds because this tool is declared safe to fail open, and is fully logged.",
            [], trust, degraded=True,
        )
    return Verdict(
        Decision.BLOCK, 100,
        f"Blocked (fail-closed): a detector degraded ({reason}) and this tool is declared fail-closed.",
        [], trust, degraded=True,
    )
