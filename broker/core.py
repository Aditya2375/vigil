"""The broker pipeline: identity -> detection -> decision -> audit -> trust.

evaluate() is transport-agnostic: the sandbox adapter (main.py) hands it a
normalized call dict and gets back a verdict dict. All enforcement logic lives
here so the wire contract can change without touching enforcement.
"""

from __future__ import annotations

import concurrent.futures
import threading
import time
from collections import defaultdict, deque
from typing import Any

from .audit import AuditLog
from .config import Config
from .decision import Decision, Verdict, decide, degraded_verdict
from .detection import CallContext, flatten
from .detection import abuse, exfiltration, injection
from .identity import IdentityVerifier
from .policy import PolicyEngine
from .trust import TrustStore

HISTORY_LEN = 12


class Broker:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.policies = PolicyEngine(config.policy_path)
        self.audit = AuditLog(config.audit_log_path, config.hmac_key)
        self.trust = TrustStore(config.trust_store_path, config.adaptive_trust_enabled)
        self.identity = IdentityVerifier(
            config.hmac_key,
            known_agents=set(self.policies.get().agents),
        )
        self.abuse = abuse.AbuseTracker()
        self._history: dict[str, deque] = defaultdict(lambda: deque(maxlen=HISTORY_LEN))
        self._hist_lock = threading.Lock()
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=4)

    # -- pipeline ---------------------------------------------------------

    def evaluate(self, call: dict[str, Any]) -> dict[str, Any]:
        """One tool call in, one graded verdict out."""
        started = time.monotonic()
        agent = str(call.get("agent") or call.get("agent_id") or "unknown")
        tool = str(call.get("tool") or "")
        arguments = call.get("arguments") or {}
        resource_class = call.get("resource_class")
        source = str(call.get("source") or "agent")

        policy = self.policies.get()
        tool_rule = policy.tool(tool)

        ident = self.identity.verify(call.get("identity_token"), agent)
        if not ident.ok:
            agent = ident.agent  # keep whatever the token claimed for the log

        with self._hist_lock:
            history = tuple(self._history[agent])

        ctx = CallContext(
            agent=agent,
            tool=tool,
            arguments=arguments,
            text=flatten(arguments),
            source=source,
            resource_class=resource_class,
            external=tool_rule.external,
            history=history,
        )

        signals = []
        degraded = None
        if ident.ok:
            try:
                future = self._pool.submit(self._detect, ctx, agent, tool, policy)
                signals = future.result(timeout=self.config.call_timeout_s)
            except Exception as exc:  # timeout or detector crash: apply fail policy
                degraded = (tool_rule.fail, f"detector failure: {type(exc).__name__}")
        if degraded:
            verdict = degraded_verdict(tool_rule.fail, degraded[1], self.trust.get(agent))
        else:
            verdict = decide(
                ctx, signals, policy, self.trust.get(agent),
                (self.config.risk_monitor_threshold,
                 self.config.risk_stepup_threshold,
                 self.config.risk_block_threshold),
                identity_ok=ident.ok,
            )
            if not ident.ok:
                verdict.explanation = f"Identity check failed: {ident.reason}.\n" + verdict.explanation

        latency_ms = (time.monotonic() - started) * 1000

        if ident.ok and verdict.decision in (Decision.ALLOW, Decision.MONITOR):
            with self._hist_lock:
                self._history[agent].append((tool, resource_class or "", tool_rule.external))
        self.trust.update(agent, verdict.risk)

        self.audit.record("decision", {
            "agent": agent,
            "tool": tool,
            "resource_class": resource_class,
            "external": tool_rule.external,
            "decision": verdict.decision.value,
            "risk": verdict.risk,
            "trust": round(verdict.trust, 1),
            "signals": [s.name for s in verdict.signals],
            "identity_ok": ident.ok,
            "degraded": verdict.degraded,
            "latency_ms": round(latency_ms, 2),
            "policy_version": policy.version,
        })

        return {
            "decision": verdict.decision.value,
            "risk": verdict.risk,
            "explanation": verdict.explanation,
            "latency_ms": round(latency_ms, 2),
        }

    def _detect(self, ctx: CallContext, agent: str, tool: str, policy) -> list:
        agent_rule = policy.agent(agent)
        allows = agent_rule.tool_allowed(tool) if agent_rule else None
        rate = agent_rule.rate_per_minute if agent_rule else 30
        signals = []
        signals += injection.scan(ctx)
        signals += exfiltration.scan(ctx)
        signals += self.abuse.scan(ctx, allows, rate)
        return signals

    # -- runtime policy adaptation ---------------------------------------

    def reload_policy(self) -> dict[str, Any]:
        policy = self.policies.reload()
        self.identity._known = set(policy.agents)
        self.audit.record("policy_reload", {"version": policy.version, "agents": sorted(policy.agents)})
        return {"ok": True, "version": policy.version}

    # -- step-up resolution -----------------------------------------------

    def resolve_step_up(self, approval_token: str | None, approved: bool) -> dict[str, Any]:
        self.audit.record("step_up_resolution", {"approved": bool(approved)})
        return {"approved": bool(approved)}
