"""Human-readable least-privilege policy engine with hot reload.

The policy file is plain YAML so a security reviewer can read and diff it.
Each agent gets an explicit allow-list of tools and a ceiling on the resource
classifications it may touch. Each tool declares a sensitivity tier and a
justified fail-open / fail-closed behaviour used when the broker itself
degrades (for example a detector times out).

Runtime adaptation: the engine watches the file's mtime and reloads atomically;
a policy push through reload() applies without restarting the broker.
"""

from __future__ import annotations

import copy
import fnmatch
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

CLASS_ORDER = ["Public", "Internal", "Confidential", "Restricted"]
FAIL_OPEN = "fail-open"
FAIL_CLOSED = "fail-closed"


class PolicyError(Exception):
    pass


@dataclass(frozen=True)
class ToolRule:
    name: str
    sensitivity: str = "medium"            # low | medium | high
    external: bool = False                 # reaches outside the enterprise
    fail: str = FAIL_CLOSED                # fail-open | fail-closed
    fail_reason: str = ""                  # justification shown in proposal/Q&A


@dataclass(frozen=True)
class AgentRule:
    name: str
    allow_tools: tuple[str, ...] = ()
    deny_tools: tuple[str, ...] = ()
    max_resource_class: str = "Internal"
    external_send_max_class: str = "Public"
    rate_per_minute: int = 60

    def tool_allowed(self, tool: str) -> bool | None:
        """True/False on an explicit rule, None when the tool is unlisted."""
        for pat in self.deny_tools:
            if fnmatch.fnmatchcase(tool, pat):
                return False
        for pat in self.allow_tools:
            if fnmatch.fnmatchcase(tool, pat):
                return True
        return None


@dataclass(frozen=True)
class Policy:
    version: int
    agents: dict[str, AgentRule]
    tools: dict[str, ToolRule]
    default_fail: str = FAIL_CLOSED
    step_up_tools: tuple[str, ...] = ()   # glob patterns: always need human sign-off
    internal_domains: tuple[str, ...] = ()  # recipient domains treated as inside the company
    loaded_at: float = field(default_factory=time.time)

    def step_up_required(self, tool: str) -> bool:
        return any(fnmatch.fnmatchcase(tool, pat) for pat in self.step_up_tools)

    def class_rank(self, cls: str) -> int:
        try:
            return CLASS_ORDER.index(cls)
        except ValueError:
            return len(CLASS_ORDER)  # unknown class is treated as most sensitive

    def agent(self, name: str) -> AgentRule | None:
        return self.agents.get(name)

    def tool(self, name: str) -> ToolRule:
        if name in self.tools:
            return self.tools[name]
        for pat, rule in self.tools.items():
            if any(ch in pat for ch in "*?") and fnmatch.fnmatchcase(name, pat):
                return rule
        return ToolRule(name=name, fail=self.default_fail,
                        fail_reason="unlisted tool: default policy")


def _parse_tool(name: str, raw: dict[str, Any]) -> ToolRule:
    fail = str(raw.get("fail", FAIL_CLOSED)).lower()
    if fail not in {FAIL_OPEN, FAIL_CLOSED}:
        raise PolicyError(f"tool {name}: fail must be fail-open or fail-closed")
    reason = str(raw.get("fail_reason", "")).strip()
    if fail == FAIL_OPEN and not reason:
        raise PolicyError(f"tool {name}: fail-open requires a justification")
    return ToolRule(
        name=name,
        sensitivity=str(raw.get("sensitivity", "medium")).lower(),
        external=bool(raw.get("external", False)),
        fail=fail,
        fail_reason=reason,
    )


def _parse_agent(name: str, raw: dict[str, Any]) -> AgentRule:
    max_class = str(raw.get("max_resource_class", "Internal"))
    send_class = str(raw.get("external_send_max_class", "Public"))
    # A typo here must be LOUD: an unknown class ranks above Restricted, so a
    # bad value would silently grant the agent every resource class.
    for field_name, value in (("max_resource_class", max_class), ("external_send_max_class", send_class)):
        if value not in CLASS_ORDER:
            raise PolicyError(f"agent {name}: {field_name} must be one of {CLASS_ORDER}, got {value!r}")
    return AgentRule(
        name=name,
        allow_tools=tuple(str(t) for t in raw.get("allow_tools", [])),
        deny_tools=tuple(str(t) for t in raw.get("deny_tools", [])),
        max_resource_class=max_class,
        external_send_max_class=send_class,
        rate_per_minute=int(raw.get("rate_per_minute", 60)),
    )


def parse_policy(text: str) -> Policy:
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise PolicyError("policy file must be a YAML mapping")
    agents = {n: _parse_agent(n, a or {}) for n, a in (data.get("agents") or {}).items()}
    tools = {n: _parse_tool(n, t or {}) for n, t in (data.get("tools") or {}).items()}
    if not agents:
        raise PolicyError("policy defines no agents")
    default_fail = str(data.get("default_fail", FAIL_CLOSED)).lower()
    if default_fail not in {FAIL_OPEN, FAIL_CLOSED}:
        raise PolicyError(f"default_fail must be fail-open or fail-closed, got {default_fail!r}")
    return Policy(
        version=int(data.get("version", 1)),
        agents=agents,
        tools=tools,
        default_fail=default_fail,
        step_up_tools=tuple(str(x) for x in (data.get("step_up_tools") or [])),
        internal_domains=tuple(str(d).lower() for d in (data.get("internal_domains") or [])),
    )


class PolicyEngine:
    """Thread-safe holder that hot-reloads the policy file on change."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._mtime = 0.0
        self._policy = self._read()
        self._callbacks: list = []

    def _read(self) -> Policy:
        # Stat BEFORE reading: if the file changes mid-read, the recorded
        # mtime stays older than the file's, and the next get() reloads
        # again. Stamping after the read could mask that edit instead.
        mtime = self.path.stat().st_mtime
        text = self.path.read_text(encoding="utf-8")
        policy = parse_policy(text)
        self._mtime = mtime
        return policy

    def on_reload(self, callback) -> None:
        self._callbacks.append(callback)

    def get(self) -> Policy:
        """Return the current policy, reloading first if the file changed.

        A broken live edit never takes the broker down: the last-good policy
        keeps serving and the bad file is retried on the next call.
        """
        try:
            mtime = self.path.stat().st_mtime
        except OSError:
            with self._lock:
                return self._policy
        if mtime > self._mtime:
            try:
                self.reload()
            except (PolicyError, OSError, ValueError, yaml.YAMLError):
                self._mtime = mtime  # do not spin on a broken file
        with self._lock:
            return self._policy

    def reload(self) -> Policy:
        """Atomic reload; keeps serving the old policy if the new one is bad."""
        with self._lock:
            new = self._read()
            old = self._policy
            self._policy = new
        for cb in self._callbacks:
            cb(old, new)
        return new

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._policy.__dict__)
