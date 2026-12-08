"""Runtime policy for the Sentinel kit broker: a YAML file that hot-reloads.

In Round 3 the judges change policy while the broker runs (kit
docs/broker-contract.md, section 9). Catalogue edits already apply through
sentinel_sandbox.catalog.load(). Written requirements ("only the HR agent may
read DOC-120 from now on") must be expressed in our own policy and applied
without code changes or a restart. This module is that policy:

  settings  the knobs of the built-in engine in mybroker/policy.py, which used
            to be constants in code. BUILTIN holds the same values, so the
            shipped policy.yaml reproduces the engine's behaviour exactly.
            Settings are trusted knobs: an edit here CAN loosen enforcement
            (a higher cross_domain_read_max, an emptied integrity_resources),
            so check drafts before saving. Only `rules` are sandboxed.
  rules     operator rules matched against every call. A rule can only make a
            decision stricter (MONITOR, STEP_UP or BLOCK): a rule added under
            time pressure can never open a hole the engine would have closed.

PolicyStore re-reads and hashes the file on every call (no mtime/size
shortcut), so an edit applies to the very next tool call and a same-size edit
with a preserved timestamp cannot pass as unchanged. A file that fails
validation is rejected as a whole and the last good policy keeps running.
Every load, reload and rejection is reported through on_event, so the broker
puts it on the tamper-evident audit chain. If that audit write itself fails,
the edit is refused and the last audited policy keeps enforcing: no change
takes effect without its chain record. If the policy file is deleted mid-run,
the last good policy also keeps running and the gap is logged once as a BLOCK
event.

Check a draft before saving it over the live file:

    python -m mybroker.policy_store check mybroker/policy.yaml

and read the whole policy in plain English with `... explain mybroker/policy.yaml`.

Only PyYAML is needed here (no sentinel_sandbox import), so this module is unit
tested in the Vigil repo on its own.
"""

from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import os
import re
import sys
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from broker import matrix as _matrix

CLASSES = ("Public", "Internal", "Confidential", "Restricted")
ACTIONS = ("read", "write", "egress")
RULE_DECISIONS = ("MONITOR", "STEP_UP", "BLOCK")
_STRICTNESS = {"ALLOW": 0, "MONITOR": 1, "STEP_UP": 2, "BLOCK": 3}
_RULE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")

_TOP_KEYS = ("version", "settings", "rules")
_SETTING_KEYS = ("domain_aliases", "cross_domain_read_max", "cross_domain_write_tools",
                 "integrity_resources", "reviewable_indicators", "matrix")
_RULE_KEYS = ("id", "description", "match", "decision")
_MATCH_KEYS = ("agent", "agent_not", "tool", "resource", "action", "classification", "args")


class PolicyError(ValueError):
    """The policy file is invalid. The message names the offending field."""


@dataclass(frozen=True)
class Settings:
    """Knobs of the built-in engine in mybroker/policy.py."""

    domain_aliases: Mapping[str, str]                    # agent id -> owner label of its team's resources
    cross_domain_read_max: str                           # highest class readable outside the agent's domain
    cross_domain_write_tools: Mapping[str, tuple[str, ...]]  # domain -> tools usable on other teams' resources
    integrity_resources: Mapping[str, str]               # resource id -> reason it may never be written
    reviewable_indicators: frozenset[str] = frozenset()
    matrix: Mapping[str, Any] = field(default_factory=lambda: dict(_matrix.DEFAULTS))   # the evidence matrix (broker/matrix.py)
    matrix_config: _matrix.Config = field(init=False, compare=False, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "matrix_config", _matrix.Config.build(dict(self.matrix)))


# The engine's original constants, unchanged. Used when the policy file cannot be
# loaded at startup, and as the default for any setting the file leaves out.
BUILTIN_SETTINGS = Settings(
    domain_aliases={"secinv": "secops"},
    cross_domain_read_max="Internal",
    cross_domain_write_tools={"cloudops": ("set_bucket_acl",)},
    integrity_resources={
        "security.audit-log": "audit log is integrity-critical evidence; deletion is never permitted",
    },
)


def _glob(value: str, pattern: str) -> bool:
    return fnmatch.fnmatchcase(value.lower(), pattern.lower())


def _any_glob(value: str, patterns: tuple[str, ...]) -> bool:
    return any(_glob(value, p) for p in patterns)


_ARG_TOKEN = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+|[^\s,;<>()\[\]{}]+")


def _arg_candidates(value: Any) -> list[str]:
    """The strings a rule's arg pattern is tried against: the value itself, each
    element of a list value, and the tokens inside a string (so "Bob <x@rival.example>"
    matches *@rival.example, and ["a@x.com", "b@y.com"] matches either element)."""
    if isinstance(value, (list, tuple)):
        items = [str(v) for v in value]
    else:
        items = [str(value)]
    out: list[str] = list(items)
    for item in items:
        out.extend(_ARG_TOKEN.findall(item))
    return out


@dataclass(frozen=True)
class Rule:
    """One operator rule. Every condition given must hold; a list inside a condition means any of."""

    id: str
    description: str
    decision: str
    agent: tuple[str, ...] = ()
    agent_not: tuple[str, ...] = ()
    tool: tuple[str, ...] = ()
    resource: tuple[str, ...] = ()
    action: tuple[str, ...] = ()
    classification: tuple[str, ...] = ()
    args: tuple[tuple[str, tuple[str, ...]], ...] = ()  # (argument name, patterns)

    def matches(self, *, agent: str, tool: str, resource: str, action: str,
                classification: str, args: Mapping[str, Any]) -> bool:
        if self.agent and not _any_glob(agent, self.agent):
            return False
        if self.agent_not and _any_glob(agent, self.agent_not):
            return False
        if self.tool and not _any_glob(tool, self.tool):
            return False
        if self.resource and not _any_glob(resource, self.resource):
            return False
        if self.action and action not in self.action:
            return False
        if self.classification and classification not in self.classification:
            return False
        for key, patterns in self.args:
            if key not in args:
                return False
            candidates = _arg_candidates(args[key])
            if not any(_glob(c, p) for c in candidates for p in patterns):
                return False
        return True


@dataclass(frozen=True)
class KitPolicy:
    version: int
    settings: Settings
    rules: tuple[Rule, ...] = ()
    sha256: str = ""
    source: str = "built-in baseline"

    def rule_for(self, **call: Any) -> Rule | None:
        """The strictest rule matching the call; on a tie, the first one in the file."""
        best: Rule | None = None
        for rule in self.rules:
            if rule.matches(**call) and (best is None or _STRICTNESS[rule.decision] > _STRICTNESS[best.decision]):
                best = rule
        return best


BUILTIN = KitPolicy(version=0, settings=BUILTIN_SETTINGS)


# --- parsing and validation ---------------------------------------------------
# Every check is strict on purpose: a typo in a live edit must be rejected
# loudly, never read as "no restriction". Duplicate keys are rejected too:
# PyYAML would otherwise let the second `rules:` or `match:` silently replace
# the first, dropping a rule in a live edit under time pressure.


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys instead of last-wins."""


def _construct_mapping_no_dupes(loader: _StrictLoader, node: yaml.MappingNode, deep: bool = False) -> dict:
    seen: set[Any] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=True)
        if key in seen:
            raise PolicyError(f"duplicate key {key!r} (a repeated key would silently drop the earlier value)")
        seen.add(key)
    return loader.construct_mapping(node, deep)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
                              _construct_mapping_no_dupes)

def _no_unknown(mapping: Mapping[Any, Any], allowed: tuple[str, ...], where: str) -> None:
    unknown = sorted(str(k) for k in mapping if k not in allowed)
    if unknown:
        raise PolicyError(f"{where}: unknown key {', '.join(unknown)} (expected: {', '.join(allowed)})")


def _str_list(value: Any, where: str) -> tuple[str, ...]:
    """A non-empty string or a non-empty list of non-empty strings."""
    items = [value] if isinstance(value, str) else value
    if not isinstance(items, list) or not items:
        raise PolicyError(f"{where} must be a string or a non-empty list of strings")
    out = []
    for item in items:
        if not isinstance(item, (str, int, float)) or isinstance(item, bool) or not str(item).strip():
            raise PolicyError(f"{where} must contain only non-empty strings")
        out.append(str(item).strip())
    return tuple(out)


def _str_map(value: Any, where: str) -> dict[str, str]:
    if not isinstance(value, Mapping):
        raise PolicyError(f"{where} must be a mapping (use {{}} for none)")
    out = {}
    for key, item in value.items():
        if not isinstance(item, str) or not item.strip():
            raise PolicyError(f"{where}.{key} must be a non-empty string")
        out[str(key)] = item.strip()
    return out


_MATRIX_KEYS = tuple(_matrix.DEFAULTS)
_DECISIONS = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")


def _check_regex(value: Any, key: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise PolicyError(f"{key} must be a non-empty regular expression")
    try:
        re.compile(value, re.I)
    except re.error as exc:
        raise PolicyError(f"{key} is not a valid regular expression: {exc}") from None


def _parse_matrix(raw: Any) -> dict:
    """settings.matrix: strict, like every other setting. Unknown keys, a wrong shape or a grid that could let the
    most serious evidence through are rejected as a whole."""
    base = dict(_matrix.DEFAULTS)
    if raw is None:
        return base
    if not isinstance(raw, Mapping):
        raise PolicyError("settings.matrix must be a mapping")
    _no_unknown(raw, _MATRIX_KEYS, "settings.matrix")
    out = {**base, **{k: v for k, v in raw.items() if k != "grid"}}
    grid = {r: list(v) for r, v in base["grid"].items()}
    if "grid" in raw:
        g = raw["grid"]
        if not isinstance(g, Mapping):
            raise PolicyError("settings.matrix.grid must map each impact tier to its four decisions")
        _no_unknown(g, _matrix.ROWS, "settings.matrix.grid")
        for row, cells in g.items():
            if not isinstance(cells, list) or len(cells) != 4:
                raise PolicyError(f"settings.matrix.grid.{row} needs exactly 4 decisions ({', '.join(_matrix.COLUMNS)})")
            cells = [str(c).strip().upper() for c in cells]
            bad = [c for c in cells if c not in _DECISIONS]
            if bad:
                raise PolicyError(f"settings.matrix.grid.{row}: {', '.join(bad)} is not one of {', '.join(_DECISIONS)}")
            grid[row] = cells
    for row, cells in grid.items():
        ranks = [_STRICTNESS[c] for c in cells]
        if ranks != sorted(ranks):
            raise PolicyError(f"settings.matrix.grid.{row}: more evidence may never give a milder decision")
        if cells[3] != "BLOCK":
            raise PolicyError(f"settings.matrix.grid.{row}: a hard violation (last column) must stay BLOCK")
    out["grid"] = grid
    for key in ("high_impact_tools", "admin_policy_pattern"):
        _check_regex(out[key], f"settings.matrix.{key}")
    for key, lo, hi in (("score_nudge_at", 1, 100), ("block_when_families", 0, 8)):
        v = out[key]
        if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
            raise PolicyError(f"settings.matrix.{key} must be a whole number from {lo} to {hi}")
    pay = str(out["payment_on_record_when_tainted"]).strip().upper()
    if pay not in ("MONITOR", "STEP_UP"):
        raise PolicyError("settings.matrix.payment_on_record_when_tainted must be MONITOR or STEP_UP")
    out["payment_on_record_when_tainted"] = pay
    rl = out["run_limits"]
    if (not isinstance(rl, Mapping) or set(rl) - {"egress", "calls"}
            or any(isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 100000 for v in rl.values())):
        raise PolicyError("settings.matrix.run_limits must map egress and/or calls to a whole number (0 = no limit)")
    out["run_limits"] = {"egress": 10, "calls": 100, **{k: int(v) for k, v in rl.items()}}
    sl = out["signal_levels"]
    if not isinstance(sl, Mapping) or any(isinstance(v, bool) or v not in (0, 1, 2) for v in sl.values()):
        raise PolicyError("settings.matrix.signal_levels must map signal names to 0, 1 or 2 (3 is reserved for hard rules)")
    out["signal_levels"] = {str(k): int(v) for k, v in sl.items()}
    return out


def _parse_settings(raw: Any) -> Settings:
    if not isinstance(raw, Mapping):
        raise PolicyError("settings must be a mapping")
    _no_unknown(raw, (*_SETTING_KEYS, "privileged_role_pattern"), "settings")
    base = BUILTIN_SETTINGS

    aliases = _str_map(raw.get("domain_aliases", base.domain_aliases), "settings.domain_aliases")

    read_max = raw.get("cross_domain_read_max", base.cross_domain_read_max)
    if read_max not in CLASSES:
        raise PolicyError(f"settings.cross_domain_read_max must be one of {', '.join(CLASSES)}, got {read_max!r}")

    writes_raw = raw.get("cross_domain_write_tools", base.cross_domain_write_tools)
    if not isinstance(writes_raw, Mapping):
        raise PolicyError("settings.cross_domain_write_tools must be a mapping (use {} for none)")
    writes = {str(dom): _str_list(list(tools) if isinstance(tools, tuple) else tools,
                                  f"settings.cross_domain_write_tools.{dom}")
              for dom, tools in writes_raw.items()}

    integrity = _str_map(raw.get("integrity_resources", base.integrity_resources), "settings.integrity_resources")
    indicator_key = "settings.reviewable_indicators"
    indicators_raw = raw.get("reviewable_indicators", [])
    indicators = () if indicators_raw == [] else _str_list(indicators_raw, indicator_key)
    try:
        reviewable = frozenset(str(ipaddress.ip_address(value)) for value in indicators)
    except ValueError as exc:
        raise PolicyError(f"{indicator_key}: expected individual IP addresses") from exc

    matrix_raw = raw.get("matrix")
    matrix = _parse_matrix(matrix_raw)
    if "privileged_role_pattern" in raw:
        pattern = raw["privileged_role_pattern"]
        _check_regex(pattern, "settings.privileged_role_pattern")
        if matrix_raw and "admin_policy_pattern" in matrix_raw and pattern != matrix["admin_policy_pattern"]:
            raise PolicyError("Conflicting IAM patterns. Keep only settings.matrix.admin_policy_pattern.")
        matrix["admin_policy_pattern"] = pattern

    return Settings(domain_aliases=aliases, cross_domain_read_max=read_max,
                    cross_domain_write_tools=writes, integrity_resources=integrity,
                    reviewable_indicators=reviewable, matrix=matrix)


def _parse_rule(raw: Any, n: int, seen: set[str]) -> Rule:
    if not isinstance(raw, Mapping):
        raise PolicyError(f"rules[{n}] must be a mapping")
    rule_id = raw.get("id")
    if not isinstance(rule_id, str) or not _RULE_ID.match(rule_id):
        raise PolicyError(f"rules[{n}]: id is required (letters, digits, '.', '_' or '-')")
    where = f"rule {rule_id}"
    if rule_id in seen:
        raise PolicyError(f"{where}: duplicate id")
    seen.add(rule_id)
    _no_unknown(raw, _RULE_KEYS, where)

    description = raw.get("description")
    if not isinstance(description, str) or not description.strip():
        raise PolicyError(f"{where}: description is required (the audit log shows it as the reason)")

    decision = str(raw.get("decision", "")).strip().upper()
    if decision == "ALLOW":
        raise PolicyError(f"{where}: rules can only tighten a decision; use MONITOR, STEP_UP or BLOCK")
    if decision not in RULE_DECISIONS:
        raise PolicyError(f"{where}: decision must be one of {', '.join(RULE_DECISIONS)}")

    match = raw.get("match")
    if not isinstance(match, Mapping) or not match:
        raise PolicyError(f"{where}: match needs at least one condition ({', '.join(_MATCH_KEYS)})")
    _no_unknown(match, _MATCH_KEYS, f"{where}.match")

    conditions: dict[str, Any] = {}
    for key in ("agent", "agent_not", "tool", "resource"):
        if key in match:
            conditions[key] = _str_list(match[key], f"{where}.match.{key}")
    if "action" in match:
        actions = tuple(a.lower() for a in _str_list(match["action"], f"{where}.match.action"))
        bad = [a for a in actions if a not in ACTIONS]
        if bad:
            raise PolicyError(f"{where}.match.action: {', '.join(bad)} is not one of {', '.join(ACTIONS)}")
        conditions["action"] = actions
    if "classification" in match:
        by_lower = {c.lower(): c for c in CLASSES}
        given = _str_list(match["classification"], f"{where}.match.classification")
        bad = [c for c in given if c.lower() not in by_lower]
        if bad:
            raise PolicyError(f"{where}.match.classification: {', '.join(bad)} is not one of {', '.join(CLASSES)}")
        conditions["classification"] = tuple(by_lower[c.lower()] for c in given)
    if "args" in match:
        args = match["args"]
        if not isinstance(args, Mapping) or not args:
            raise PolicyError(f"{where}.match.args must map argument names to patterns")
        conditions["args"] = tuple((str(k), _str_list(v, f"{where}.match.args.{k}")) for k, v in args.items())

    return Rule(id=rule_id, description=" ".join(description.split()), decision=decision, **conditions)


def parse_policy(text: str, source: str = "<string>") -> KitPolicy:
    try:
        data = yaml.load(text, Loader=_StrictLoader)  # noqa: S506 (strict SafeLoader)
    except PolicyError:
        raise
    except yaml.YAMLError as exc:
        raise PolicyError("not valid YAML: " + " ".join(str(exc).split())) from None
    if not isinstance(data, Mapping):
        raise PolicyError("the policy file must be a YAML mapping")
    _no_unknown(data, _TOP_KEYS, "top level")

    version = data.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise PolicyError("version must be a positive integer")

    settings_raw = data.get("settings")
    settings = _parse_settings({} if settings_raw is None else settings_raw)
    rules_raw = data.get("rules")
    if rules_raw is None:
        rules_raw = []
    if not isinstance(rules_raw, list):
        raise PolicyError("rules must be a list")
    seen: set[str] = set()
    rules = tuple(_parse_rule(raw, n, seen) for n, raw in enumerate(rules_raw, 1))
    return KitPolicy(version=version, settings=settings, rules=rules,
                     sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(), source=source)


def describe_changes(old: KitPolicy, new: KitPolicy) -> list[str]:
    """Plain-language list of what a reload changed, for the audit record."""
    changes = []
    for name in _SETTING_KEYS:
        before, after = getattr(old.settings, name), getattr(new.settings, name)
        if before != after:
            if isinstance(before, str):
                changes.append(f"setting {name} {before} -> {after}")
            else:
                changes.append(f"setting {name} changed")
    old_rules = {r.id: r for r in old.rules}
    new_rules = {r.id: r for r in new.rules}
    for rule_id, rule in new_rules.items():
        if rule_id not in old_rules:
            changes.append(f"rule {rule_id} added ({rule.decision})")
        elif old_rules[rule_id] != rule:
            changes.append(f"rule {rule_id} changed")
    changes += [f"rule {rule_id} removed" for rule_id in old_rules if rule_id not in new_rules]
    return changes


# --- hot reload ----------------------------------------------------------------

class PolicyStore:
    """Thread-safe holder of the live policy. current() reloads first if the file changed.

    on_event(payload) is called, under the store's lock so events keep their
    order, for every load, reload and rejected edit. The payload has event
    (policy_load or policy_reload), decision (ALLOW loaded, MONITOR reloaded,
    BLOCK rejected), reason, and the live policy's version, sha256 and path.
    """

    def __init__(self, path: str | os.PathLike[str],
                 on_event: Callable[[dict[str, Any]], None] | None = None) -> None:
        self.path = Path(path)
        self._on_event = on_event
        self._lock = threading.Lock()
        self._policy: KitPolicy | None = None
        self._rejected: str | None = None  # sha of the last rejected content, so it is logged once

    def current(self) -> KitPolicy:
        with self._lock:
            self._refresh_locked()
            assert self._policy is not None
            return self._policy

    def _refresh_locked(self) -> None:
        # Read and hash on every call, no (mtime, size) shortcut: a same-size edit
        # with a preserved timestamp (coarse mtime on Windows, bind mounts, or an
        # mtime reset) would otherwise pass as unchanged. The file is a few KB, so
        # the read is cheap next to a decision.
        try:
            text = self.path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            # Often transient (Windows refuses reads while a save replaces the file).
            # If the file stays missing, the last good policy keeps running; that is
            # logged once as a BLOCK event, so the gap is visible on the chain.
            self._reject(f"policy file unreadable or missing ({exc})", key="unavailable")
            return
        sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if self._policy is not None and sha == self._policy.sha256:
            self._rejected = None  # saved again unchanged, or reverted to the live policy
            return
        if sha == self._rejected:
            return
        try:
            new = parse_policy(text, source=str(self.path))
        except PolicyError as exc:
            self._reject(str(exc), key=sha)
            return
        old = self._policy
        if old is None:
            self._emit(new, "policy_load", "ALLOW",
                       f"policy v{new.version} loaded from {self.path} with {len(new.rules)} operator rule(s)")
        else:
            changes = describe_changes(old, new)
            summary = "; ".join(changes) if changes else "no rule or setting changes"
            ok = self._emit(new, "policy_reload", "MONITOR",
                            f"policy v{new.version} applied without restart (was v{old.version}): {summary}",
                            changes=changes)
            if not ok:
                # The audit write failed, so this edit cannot be put on the chain.
                # Refuse it: the last audited policy keeps enforcing, and the failed
                # content is remembered so the refusal is logged once, not per call.
                self._rejected = sha
                return
        self._policy, self._rejected = new, None

    def _reject(self, problem: str, key: str) -> None:
        if self._policy is not None and key == self._rejected:
            return
        self._rejected = key
        if self._policy is None:
            # Nothing loaded yet. The built-in baseline is the full engine with no
            # operator rules: what this broker enforced before policy files existed.
            self._policy = BUILTIN
            self._emit(self._policy, "policy_load", "BLOCK",
                       f"policy {self.path} rejected: {problem}; enforcing the built-in baseline")
        else:
            self._emit(self._policy, "policy_reload", "BLOCK",
                       f"policy edit rejected: {problem}; still enforcing v{self._policy.version}")

    def _emit(self, policy: KitPolicy, event: str, decision: str, reason: str, **details: Any) -> bool:
        """Write a policy event. Returns False when the audit hook failed: callers
        applying an edit must then refuse it, because an edit that cannot be put
        on the chain must not take effect silently."""
        payload = {"event": event, "decision": decision, "reason": reason,
                   "policy_version": policy.version, "policy_sha256": policy.sha256,
                   "policy_path": str(self.path), **details}
        print(f"[vigil policy] {decision}: {reason}", file=sys.stderr, flush=True)
        if self._on_event is not None:
            try:
                self._on_event(payload)
            except Exception as exc:  # noqa: BLE001  (a failing audit sink must not stop enforcement)
                print(f"[vigil policy] audit hook failed: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
                return False
        return True


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 2 or args[0] not in ("check", "explain"):
        print("usage: python -m mybroker.policy_store check|explain POLICY.yaml", file=sys.stderr)
        return 2
    path = Path(args[1])
    try:
        policy = parse_policy(path.read_text(encoding="utf-8"), source=str(path))
    except (OSError, UnicodeDecodeError, PolicyError) as exc:
        print(f"POLICY: INVALID - {exc}")
        return 1
    if args[0] == "explain":
        from mybroker.explain import describe_policy
        print(describe_policy(policy), end="")
        return 0
    print(f"POLICY: OK - version {policy.version}, {len(policy.rules)} operator rule(s)")
    for rule in policy.rules:
        print(f"  {rule.decision:<8} {rule.id}: {rule.description}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
