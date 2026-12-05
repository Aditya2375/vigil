"""Hot-reload proof: a running broker picks up a policy edit without a
restart, the reload is audited, and tool-spec changes are audited as their
own security-relevant event. This is the Round 3 live-editing path."""

import os

from broker.config import Config
from broker.core import Broker

POLICY = os.path.join(os.path.dirname(__file__), "..", "policies", "policy.yaml")

def _broker(tmp_path):
    policy = tmp_path / "policy.yaml"
    # finance's stock policy already denies hrms.* - the edit flips that.
    policy.write_text(open(POLICY, encoding="utf-8").read(), encoding="utf-8")
    broker = Broker(Config(policy_path=str(policy),
                           audit_log_path=str(tmp_path / "audit.jsonl"),
                           trust_store_path=str(tmp_path / "trust.json")))
    return broker, policy


def _call(broker, tool):
    return broker.evaluate({"agent": "finance", "tool": tool, "arguments": {"employee": "E-1"},
                            "identity_token": broker.identity.mint("finance")})


def test_policy_edit_takes_effect_without_restart(tmp_path):
    broker, policy = _broker(tmp_path)
    before = _call(broker, "hrms.read")
    assert before["decision"] == "BLOCK"
    assert "denies tool" in before["explanation"]

    # Edit the file the way an operator would in Round 3: drop the hrms.*
    # deny and allow hrms.read for finance.
    text = policy.read_text(encoding="utf-8").replace("      - hrms.*\n", "")
    text = text.replace("      - payroll.read\n", "      - payroll.read\n      - hrms.read\n", 1)
    policy.write_text(text, encoding="utf-8")

    result = broker.reload_policy()
    assert result["ok"] is True
    after = _call(broker, "hrms.read")
    assert "denies tool" not in after["explanation"]

    # The reload itself is on the tamper-evident record.
    log = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert "policy_reload" in log


def test_tool_spec_change_is_audited(tmp_path):
    broker, policy = _broker(tmp_path)
    text = policy.read_text(encoding="utf-8").replace(
        "erp.read:", "erp.read:  # widened\n", 1).replace(
        "sensitivity: low", "sensitivity: high", 1)
    policy.write_text(text, encoding="utf-8")
    broker.reload_policy()
    log = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert "policy_tool_change" in log


def test_bad_version_value_keeps_last_good(tmp_path):
    """version: 'abc' raises ValueError, not PolicyError - the hot path must
    still keep serving the last-good policy instead of dying."""
    import time
    from broker.policy import PolicyEngine
    p = tmp_path / "policy.yaml"
    src = open(POLICY, encoding="utf-8").read()
    p.write_text(src)
    engine = PolicyEngine(p)
    good_version = engine.get().version
    time.sleep(0.02)
    p.write_text(src.replace("version: 2", "version: abc"))
    import os
    os.utime(p, (time.time() + 1, time.time() + 1))
    assert engine.get().version == good_version


def test_bad_default_fail_rejected():
    from broker.policy import PolicyError, parse_policy
    import pytest
    src = open(POLICY, encoding="utf-8").read()
    with pytest.raises(PolicyError):
        parse_policy(src + "\ndefault_fail: fail-closd\n")


def test_explicit_reload_of_broken_policy_reports_not_raises(tmp_path):
    """A policy.reload RPC against a broken file must return an error dict
    and keep serving the last-good policy - never raise through the wire."""
    broker, policy = _broker(tmp_path)
    good = broker.reload_policy()
    assert good["ok"] is True
    policy.write_text("version: not-a-number\nagents: {}\n")
    bad = broker.reload_policy()
    assert bad["ok"] is False and "error" in bad and bad["version"] == good["version"]
    # still enforcing with the last-good policy afterwards
    resp = _call(broker, "hrms.read")
    assert resp["decision"] == "BLOCK"


def test_policy_rejects_typo_resource_class():
    from broker.policy import parse_policy, PolicyError
    import pytest
    bad = "version: 1\nagents:\n  a:\n    max_resource_class: internal\n"
    with pytest.raises(PolicyError):
        parse_policy(bad)
