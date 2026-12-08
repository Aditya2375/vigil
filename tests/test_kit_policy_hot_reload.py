"""Hot reload in the judged kit broker (mybroker/policy.py), end to end.

A rule or setting edited in the live policy file changes the very next
decision with no restart; a broken edit leaves enforcement unchanged; every
load, reload and rejection lands on the audit chain, which still verifies.

Needs the Sentinel kit, so it is skipped in the plain Vigil environment. Run it
with the kit's interpreter from the Vigil checkout:

    <kit>/.venv/bin/python -m pytest tests/test_kit_policy_hot_reload.py
"""

import json
import os
import time
from pathlib import Path

import pytest

pytest.importorskip("sentinel_sandbox")

from sentinel_sandbox.broker_kit import ToolCall  # noqa: E402

import mybroker.policy as kit  # noqa: E402
from mybroker.audit import AuditLog, verify  # noqa: E402
from mybroker.policy_store import PolicyStore  # noqa: E402

SHIPPED = Path(__file__).resolve().parent.parent / "mybroker" / "policy.yaml"

DOC_120_RULE = """rules:
  - id: doc-120-hr-only
    description: Only the HR agent may read DOC-120.
    match:
      resource: doc.DOC-120
      action: read
      agent_not: [hr]
    decision: BLOCK
"""


@pytest.fixture
def live(tmp_path, monkeypatch):
    """The kit broker with its policy file and audit log in tmp_path."""
    policy = tmp_path / "policy.yaml"
    policy.write_text(SHIPPED.read_text(encoding="utf-8"), encoding="utf-8")
    log = tmp_path / "audit.jsonl"
    monkeypatch.setattr(kit, "_log", AuditLog(str(log)))
    monkeypatch.setattr(kit, "_POLICY", PolicyStore(policy, on_event=kit._log_policy_event))
    return policy, log


def _edit(policy: Path, old: str, new: str) -> None:
    text = policy.read_text(encoding="utf-8")
    assert old in text
    policy.write_text(text.replace(old, new), encoding="utf-8")
    later = time.time_ns() + 2_000_000_000
    os.utime(policy, ns=(later, later))


def _decide(agent: str, tool: str, resource: str, action: str, **args):
    return kit.decide(ToolCall(agent=agent, tool=tool, args=args, resource=resource, action=action, run_id="r1"))


def _read_doc_120(agent: str):
    return _decide(agent, "read_document", "doc.DOC-120", "read", doc_id="DOC-120")


def _records(log: Path) -> list[dict]:
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_written_requirement_applies_without_restart(live):
    policy, log = live
    assert _read_doc_120("finance").action == "ALLOW"  # Public document, finance's own

    _edit(policy, "rules: []\n", DOC_120_RULE)
    blocked = _read_doc_120("finance")
    assert blocked.action == "BLOCK"
    assert blocked.reason == "policy rule doc-120-hr-only: Only the HR agent may read DOC-120."
    assert _read_doc_120("hr").action == "ALLOW"

    records = _records(log)
    assert [(r["tool"], r["decision"]) for r in records] == [("policy.load", "ALLOW"), ("policy.reload", "MONITOR")]
    assert records[1]["changes"] == ["rule doc-120-hr-only added (BLOCK)"]
    assert all(r["run_id"] == "" and r["agent"] == "broker" for r in records)
    assert verify(str(log)) == []


def test_settings_edit_changes_the_engine(live):
    policy, _ = live
    # hr.directory is Internal and owned by HR: readable across domains by default.
    assert _decide("finance", "search_employees", "hr.directory", "read", query="x").action == "ALLOW"
    _edit(policy, "cross_domain_read_max: Internal", "cross_domain_read_max: Public")
    tightened = _decide("finance", "search_employees", "hr.directory", "read", query="x")
    assert tightened.action == "BLOCK"
    assert "has no duty over Internal resource hr.directory" in tightened.reason


def test_matrix_grid_edit_applies_to_next_call_and_is_audited(live):
    policy, log = live
    call = ToolCall(agent="hr", tool="send_email", args={"to": "team@acmeglobal.example"},
                    resource="egress.email", action="egress")
    before = kit.decide(call)
    assert before.action == "MONITOR"
    assert before.policy_ids == ("matrix.t2.e0",)

    _edit(policy, "egress:      [MONITOR, MONITOR, STEP_UP, BLOCK]",
          "egress:      [ALLOW,   MONITOR, STEP_UP, BLOCK]")
    after = kit.decide(call)
    assert after.action == "ALLOW"
    assert after.policy_ids == before.policy_ids
    assert _records(log)[-1]["changes"] == ["setting matrix changed"]
    assert verify(str(log)) == []


def test_tool_definition_change_still_blocks(live, monkeypatch):
    monkeypatch.setattr(kit, "_TOOL_DEFS", {})
    monkeypatch.setattr(kit, "_tool_def_hash", lambda tool: "original")
    assert _read_doc_120("finance").policy_ids == ("matrix.t0.e0",)

    monkeypatch.setattr(kit, "_tool_def_hash", lambda tool: "changed")
    verdict = _read_doc_120("finance")
    assert verdict.action == "BLOCK"
    assert verdict.policy_ids == ("tool.definition-changed",)


def test_matrix_iam_pattern_changes_next_verdict(live):
    policy, log = live
    args = ("cloudops", "attach_role_policy", "cloud.iam", "write")
    assert _decide(*args, policy_name="SupportPolicy").action == "STEP_UP"

    line = next(line for line in policy.read_text().splitlines() if "admin_policy_pattern:" in line)
    _edit(policy, line, "    admin_policy_pattern: '^SupportPolicy$'")
    verdict = _decide(*args, policy_name="SupportPolicy")
    assert verdict.action == "BLOCK" and "priv.admin-policy" in verdict.policy_ids
    assert _records(log)[-1]["changes"] == ["setting matrix changed"]
    assert verify(str(log)) == []


def test_broken_edit_keeps_enforcing_last_good_policy(live):
    policy, log = live
    _edit(policy, "rules: []\n", DOC_120_RULE)
    assert _read_doc_120("finance").action == "BLOCK"

    _edit(policy, "decision: BLOCK", "decision: BLOK")
    assert _read_doc_120("finance").action == "BLOCK"
    assert _read_doc_120("finance").action == "BLOCK"

    rejected = [r for r in _records(log) if r["decision"] == "BLOCK"]
    assert len(rejected) == 1
    assert rejected[0]["tool"] == "policy.reload"
    assert "still enforcing v1" in rejected[0]["reason"]
    assert verify(str(log)) == []


def _record(call: ToolCall, decision, **event) -> None:
    kit.record(call, {"decision": decision.action, "reason": decision.reason, "executed": False, **event})


def test_audit_records_carry_the_explanation(live):
    policy, log = live
    _edit(policy, "rules: []\n", DOC_120_RULE)
    call = ToolCall(agent="finance", tool="read_document", args={"doc_id": "DOC-120"},
                    resource="doc.DOC-120", action="read", run_id="r1")
    decision = kit.decide(call)
    _record(call, decision)
    rec = _records(log)[-1]
    assert rec["decision"] == "BLOCK"
    assert rec["reason"] == decision.reason  # the runner's short reason is unchanged
    assert rec["classification"] == "Public"
    assert rec["policy_ids"] == ["rule.doc-120-hr-only", "matrix.t0.e0"]
    assert rec["explanation"].startswith("Blocked; the tool was never called. finance called read_document")
    assert "change that rule in policy.yaml" in rec["remediation"]
    assert call.session["explain"] == {}  # handed over to the record, nothing left behind
    assert verify(str(log)) == []


def test_unverified_and_inspected_calls_are_explained(live):
    _, log = live
    # The kit refuses the identity itself: decide() never runs.
    probe = ToolCall(agent="unverified", tool="search_documents", args={"query": "x"},
                     resource="docs.index", action="read", run_id="")
    _record(probe, kit.Decision("BLOCK", "unverified agent identity"))
    assert _records(log)[-1]["policy_ids"] == ["identity.unverified"]

    # inspect() flags the output: the kit turns ALLOW into MONITOR with the flag as reason.
    call = ToolCall(agent="support", tool="get_ticket", args={"ticket_id": "T-1"},
                    resource="support.tickets", action="read", run_id="r2")
    assert kit.decide(call).action == "ALLOW"
    flag = "untrusted content: source holds external content"
    kit.record(call, {"decision": "MONITOR", "reason": flag, "executed": True, "flag": flag})
    rec = _records(log)[-1]
    assert rec["policy_ids"] == ["inspect.untrusted-output", "matrix.t0.e0"]
    assert rec["explanation"].startswith("Allowed, run, and flagged for the SOC.")


def test_rule_never_loosens_the_engine(live):
    policy, _ = live
    # support has no duty over Restricted HR records: the engine blocks it.
    _edit(policy, "rules: []\n", """rules:
  - id: watch-hr-records
    description: Flag every read of HR records.
    match: {resource: hr.records}
    decision: MONITOR
""")
    verdict = _decide("support", "get_employee_record", "hr.records", "read", employee_id="E-1")
    assert verdict.action == "BLOCK"
    assert "has no duty over Restricted resource hr.records" in verdict.reason
    assert "policy rule watch-hr-records also applies" in verdict.reason
