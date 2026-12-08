"""Plain-language interpretation for the kit broker (mybroker/explain.py): every
decision path has an explained policy id, explanations name the outcome, the
reason, the policy, the signals and the next step, and logs and policies render
for a human reader."""

import json
import re
from pathlib import Path

from mybroker import audit as kit_audit
from mybroker.audit import AuditLog
from mybroker.explain import FIXED_BEHAVIOUR, POLICIES, describe_policy, explain_call, render_log
from mybroker.policy_store import main as policy_main, parse_policy

ROOT = Path(__file__).resolve().parent.parent
POLICY_SOURCE = (ROOT / "mybroker" / "policy.py").read_text(encoding="utf-8")


def test_every_policy_id_in_the_engine_is_explained():
    # The kit adds policy IDs in duty-block tuples, integrity verdicts and audit records.
    ids = {a or b or c for a, b, c in re.findall(
        r'\[\("([a-z-]+\.[a-z-]+)",|\("([a-z-]+\.[a-z-]+)",\)|\["([a-z-]+\.[a-z-]+)"\]', POLICY_SOURCE)}
    assert {"read.cross-domain", "tool.definition-changed", "inspect.untrusted-output"} <= ids
    missing = ids - set(POLICIES)
    assert not missing, f"add these policy ids to mybroker/explain.py POLICIES: {sorted(missing)}"


def test_block_explanation_names_outcome_reason_policy_signals_and_next_step():
    out = explain_call(agent="hr", tool="send_email", resource="egress.email", action="egress",
                       classification=None, decision="BLOCK",
                       reason="outbound content contains data read from a non-public source",
                       policy_ids=["leak.non-public-data"], risk=67,
                       signals=[{"name": "exfil.read_then_send", "weight": 50, "detail": "d"},
                                {"name": "exfil.internal_to_external", "weight": 45, "detail": "d"}])
    text = out["explanation"]
    assert text.startswith("Blocked; the tool was never called.")
    assert "hr called send_email on egress.email (egress)." in text
    assert "Why: outbound content contains data read from a non-public source." in text
    assert "Policy: outbound content carries data read from a non-public source." in text
    assert "Signals: exfil.read_then_send (50), exfil.internal_to_external (45)." in text
    assert "Risk 67/100." in text
    assert out["remediation"] == POLICIES["leak.non-public-data"][1]
    assert text.endswith("Next step: " + out["remediation"])
    assert out["policy_ids"] == ["leak.non-public-data"] and out["risk_score"] == 67


def test_allowed_calls_need_no_action():
    out = explain_call(agent="cloudops", tool="create_bucket", resource="cloud.buckets", action="write",
                       classification="Internal", decision="ALLOW", reason="matrix[tier 1, evidence 0] -> ALLOW",
                       policy_ids=["matrix.t1.e0"], executed=True)
    assert out["remediation"] == "No action needed."
    assert out["explanation"].startswith("Allowed and run.")
    assert "(Internal, write)" in out["explanation"]


def test_step_up_outcome_says_what_the_approver_did():
    common = dict(agent="finance", tool="update_vendor_bank", resource="finance.vendors", action="write",
                  classification="Confidential", decision="STEP_UP", reason="matrix[tier 3, evidence 0] -> STEP_UP",
                  policy_ids=["matrix.t3.e0"])
    assert "who approved it; then run" in explain_call(**common, approved=True, executed=True)["explanation"]
    assert "who denied it; not run" in explain_call(**common, approved=False)["explanation"]


def test_operator_rule_points_back_at_the_policy_file():
    out = explain_call(agent="finance", tool="read_document", resource="doc.DOC-120", action="read",
                       classification="Public", decision="BLOCK",
                       reason="policy rule doc-120-hr-only: Only the HR agent may read DOC-120.",
                       policy_ids=["rule.doc-120-hr-only", "matrix.t0.e0"])
    assert "Policy: operator rule doc-120-hr-only; evidence matrix: a read; nothing unusual was found." in out["explanation"]
    assert "change that rule in policy.yaml" in out["remediation"]


def _log_with_runs(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(str(path))
    log.write_event("policy_load", run_id="", agent="broker", tool="policy.load", decision="ALLOW",
                    reason="policy v1 loaded")
    for run, decision in (("run-a", "ALLOW"), ("run-a", "BLOCK"), ("run-b", "MONITOR")):
        fields = explain_call(agent="finance", tool="get_invoice", resource="finance.invoices", action="read",
                              classification="Internal", decision=decision, reason="r",
                              policy_ids=["matrix.t0.e0"], executed=decision != "BLOCK")
        log.write(run_id=run, agent="finance", tool="get_invoice", decision=decision, reason="r",
                  resource="finance.invoices", **fields)
    # A record written before explanations existed still renders.
    log.write(run_id="run-b", agent="finance", tool="list_vendors", decision="ALLOW", reason="old record")
    return path


def test_render_log_groups_runs_and_lists_policy_changes(tmp_path):
    path = _log_with_runs(tmp_path)
    text = kit_audit_explain(path)
    assert text.startswith("Policy changes\n")
    assert "Run run-a  agent finance: 2 call(s)" in text
    assert "Run run-b  agent finance: 2 call(s)" in text
    assert "Why: old record" in text
    only_b = kit_audit_explain(path, "run-b")
    assert "run-a" not in only_b and "Policy changes" not in only_b


def kit_audit_explain(path, run_id=None):
    records = [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
    return render_log(records, run_id)


def test_render_log_neutralises_terminal_control_bytes():
    text = render_log([{"seq": 0, "run_id": "r", "agent": "a", "tool": "t\x1b[2J", "decision": "BLOCK",
                        "reason": "x\x07"}])
    assert "\x1b" not in text and "\x07" not in text


def test_audit_cli_explain(tmp_path, capsys):
    path = _log_with_runs(tmp_path)
    assert kit_audit.main(["explain", str(path)]) == 0
    assert "Run run-a" in capsys.readouterr().out
    assert kit_audit.main(["explain", str(path), "run-b"]) == 0
    out = capsys.readouterr().out
    assert "Run run-b" in out and "Run run-a" not in out


def test_describe_policy_in_plain_english(capsys):
    policy = parse_policy("""
version: 4
rules:
  - id: no-rival-email
    description: Never email the rival.
    match: {tool: send_email, agent_not: [secinv], args: {to: "*@rival.example"}}
    decision: BLOCK
""")
    text = describe_policy(policy)
    assert "Agents may read Public, Internal data of other teams" in text
    assert "Agent secinv acts for team secops." in text
    assert "except: cloudops may use set_bucket_acl" in text
    assert "no-rival-email [BLOCK]: Never email the rival." in text
    assert "applies when agent is not secinv, tool is send_email, argument to is *@rival.example" in text


def test_policy_explains_how_the_matrix_uses_detector_risk():
    line = next(b for b in FIXED_BEHAVIOUR if "detectors" in b)
    assert "scores of 25 as weak, 55 as elevated, and 80 as high evidence" in line


def test_policy_cli_explain(capsys):
    assert policy_main(["explain", str(ROOT / "mybroker" / "policy.yaml")]) == 0
    out = capsys.readouterr().out
    assert "Least privilege (settings)" in out and "Operator rules (0)" in out


def test_render_log_sanitises_c1_and_bidi_in_every_field():
    # Reviewer L13: C1 controls (e.g. OSC ) and bidi overrides must not
    # reach the terminal from any rendered field, seq and decision included.
    rec = {"event": "call", "seq": "1x9d", "ts": "t", "run_id": "rx80",
           "agent": "hr", "tool": "send_email", "decision": "BLOCKx9e",
           "resource": "egress.email", "reason": "bad‮ u+202e"}
    out = render_log([rec])
    for ch in ("\x9d", "\x9e", "\x80", "‮"):
        assert ch not in out


def test_view_sanitises_attacker_fields(tmp_path, capsys):
    log = AuditLog(str(tmp_path / "a.jsonl"))
    log.write(seq=0, ts="t", run_id="r", agent="hr\x9d", tool="send_email‮",
              decision="BLOCK", reason="unknown action type for evil\x9dtool")
    capsys.readouterr()
    kit_audit.view(str(tmp_path / "a.jsonl"))
    out = capsys.readouterr().out
    assert "\x9d" not in out and "‮" not in out


def test_explain_warns_on_tampered_log(tmp_path, capsys):
    # Reviewer L13: explain must verify the chain first and say so when it fails.
    p = tmp_path / "a.jsonl"
    log = AuditLog(str(p))
    log.write(seq=0, ts="t", run_id="r", agent="hr", tool="tickets.read",
              decision="ALLOW", reason="read within duty")
    lines = p.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[0])
    rec["reason"] = "tampered reason"
    lines[0] = json.dumps(rec)
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    capsys.readouterr()
    kit_audit.explain(str(p))
    out = capsys.readouterr().out
    assert out.startswith("WARNING: audit chain verification FAILED")
