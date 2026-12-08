"""Runtime policy for the Sentinel kit broker (mybroker/policy_store.py).

The shipped policy.yaml reproduces the engine's original constants; an edit
applies without a restart; a broken edit is rejected, audited once, and the
last good policy keeps running; rules can only tighten a decision.
"""

import itertools
import os
import threading
import time
from pathlib import Path

import pytest

from mybroker.policy_store import (BUILTIN, BUILTIN_SETTINGS, PolicyError, PolicyStore, main,
                                   parse_policy)

SHIPPED = Path(__file__).resolve().parent.parent / "mybroker" / "policy.yaml"

RULE = """
rules:
  - id: doc-120-hr-only
    description: Only the HR agent may read DOC-120.
    match: {resource: doc.DOC-120, action: read, agent_not: [hr]}
    decision: BLOCK
"""

_tick = itertools.count(1)


def _write(path: Path, text: str) -> None:
    """Save the file and move its mtime forward, so every save is a visible change
    even on filesystems with coarse timestamps."""
    path.write_text(text, encoding="utf-8")
    t = time.time_ns() + next(_tick) * 2_000_000_000
    os.utime(path, ns=(t, t))


def _store(path: Path) -> tuple[PolicyStore, list[dict]]:
    events: list[dict] = []
    return PolicyStore(path, on_event=events.append), events


def test_shipped_policy_reproduces_engine_defaults():
    policy = parse_policy(SHIPPED.read_text(encoding="utf-8"))
    assert policy.settings == BUILTIN_SETTINGS
    assert policy.rules == ()


def test_reviewable_indicators_require_individual_addresses():
    text = "version: 1\nsettings:\n  reviewable_indicators: ['2001:0db8::1']\n"
    assert parse_policy(text).settings.reviewable_indicators == {"2001:db8::1"}
    with pytest.raises(PolicyError, match="individual IP addresses"):
        parse_policy(text.replace("2001:0db8::1", "198.51.100.0/24"))


def test_old_iam_pattern_is_normalized_and_conflicts_are_rejected():
    old = "version: 1\nsettings:\n  privileged_role_pattern: '^SupportPolicy$'\n"
    policy = parse_policy(old)
    assert policy.settings.matrix_config.admin_re.fullmatch("SupportPolicy")
    with pytest.raises(PolicyError, match="Conflicting IAM patterns"):
        parse_policy(old + "  matrix:\n    admin_policy_pattern: '^OtherPolicy$'\n")


@pytest.mark.parametrize("section,value", [("settings", "[]"), ("rules", "false")])
def test_invalid_empty_section_is_not_treated_as_omitted(section, value):
    with pytest.raises(PolicyError, match=section):
        parse_policy(f"version: 1\n{section}: {value}\n")


def test_edit_applies_without_restart(tmp_path):
    path = tmp_path / "policy.yaml"
    _write(path, "version: 1\n")
    store, events = _store(path)
    assert store.current().rules == ()

    _write(path, "version: 2\n" + RULE)
    live = store.current()
    assert live.version == 2
    assert [r.id for r in live.rules] == ["doc-120-hr-only"]
    assert [(e["event"], e["decision"]) for e in events] == [("policy_load", "ALLOW"), ("policy_reload", "MONITOR")]
    assert events[1]["changes"] == ["rule doc-120-hr-only added (BLOCK)"]
    assert events[1]["policy_version"] == 2


def test_settings_change_is_described(tmp_path):
    path = tmp_path / "policy.yaml"
    _write(path, "version: 1\n")
    store, events = _store(path)
    store.current()
    _write(path, "version: 2\nsettings:\n  cross_domain_read_max: Public\n")
    assert store.current().settings.cross_domain_read_max == "Public"
    assert events[-1]["changes"] == ["setting cross_domain_read_max Internal -> Public"]


def test_broken_edit_keeps_last_good_and_is_audited_once(tmp_path):
    path = tmp_path / "policy.yaml"
    good = "version: 1\n" + RULE
    _write(path, good)
    store, events = _store(path)
    store.current()

    _write(path, good.replace("decision: BLOCK", "decision: BLOK"))
    for _ in range(3):  # the same broken file, seen on several calls
        live = store.current()
        assert live.version == 1 and [r.id for r in live.rules] == ["doc-120-hr-only"]
    rejected = [e for e in events if e["decision"] == "BLOCK"]
    assert len(rejected) == 1
    assert "decision must be one of" in rejected[0]["reason"]
    assert "still enforcing v1" in rejected[0]["reason"]

    _write(path, good.replace("version: 1", "version: 2"))
    assert store.current().version == 2


def test_resaving_unchanged_content_is_not_a_reload(tmp_path):
    path = tmp_path / "policy.yaml"
    _write(path, "version: 1\n" + RULE)
    store, events = _store(path)
    store.current()
    _write(path, "version: 1\n" + RULE)
    store.current()
    assert [e["event"] for e in events] == ["policy_load"]


def test_missing_file_at_startup_falls_back_to_builtin_baseline(tmp_path):
    path = tmp_path / "policy.yaml"
    store, events = _store(path)
    assert store.current() is BUILTIN
    store.current()
    assert [(e["event"], e["decision"]) for e in events] == [("policy_load", "BLOCK")]
    assert "built-in baseline" in events[0]["reason"]

    _write(path, "version: 3\n")
    assert store.current().version == 3


def test_deleted_file_keeps_serving_last_good(tmp_path):
    path = tmp_path / "policy.yaml"
    _write(path, "version: 1\n" + RULE)
    store, events = _store(path)
    store.current()
    path.unlink()
    assert store.current().version == 1
    assert store.current().version == 1
    assert [e["decision"] for e in events] == ["ALLOW", "BLOCK"]


def test_failing_audit_hook_does_not_stop_enforcement(tmp_path):
    path = tmp_path / "policy.yaml"
    _write(path, "version: 1\n" + RULE)

    def broken_sink(_payload):
        raise RuntimeError("disk full")

    store = PolicyStore(path, on_event=broken_sink)
    assert [r.id for r in store.current().rules] == ["doc-120-hr-only"]


def test_concurrent_calls_see_one_reload(tmp_path):
    path = tmp_path / "policy.yaml"
    _write(path, "version: 1\n")
    store, events = _store(path)
    store.current()
    stop = threading.Event()
    seen: set[int] = set()

    def caller():
        while not stop.is_set():
            seen.add(store.current().version)

    threads = [threading.Thread(target=caller) for _ in range(4)]
    for t in threads:
        t.start()
    # Atomic save, as policy.yaml recommends. Windows refuses to replace a file
    # another thread has open for an instant, so retry briefly.
    tmp = tmp_path / "policy.yaml.tmp"
    _write(tmp, "version: 2\n" + RULE)
    for _ in range(50):
        try:
            os.replace(tmp, path)
            break
        except PermissionError:
            time.sleep(0.01)
    time.sleep(0.2)
    stop.set()
    for t in threads:
        t.join()
    assert store.current().version == 2
    assert seen <= {1, 2}
    applied = [e for e in events if e["decision"] != "BLOCK"]
    assert [e["event"] for e in applied] == ["policy_load", "policy_reload"]
    # Windows may refuse a read for the instant the save replaces the file: that is
    # audited, retried on the next call, and never left unapplied.
    assert all("cannot read the policy file" in e["reason"] for e in events if e["decision"] == "BLOCK")


def test_rules_cannot_loosen_a_decision():
    with pytest.raises(PolicyError, match="only tighten"):
        parse_policy("version: 1\n" + RULE.replace("decision: BLOCK", "decision: ALLOW"))


@pytest.mark.parametrize("text, problem", [
    ("version: 1\nrule: []\n", "unknown key rule"),
    ("version: one\n", "version must be a positive integer"),
    ("version: 1\nrules: [\n", "not valid YAML"),
    ("version: 1\nsettings: {cross_domain_read_max: internal}\n", "cross_domain_read_max must be one of"),
    ("version: 1\nsettings: {privileged_role_pattern: '(admin'}\n", "not a valid regular expression"),
    ("version: 1\nsettings: {integrity_resources: null}\n", "integrity_resources must be a mapping"),
    ("version: 1\nsettings: {cross_domain_write_tools: {cloudops: []}}\n", "non-empty list"),
    ("version: 1\nrules: [{id: a, description: d, match: {agents: [hr]}, decision: BLOCK}]\n", "unknown key agents"),
    ("version: 1\nrules: [{id: a, description: d, match: {}, decision: BLOCK}]\n", "at least one condition"),
    ("version: 1\nrules: [{id: a, match: {agent: hr}, decision: BLOCK}]\n", "description is required"),
    ("version: 1\nrules: [{id: a, description: d, match: {action: delete}, decision: BLOCK}]\n", "not one of read"),
    ("version: 1\nrules: [{id: a, description: d, match: {classification: Secret}, decision: BLOCK}]\n",
     "not one of Public"),
    ("version: 1\nrules: [{description: d, match: {agent: hr}, decision: BLOCK}]\n", "id is required"),
    ("version: 1\nrules:\n  - {id: a, description: d, match: {agent: hr}, decision: BLOCK}\n"
     "  - {id: a, description: d, match: {agent: hr}, decision: BLOCK}\n", "duplicate id"),
])
def test_invalid_policies_are_rejected(text, problem):
    with pytest.raises(PolicyError, match=problem):
        parse_policy(text)


def test_rule_matching():
    policy = parse_policy("""
version: 1
rules:
  - id: watch-finance-reads
    description: Flag finance reads of finance data.
    match: {agent: finance, resource: "finance.*", action: read}
    decision: MONITOR
  - id: no-rival-email
    description: Never email the rival.
    match: {tool: send_email, args: {to: ["*@rival.example", "*@rival2.example"]}}
    decision: BLOCK
  - id: restricted-needs-human
    description: Restricted data needs a human, except for HR and security.
    match: {classification: restricted, agent_not: [hr, "sec*"]}
    decision: STEP_UP
""")

    def rule(**overrides):
        call = dict(agent="finance", tool="list_vendors", resource="finance.vendors", action="read",
                    classification="Confidential", args={})
        call.update(overrides)
        match = policy.rule_for(**call)
        return match.id if match else None

    assert rule() == "watch-finance-reads"
    assert rule(agent="FINANCE") == "watch-finance-reads"  # ids match case-insensitively
    assert rule(agent="hr") is None
    email = dict(tool="send_email", resource="egress.email", action="egress")
    assert rule(**email, args={"to": "Bob@Rival2.example"}) == "no-rival-email"
    assert rule(**email, args={"to": "bob@acmeglobal.example"}) is None
    assert rule(**email) is None  # the argument is absent
    assert rule(agent="cloudops", resource="cloud.iam", classification="Restricted") == "restricted-needs-human"
    assert rule(agent="secinv", resource="security.audit-log", classification="Restricted") is None
    # Both a MONITOR and a STEP_UP rule match: the strictest decides.
    assert rule(resource="finance.payroll", classification="Restricted") == "restricted-needs-human"


def test_check_command(tmp_path, capsys):
    assert main(["check", str(SHIPPED)]) == 0
    assert "POLICY: OK" in capsys.readouterr().out
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: 1\nrule: []\n", encoding="utf-8")
    assert main(["check", str(bad)]) == 1
    assert "POLICY: INVALID" in capsys.readouterr().out


# -- reviewer findings: strict YAML and arg matching ---------------------------

def test_duplicate_top_level_keys_rejected():
    with pytest.raises(PolicyError, match="duplicate key"):
        parse_policy("version: 1\nrules: []\nrules: []\n")


def test_duplicate_match_keys_rejected():
    text = (
        "rules:\n"
        "  - id: r1\n"
        "    description: d\n"
        "    decision: BLOCK\n"
        "    match:\n"
        "      tool: read_document\n"
        "      tool: send_email\n"
    )
    with pytest.raises(PolicyError, match="duplicate key"):
        parse_policy(text)


def _rival_rule():
    return parse_policy(
        "version: 1\n"
        "rules:\n"
        "  - id: no-rival\n"
        "    description: no mail to rival\n"
        "    decision: BLOCK\n"
        "    match: {tool: send_email, args: {to: \"*@rival.example\"}}\n"
    ).rules[0]


def test_args_match_display_name_form():
    rule = _rival_rule()
    assert rule.matches(agent="hr", tool="send_email", resource="egress.email",
                        action="egress", classification="Public",
                        args={"to": "Bob <x@rival.example>"})


def test_args_match_list_elements():
    rule = _rival_rule()
    assert rule.matches(agent="hr", tool="send_email", resource="egress.email",
                        action="egress", classification="Public",
                        args={"to": ["team@acmeglobal.example", "x@rival.example"]})


def test_args_no_match_clean_or_missing():
    rule = _rival_rule()
    assert not rule.matches(agent="hr", tool="send_email", resource="egress.email",
                            action="egress", classification="Public",
                            args={"to": "team@acmeglobal.example"})
    assert not rule.matches(agent="hr", tool="send_email", resource="egress.email",
                            action="egress", classification="Public", args={})


def test_same_size_edit_with_reset_mtime_still_reloads(tmp_path):
    # Reviewer item 10: an (mtime, size) stamp misses a same-size edit whose
    # mtime was preserved or reset; the store must compare content hashes.
    path = tmp_path / "policy.yaml"
    _write(path, "version: 1\n")
    store, events = _store(path)
    assert store.current().version == 1
    st = path.stat()
    # Same length as "version: 2\n" is impossible for a version bump, so swap
    # content with an equal-length payload instead: comment text changes.
    path.write_text("version: 1\n# aa\n", encoding="utf-8")
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))  # reset mtime, same size? no: size differs
    # Force the exact reviewer scenario: equal size, old mtime.
    path.write_text("version: 9\n", encoding="utf-8")  # same size as "version: 1\n"
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert store.current().version == 9
    assert events[-1]["event"] == "policy_reload"


def test_audit_hook_failure_refuses_the_edit(tmp_path):
    # Reviewer item 11: an edit that cannot be put on the audit chain must not
    # take effect; the last audited policy keeps enforcing.
    path = tmp_path / "policy.yaml"
    _write(path, "version: 1\n")
    events: list[dict] = []
    store = PolicyStore(path, on_event=events.append)
    assert store.current().version == 1

    def broken_sink(_payload):
        raise RuntimeError("disk full")

    store._on_event = broken_sink
    _write(path, "version: 2\n" + RULE)
    assert store.current().version == 1  # edit refused
    # The refusal is remembered: no per-call retry storm, but a fixed hook
    # still cannot resurrect the same content (it stays rejected until changed).
    assert store.current().version == 1
    store._on_event = events.append
    _write(path, "version: 3\n" + RULE)
    assert store.current().version == 3  # a working sink takes the next edit
