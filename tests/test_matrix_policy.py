"""settings.matrix in policy.yaml: validation and hot-reload of the evidence matrix."""
from pathlib import Path

import pytest

from broker import matrix as m
from mybroker.policy_store import PolicyError, parse_policy


def policy_text(extra=""):
    return "version: 1\nsettings:\n  matrix:\n" + extra


def test_default_policy_file_parses_and_matches_defaults():
    p = parse_policy(Path("mybroker/policy.yaml").read_text())
    assert p.settings.matrix["grid"] == m.DEFAULTS["grid"]
    assert p.settings.matrix["block_when_families"] == 2


def test_edited_grid_changes_the_next_decision():
    p = parse_policy(policy_text("    grid:\n      egress: [ALLOW, ALLOW, STEP_UP, BLOCK]\n"))
    cfg = m.Config.build(p.settings.matrix)
    facts = m.Facts(tool="send_email", action="egress", args={"to": "p@vendor.example", "body": "hi"},
                    session={}, corp_domain="acme.example")
    assert m.evaluate(facts, cfg).verdict == "ALLOW"


@pytest.mark.parametrize("bad,why", [
    ("    grid:\n      write: [ALLOW, STEP_UP, MONITOR, BLOCK]\n", "milder"),
    ("    grid:\n      write: [ALLOW, MONITOR, STEP_UP, STEP_UP]\n", "BLOCK"),
    ("    grid:\n      write: [ALLOW, MONITOR]\n", "exactly 4"),
    ("    grid:\n      write: [ALLOW, MAYBE, STEP_UP, BLOCK]\n", "MAYBE"),
    ("    grid:\n      sideways: [ALLOW, MONITOR, STEP_UP, BLOCK]\n", "unknown key"),
    ("    block_when_familes: 2\n", "unknown key"),
    ("    score_nudge_at: 0\n", "1 to 100"),
    ("    high_impact_tools: '('\n", "regular expression"),
    ("    payment_on_record_when_tainted: ALLOW\n", "MONITOR or STEP_UP"),
    ("    signal_levels: {leak.encoded: 3}\n", "reserved"),
    ("    run_limits: {egres: 5}\n", "run_limits"),
    ("    run_limits: {egress: -1}\n", "run_limits"),
])
def test_bad_matrix_edits_are_rejected(bad, why):
    with pytest.raises(PolicyError) as e:
        parse_policy(policy_text(bad))
    assert why in str(e.value)
