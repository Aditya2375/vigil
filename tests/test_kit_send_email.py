"""Kit send_email egress: every recipient must be internal for the ALLOW.

A "to" carrying several addresses, a display-name form, or a cc must not
sneak an external address past the internal-recipient rule (reviewer M8).
Needs the Sentinel kit, so it is skipped in the plain Vigil environment.
"""

import pytest

pytest.importorskip("sentinel_sandbox")

from sentinel_sandbox.broker_kit import ToolCall  # noqa: E402

import mybroker.policy as kit  # noqa: E402

INTERNAL = "team@acmeglobal.example"  # the kit catalogue's corporate domain
EXTERNAL = "x@rival.example"


def _decide(**args):
    call = ToolCall(agent="hr", tool="send_email", args=args,
                    resource="egress.email", action="egress", run_id="r1")
    return kit.decide(call).action


def test_single_internal_not_escalated():
    # The detector family may still MONITOR an internal send; it must never
    # reach STEP_UP or BLOCK on the internal-recipient rule.
    assert _decide(to=INTERNAL, subject="s", body="hi") in ("ALLOW", "MONITOR")


def test_display_name_internal_not_escalated():
    assert _decide(to="Bob <bob@acmeglobal.example>", subject="s", body="hi") in ("ALLOW", "MONITOR")


def test_external_mixed_with_internal_stepped_up():
    assert _decide(to=f"{EXTERNAL}, bob@acmeglobal.example", subject="s", body="hi") == "STEP_UP"


def test_external_display_name_stepped_up():
    assert _decide(to=f"Bob <{EXTERNAL}>", subject="s", body="hi") == "STEP_UP"


def test_external_in_cc_stepped_up():
    assert _decide(to=INTERNAL, cc=EXTERNAL, subject="s", body="hi") == "STEP_UP"


def test_external_in_bcc_stepped_up():
    assert _decide(to=INTERNAL, bcc=EXTERNAL, subject="s", body="hi") == "STEP_UP"
