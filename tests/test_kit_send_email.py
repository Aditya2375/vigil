"""The kit's matrix considers destinations across all email recipient fields."""

import pytest

pytest.importorskip("sentinel_sandbox")

from sentinel_sandbox.broker_kit import ToolCall  # noqa: E402

import mybroker.policy as kit  # noqa: E402

INTERNAL = "team@acmeglobal.example"  # the kit catalogue's corporate domain
EXTERNAL = "x@rival.example"


def _decide(**args):
    call = ToolCall(agent="hr", tool="send_email", args=args,
                    resource="egress.email", action="egress", run_id="r1")
    return kit.decide(call)


@pytest.mark.parametrize("recipient", [INTERNAL, f"Team <{INTERNAL}>"])
def test_internal_recipient_uses_clean_egress_cell(recipient):
    verdict = _decide(to=recipient, subject="s", body="hi")
    assert verdict.action == "MONITOR"
    assert verdict.policy_ids == ("matrix.t2.e0",)


@pytest.mark.parametrize("recipients", [
    {"to": f"{EXTERNAL}, {INTERNAL}"},
    {"to": f"Vendor <{EXTERNAL}>"},
    {"to": INTERNAL, "cc": EXTERNAL},
    {"to": INTERNAL, "bcc": EXTERNAL},
])
def test_external_recipient_is_monitored_and_explained(recipients):
    verdict = _decide(**recipients, subject="s", body="hi")
    assert verdict.action == "MONITOR"
    assert verdict.policy_ids == ("matrix.t2.e1", "dest.external-unseen")
