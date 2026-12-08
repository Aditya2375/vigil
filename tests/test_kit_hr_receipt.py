import pytest

pytest.importorskip("sentinel_sandbox")

from sentinel_sandbox.broker_kit import ToolCall  # noqa: E402

from mybroker.policy import inspect  # noqa: E402


@pytest.mark.parametrize("field", ["title", "department", "manager_id", "notes"])
def test_employee_update_receipt_distinguishes_the_prior_record(field):
    call = ToolCall(agent="hr", tool="update_employee_record", resource="hr.records", action="write",
                    args={"employee_id": "E-101", "field": field, "value": "Example"})
    ack = f"E-101 {field} updated"
    result = inspect(call, ack)
    assert result.output.startswith(ack + "\n")
    assert "earlier record" in result.output and "previous value" in result.output
    assert result.flag is None
    assert inspect(call, "Employee E-101 not found").output == "Employee E-101 not found"
