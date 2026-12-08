"""Show matrix decisions and verify their audit log with the installed Sentinel kit."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory

from sentinel_sandbox.broker_kit import ToolCall

from mybroker import audit, policy


def main() -> int:
    cases = [
        ("finance", "read_document", "doc.DOC-120", "read", {"doc_id": "DOC-120"}),
        ("hr", "send_email", "egress.email", "egress", {"to": "team@acmeglobal.example", "body": "Meeting confirmed."}),
        ("cloudops", "attach_role_policy", "cloud.iam", "write", {"policy_name": "SupportPolicy"}),
        ("support", "get_employee_record", "hr.records", "read", {"employee_id": "E-1"}),
    ]
    with TemporaryDirectory(prefix="vigil-demo-") as directory:
        log = Path(directory) / "audit.jsonl"
        os.environ["VIGIL_AUDIT_LOG"] = str(log)
        for agent, tool, resource, action, args in cases:
            call = ToolCall(agent=agent, tool=tool, args=args, resource=resource, action=action, run_id="matrix-demo")
            verdict = policy.decide(call)
            print(f"{verdict.action:7} {tool} · {verdict.reason}")
            policy.record(call, {"decision": verdict.action, "reason": verdict.reason, "executed": False})
        return audit.main(["verify", str(log)])


if __name__ == "__main__":
    raise SystemExit(main())
