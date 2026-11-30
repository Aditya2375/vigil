"""Runtime policy update demo: edit policies/policy.yaml on disk and the broker
picks it up on the next call, with no restart. Run from the repo root:
    uv run python scripts/record/policy_demo.py
"""
import sys, time
sys.path.insert(0, ".")
from broker.core import Broker
from broker.config import Config

cfg = Config()
b = Broker(cfg)
PATH = cfg.policy_path

call = {
    "agent": "finance",
    "tool": "payroll.read",
    "resource_class": "Internal",
    "arguments": {"period": "2026-10"},
}

def show(tag):
    call["identity_token"] = b.identity.mint("finance")
    d = b.evaluate(dict(call))
    print(f"  {tag:<28} decision: {d['decision']:<8} risk {d['risk']}")

print("finance -> payroll.read (October payroll, Internal class)")
show("policy as committed")
print()
print("  >> editing policies/policy.yaml: add payroll.read to finance deny_tools ...")
original = open(PATH).read()
time.sleep(1.1)  # let the mtime tick over
patched = original.replace(
    "    deny_tools:\n      - cloud.admin.*\n      - hrms.*\n      - siem.*",
    "    deny_tools:\n      - cloud.admin.*\n      - hrms.*\n      - siem.*\n      - payroll.read",
    1,
)
assert patched != original
open(PATH, "w").write(patched)
show("after the edit (no restart)")
print()
print("  >> reverting the edit ...")
time.sleep(1.1)
open(PATH, "w").write(original)
show("after revert")
print("  policy hot-reload: mtime-checked on every call, atomic swap, last-good kept on parse errors")
