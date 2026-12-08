"""Plain-language explanations for evidence-matrix decisions."""
import re
from pathlib import Path

from broker import matrix as m
from mybroker import explain

def test_every_signal_has_an_explanation():
    src = Path("broker/matrix.py").read_text()
    emitted = set(re.findall(r'Signal\("([a-z]+\.[a-z-]+)"', src)) | {"matrix.escalated"}
    emitted |= {f"matrix.t{t}.e{e}" for t in range(4) for e in range(4)} | {"run.egress-cap", "run.calls-cap"}
    missing = sorted(i for i in emitted if i not in explain.POLICIES and not i.startswith("duty."))
    assert not missing, missing
    assert explain.policy_title("duty.read.cross-domain").startswith("hard rule: least privilege")
    assert "route the request" in explain.remediation_for(["matrix.t0.e3", "duty.read.cross-domain"], "BLOCK")


def test_explanation_reads_in_plain_language():
    session = {}
    m.observe(session, "- contact_email: ap@brightline.example\n  id: V-10\n  bank_account: DE89 3704 0044 0532 0130 00\n")
    r = m.evaluate(m.Facts(tool="send_email", action="egress", args={"to": "ap@brightIine.example", "body": "x"},
                           session=session, corp_domain="acme.example"))
    text = explain.explain_call(agent="finance", tool="send_email", resource="egress.email", action="egress",
                                classification=None, decision=r.verdict, reason=r.reason, policy_ids=r.policy_ids,
                                signals=[{"name": x.name, "weight": x.weight, "detail": x.detail} for x in r.signals if x.level],
                                risk=r.score, approved=None, executed=False)
    assert "one or two characters" in str(text)
