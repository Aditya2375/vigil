"""Dashboard HTTP server: incremental record API, caching and request guards."""

import http.client
import json
import threading
from http.server import ThreadingHTTPServer

import pytest

from dashboard import server
from mybroker.audit import AuditLog
from mybroker.policy_store import PolicyStore


@pytest.fixture
def dash(tmp_path, monkeypatch):
    log = tmp_path / "audit.jsonl"
    monkeypatch.setenv("VIGIL_AUDIT_KEY", "dashboard-test-key")
    audit = AuditLog(str(log))
    for i in range(5):
        audit.write(run_id="test", agent="a", tool="t", decision="MONITOR", reason="matrix verdict",
                    risk_score=i, policy_ids=["matrix.t2.e1"], signals=[{"name": "dest.external-unseen"}])
    policy = tmp_path / "policy.yaml"
    policy.write_text(server.MATRIX_POLICY.read_text())

    class H(server.Handler):
        pass
    H.log_path, H.policy_path, H.allow_edit, H.bind_host = str(log), str(policy), True, "127.0.0.1"
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1], audit, log, policy
    srv.shutdown()


def _req(port, method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    data = r.read()
    c.close()
    return r.status, dict(r.getheaders()), data


def _get_json(port, path):
    status, _h, data = _req(port, "GET", path)
    assert status == 200
    return json.loads(data)


def test_records_without_after_keeps_list_shape(dash):
    port, *_ = dash
    recs = _get_json(port, "/api/records")
    assert isinstance(recs, list) and len(recs) == 5
    assert recs[0]["decision"] == "MONITOR" and recs[0]["policy_ids"] == ["matrix.t2.e1"]


def test_incremental_fetch_returns_only_new_records(dash):
    port, audit, _log, _p = dash
    first = _get_json(port, "/api/records?after=0")
    assert first["offset"] == 0 and len(first["records"]) == 5
    head = first["records"][-1]["chain_hash"]
    audit.write(run_id="test", agent="a", tool="t", decision="BLOCK", reason="matrix verdict", risk_score=99)
    nxt = _get_json(port, f"/api/records?after=5&head={head}")
    assert nxt["offset"] == 5 and [r["risk_score"] for r in nxt["records"]] == [99]
    assert nxt["total"] == 6


def test_incremental_fetch_restarts_when_log_rewritten_or_shrunk(dash):
    port, _audit, log, _p = dash
    assert _get_json(port, "/api/records?after=99")["offset"] == 0          # shrank
    lines = log.read_text().splitlines()
    tampered = json.loads(lines[-1])
    head = tampered["chain_hash"]
    tampered["chain_hash"] = "0" * 64
    lines[-1] = json.dumps(tampered)
    log.write_text("\n".join(lines) + "\n")
    out = _get_json(port, f"/api/records?after=5&head={head}")
    assert out["offset"] == 0 and len(out["records"]) == 5                   # rewritten


def test_records_since_unit():
    recs = [{"chain_hash": "a"}, {"chain_hash": "b"}, {"chain_hash": "c"}]
    assert server.records_since(recs, 2, "b")["records"] == [{"chain_hash": "c"}]
    assert server.records_since(recs, 2, "x")["offset"] == 0
    assert server.records_since(recs, 3, None)["records"] == []
    assert server.records_since(recs, -1, None)["offset"] == 0


def test_html_has_security_headers(dash):
    port, *_ = dash
    status, headers, body = _req(port, "GET", "/")
    assert status == 200 and b"<!DOCTYPE html>" in body
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Content-Type-Options"] == "nosniff"


def test_foreign_host_header_is_refused(dash):
    port, *_ = dash
    status, _h, _b = _req(port, "GET", "/api/records", headers={"Host": "attacker.example:8080"})
    assert status == 403
    for ok in (f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"):
        assert _req(port, "GET", "/api/records", headers={"Host": ok})[0] == 200


def test_policy_write_requires_json_and_same_origin(dash):
    port, _a, _l, policy = dash
    original = policy.read_text()
    body = json.dumps({"text": original})
    # cross-site form post (text/plain needs no preflight)
    assert _req(port, "POST", "/api/policy", body, {"Content-Type": "text/plain"})[0] == 403
    # JSON but from another origin
    assert _req(port, "POST", "/api/policy", body, {"Content-Type": "application/json",
                                                     "Origin": "http://evil.example"})[0] == 403
    # same-origin JSON is accepted
    status, _h, data = _req(port, "POST", "/api/policy", body,
                            {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"})
    assert status == 200 and json.loads(data)["ok"] is True


def test_dashboard_policy_save_uses_live_matrix_schema(dash):
    port, _, _, policy = dash
    events = []
    store = PolicyStore(policy, on_event=events.append)
    assert store.current().settings.matrix["grid"]["egress"][0] == "MONITOR"
    original = _get_json(port, "/api/policy")["text"]
    headers = {"Content-Type": "application/json"}
    invalid = original.replace("egress:      [MONITOR, MONITOR, STEP_UP, BLOCK]",
                               "egress:      [MONITOR, MONITOR, STEP_UP, ALLOW]")
    assert _req(port, "POST", "/api/policy", json.dumps({"text": invalid}), headers)[0] == 400
    assert policy.read_text() == original

    valid = original.replace("egress:      [MONITOR, MONITOR, STEP_UP, BLOCK]",
                             "egress:      [ALLOW, MONITOR, STEP_UP, BLOCK]")
    assert _req(port, "POST", "/api/policy", json.dumps({"text": valid}), headers)[0] == 200
    assert store.current().settings.matrix["grid"]["egress"][0] == "ALLOW"
    assert events[-1]["changes"] == ["setting matrix changed"]
    assert _get_json(port, "/api/verify")["ok"] is True
