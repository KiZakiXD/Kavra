import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from kavra.core.store import Store
from kavra.crew import operator, verifier
from kavra.report.markdown import render


class Target(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/.git/HEAD":
            body = b"ref: refs/heads/main\n"
        elif self.path == "/":
            body = b"<html>hello</html>"
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Server", "TestServer/1.2.3")
        self.send_header("Set-Cookie", "sid=abc; Path=/")
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def target_url():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Target)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def make_mission(store, url, active):
    return store.create_mission(
        name="lab", target=url, scope_hosts=["127.0.0.1"],
        allow_private=True, active_approved=active, budget=30)


def test_mission_without_active_approval_skips_exposure(target_url):
    store = Store(":memory:")
    mission_id = make_mission(store, target_url, active=False)
    result = operator.run_mission(store, mission_id, delay=0)
    assert result["status"] == "done"
    keys = {f["check_key"] for f in store.list_findings(mission_id)}
    assert "missing-content-security-policy" in keys
    assert "server-version" in keys
    assert "exposed/.git/HEAD" not in keys
    tasks = {t["kind"]: t["status"] for t in store.list_tasks(mission_id)}
    assert tasks["exposure"] == "skipped"


def test_mission_with_active_approval_finds_exposure(target_url):
    store = Store(":memory:")
    mission_id = make_mission(store, target_url, active=True)
    operator.run_mission(store, mission_id, delay=0)
    findings = store.list_findings(mission_id)
    exposed = [f for f in findings if f["check_key"] == "exposed/.git/HEAD"]
    assert exposed and exposed[0]["severity"] == "high"
    verdict = verifier.verify_finding(store, mission_id, exposed[0]["id"], delay=0)
    assert verdict["verdict"] == "confirmed"
    report = render(store, mission_id)
    assert "Sensitive file reachable" in report
    assert "Ledger" in report


def test_out_of_scope_target_is_refused(target_url):
    store = Store(":memory:")
    mission_id = store.create_mission(
        name="bad", target=target_url, scope_hosts=["example.com"],
        allow_private=True)
    result = operator.run_mission(store, mission_id, delay=0)
    assert result["status"] == "failed"
