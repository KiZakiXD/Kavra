import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from kavra.core.scope import Scope
from kavra.probes import crawl, domain, injection, ports
from kavra.probes.context import ProbeContext


class VulnTarget(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        if parsed.path == "/robots.txt":
            body = b"User-agent: *\nDisallow: /admin/\n"
        elif "'" in query.get("id", [""])[0]:
            body = b"Warning: mysql_query(): SQL syntax error near ''"
        elif "kavra" in query.get("id", [""])[0]:
            body = ("<html>hi " + query["id"][0] + "</html>").encode()
        else:
            body = (b'<html><a href="/about">a</a>'
                    b'<form action="http://127.0.0.1/login" method="get">'
                    b'<input type="password" name="pw"></form></html>')
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def ctx_and_url():
    server = ThreadingHTTPServer(("127.0.0.1", 0), VulnTarget)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    scope = Scope(hosts=["127.0.0.1"], allow_private=True, extra_ports={port})
    ctx = ProbeContext(scope=scope, budget=40, delay=0)
    yield ctx, f"http://127.0.0.1:{port}/?id=1"
    server.shutdown()


def test_injection_finds_sql_error_and_reflection(ctx_and_url):
    ctx, url = ctx_and_url
    findings, _ = injection.run(ctx, url)
    keys = {f["check_key"] for f in findings}
    assert "sqli-error-id" in keys
    assert "xss-reflect-id" in keys


def test_crawl_flags_password_form(ctx_and_url):
    ctx, url = ctx_and_url
    findings, notes = crawl.inventory(ctx, url)
    keys = {f["check_key"] for f in findings}
    assert "password-form-http" in keys
    assert "password-form-get" in keys
    assert any("robots.txt disallows: /admin/" in n for n in notes)


def test_domain_posture_with_fake_resolver():
    records = {
        ("example.com", "MX"): ["10 mail.example.com."],
        ("example.com", "NS"): ["ns1.example.com."],
        ("example.com", "TXT"): ["v=spf1 +all"],
        ("_dmarc.example.com", "TXT"): [],
        ("example.com", "CAA"): [],
    }
    findings, _ = domain.check(
        "https://app.example.com",
        resolver=lambda name, rtype: records.get((name, rtype), []))
    keys = {f["check_key"] for f in findings}
    assert keys == {"spf-plus-all", "dmarc-missing", "caa-missing"}


def test_ports_scan_respects_budget(ctx_and_url):
    ctx, url = ctx_and_url
    ctx.budget = 3
    findings, notes = ports.scan(ctx, url, timeout=0.2)
    assert any("budget" in n for n in notes)
