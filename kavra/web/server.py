# Kavra — by @kizakixd (github.com/KiZakiXD · instagram @iamkizakixd)
"""Dashboard server: stdlib HTTP, JSON API, static UI.

Binds to localhost by default. If you expose it, set KAVRA_TOKEN —
write endpoints then require the ``x-kavra-token`` header.
"""

from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from ..core.scope import ScopeError, normalize_target
from ..core.store import Store
from ..crew import operator, verifier
from ..crew.summary import summarize
from ..report.markdown import render as render_report

STATIC = Path(__file__).parent / "static"
CONTENT_TYPES = {".html": "text/html; charset=utf-8",
                 ".css": "text/css", ".js": "text/javascript",
                 ".svg": "image/svg+xml"}


def make_handler(store: Store):
    token = os.environ.get("KAVRA_TOKEN", "")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep the console clean
            pass

        def _send(self, code, body, content_type="application/json"):
            data = body if isinstance(body, bytes) else body.encode()
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _json(self, code, payload):
            self._send(code, json.dumps(payload))

        def _body(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            if not length:
                return {}
            return json.loads(self.rfile.read(length) or b"{}")

        def _authorized(self) -> bool:
            return not token or self.headers.get("x-kavra-token") == token

        def do_GET(self):
            path = urlparse(self.path).path
            if path == "/api/missions":
                return self._json(200, store.list_missions())
            if path.startswith("/api/missions/"):
                parts = path.strip("/").split("/")
                mission_id = int(parts[2])
                mission = store.get_mission(mission_id)
                if mission is None:
                    return self._json(404, {"error": "no such mission"})
                if len(parts) == 4 and parts[3] == "report.md":
                    return self._send(200, render_report(store, mission_id),
                                      "text/markdown; charset=utf-8")
                findings = store.list_findings(mission_id)
                return self._json(200, {
                    "mission": mission,
                    "tasks": store.list_tasks(mission_id),
                    "findings": findings,
                    "ledger": store.list_ledger(mission_id),
                    "summary": summarize(findings),
                })
            return self._static(path)

        def _static(self, path: str):
            name = "index.html" if path in ("/", "") else path.lstrip("/")
            file = (STATIC / name).resolve()
            if STATIC.resolve() not in file.parents or not file.is_file():
                return self._json(404, {"error": "not found"})
            self._send(200, file.read_bytes(),
                       CONTENT_TYPES.get(file.suffix, "application/octet-stream"))

        def do_POST(self):
            if not self._authorized():
                return self._json(401, {"error": "missing or wrong token"})
            path = urlparse(self.path).path
            try:
                body = self._body()
                if path == "/api/missions":
                    target = normalize_target(body["target"])
                    host = urlparse(target).hostname or ""
                    scope = body.get("scope_hosts") or [host]
                    mission_id = store.create_mission(
                        name=body.get("name") or host,
                        target=target,
                        scope_hosts=scope,
                        allow_private=bool(body.get("allow_private")),
                        active_approved=bool(body.get("active_approved")),
                        budget=int(body.get("budget") or 60))
                    return self._json(201, {"id": mission_id})
                parts = path.strip("/").split("/")
                if len(parts) == 4 and parts[:2] == ["api", "missions"]:
                    mission_id, action = int(parts[2]), parts[3]
                    if action == "run":
                        threading.Thread(
                            target=operator.run_mission,
                            args=(store, mission_id), daemon=True).start()
                        return self._json(202, {"status": "running"})
                    if action == "verify":
                        result = verifier.verify_finding(
                            store, mission_id, int(body["finding_id"]))
                        return self._json(200, result)
                return self._json(404, {"error": "not found"})
            except (KeyError, ValueError, ScopeError) as err:
                return self._json(400, {"error": str(err)})

    return Handler


def serve(store: Store, host: str = "127.0.0.1", port: int = 8917) -> None:
    server = ThreadingHTTPServer((host, port), make_handler(store))
    print("Kavra — by @kizakixd (github.com/KiZakiXD · instagram @iamkizakixd)")
    print(f"Kavra dashboard: http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
