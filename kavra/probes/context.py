# Kavra — by @kizakixd (github.com/KiZakiXD · instagram @iamkizakixd)
"""Shared probe context: budget, pacing, and the guarded fetcher."""

from __future__ import annotations

import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from ..core.scope import Scope, ScopeError

USER_AGENT = "Kavra/0.1 (+authorized security check)"
MAX_BODY = 64 * 1024


@dataclass
class Response:
    url: str
    status: int
    headers: dict
    body: bytes

    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


@dataclass
class ProbeContext:
    scope: Scope
    budget: int = 60
    delay: float = 0.25
    spent: int = 0
    requests: list[str] = field(default_factory=list)

    def fetch(self, url: str, timeout: float = 6.0) -> Response:
        """GET with scope checks on the URL and every redirect hop."""
        current = url
        for _ in range(5):
            self.scope.check_url(current)
            if self.spent >= self.budget:
                raise ScopeError(f"request budget exhausted ({self.budget})")
            if self.spent:
                time.sleep(self.delay)
            self.spent += 1
            self.requests.append(current)
            request = urllib.request.Request(
                current, headers={"User-Agent": USER_AGENT}, method="GET")

            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *args, **kwargs):
                    return None

            opener = urllib.request.build_opener(NoRedirect)
            try:
                with opener.open(request, timeout=timeout) as resp:
                    status, headers, body = resp.status, resp.headers, resp.read(MAX_BODY)
            except urllib.error.HTTPError as err:
                status, headers, body = err.code, err.headers, err.read(MAX_BODY)
            if status in (301, 302, 303, 307, 308) and headers.get("Location"):
                from urllib.parse import urljoin
                current = urljoin(current, headers["Location"])
                continue
            return Response(url=current, status=status,
                            headers={k.lower(): v for k, v in headers.items()},
                            body=body)
        raise ScopeError("too many redirects")
