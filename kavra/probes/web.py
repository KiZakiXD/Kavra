# Kavra — by @kizakixd (github.com/KiZakiXD · instagram @iamkizakixd)
"""Web baseline + exposure probes.

Everything here is a plain GET against an in-scope URL. The exposure
probe only runs when the mission carries an explicit active-check
approval, and it confirms a hit by content signature instead of
trusting a 200 status alone (soft-404 pages lie).
"""

from __future__ import annotations

import re
from urllib.parse import urljoin

from .context import ProbeContext

SECURITY_HEADERS = {
    "content-security-policy": ("medium", "Content-Security-Policy"),
    "x-content-type-options": ("low", "X-Content-Type-Options"),
    "referrer-policy": ("low", "Referrer-Policy"),
    "x-frame-options": ("low", "X-Frame-Options / frame-ancestors"),
}

# path -> (severity, signature the body must match to count as a hit)
EXPOSURE_PATHS = {
    "/.git/HEAD": ("high", re.compile(r"^ref:\s+refs/", re.M)),
    "/.env": ("critical", re.compile(r"^[A-Z_][A-Z0-9_]*\s*=", re.M)),
    "/.svn/entries": ("medium", re.compile(r"^\d+\s*$", re.M)),
    "/backup.sql": ("high", re.compile(r"(CREATE TABLE|INSERT INTO)", re.I)),
    "/phpinfo.php": ("medium", re.compile(r"phpinfo\(\)", re.I)),
    "/server-status": ("medium", re.compile(r"Apache Server Status", re.I)),
    "/.DS_Store": ("low", re.compile(r"Bud1")),
    "/config.json.bak": ("medium", re.compile(r"\{")),
}


def _finding(key, title, severity, category, detail, evidence):
    return {"check_key": key, "title": title, "severity": severity,
            "category": category, "detail": detail, "evidence": evidence}


def baseline(ctx: ProbeContext, target: str) -> tuple[list[dict], list[str]]:
    """Headers, cookies, CORS, disclosure. Returns (findings, notes)."""
    findings: list[dict] = []
    notes: list[str] = []
    resp = ctx.fetch(target)
    notes.append(f"GET {target} -> {resp.status} (final: {resp.url})")
    headers = resp.headers
    is_https = resp.url.startswith("https://")

    if target.startswith("https://") and not is_https:
        findings.append(_finding(
            "downgrade-redirect", "HTTPS target redirects to plain HTTP",
            "high", "transport",
            "The final URL after redirects is not HTTPS.",
            f"{target} -> {resp.url}"))

    if is_https and "strict-transport-security" not in headers:
        findings.append(_finding(
            "missing-hsts", "Missing Strict-Transport-Security header",
            "medium", "headers",
            "Browsers are not told to stick to HTTPS for this host.",
            f"GET {resp.url} -> {resp.status}, no HSTS header"))

    csp = headers.get("content-security-policy", "")
    for header, (severity, label) in SECURITY_HEADERS.items():
        if header == "x-frame-options" and "frame-ancestors" in csp:
            continue
        if header not in headers:
            findings.append(_finding(
                f"missing-{header}", f"Missing {label} header",
                severity, "headers",
                f"The response does not set {label}.",
                f"GET {resp.url} -> {resp.status}, header absent"))

    server = headers.get("server", "")
    if re.search(r"/\d", server):
        findings.append(_finding(
            "server-version", "Server header discloses a version number",
            "low", "disclosure",
            "Version banners make fingerprinting trivial.",
            f"Server: {server}"))

    if headers.get("access-control-allow-origin") == "*":
        findings.append(_finding(
            "cors-wildcard", "CORS allows any origin",
            "medium", "cors",
            "Access-Control-Allow-Origin is * on the landing response.",
            "access-control-allow-origin: *"))

    cookie = headers.get("set-cookie", "")
    if cookie:
        problems = []
        if is_https and "secure" not in cookie.lower():
            problems.append("no Secure flag")
        if "httponly" not in cookie.lower():
            problems.append("no HttpOnly flag")
        if "samesite" not in cookie.lower():
            problems.append("no SameSite attribute")
        if problems:
            findings.append(_finding(
                "cookie-flags", "Cookie set without " + ", ".join(problems),
                "low", "cookies",
                "Session cookies should carry Secure, HttpOnly and SameSite.",
                "Set-Cookie: " + cookie.split(";")[0] + "; ..."))

    body = resp.text()
    if re.search(r"<title>Index of /", body):
        findings.append(_finding(
            "directory-listing", "Directory listing is enabled",
            "medium", "exposure",
            "The landing page is an auto-generated file index.",
            f"GET {resp.url} -> {resp.status}, index page"))
    return findings, notes


def exposure(ctx: ProbeContext, target: str) -> tuple[list[dict], list[str]]:
    """Well-known sensitive paths, confirmed by content signature."""
    findings: list[dict] = []
    notes: list[str] = []
    base = target.rstrip("/") + "/"
    for path, (severity, signature) in EXPOSURE_PATHS.items():
        url = urljoin(base, path.lstrip("/"))
        try:
            resp = ctx.fetch(url)
        except Exception as err:  # scope/budget/network: record, move on
            notes.append(f"GET {url} skipped: {err}")
            continue
        hit = resp.status == 200 and bool(signature.search(resp.text()))
        notes.append(f"GET {url} -> {resp.status}" + (" HIT" if hit else ""))
        if hit:
            findings.append(_finding(
                f"exposed{path}", f"Sensitive file reachable: {path}",
                severity, "exposure",
                "The file is served to unauthenticated visitors and its "
                "content matches the expected signature.",
                f"GET {url} -> 200, signature matched"))
    return findings, notes
