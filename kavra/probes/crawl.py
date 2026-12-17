# Kavra — by @kizakixd (github.com/KiZakiXD · instagram @iamkizakixd)
"""Surface inventory: same-host links, forms, robots, mixed content.

One GET of the landing page plus robots.txt. Everything learned
here is something the target already shows every visitor.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

from .context import ProbeContext

LINK = re.compile(r'''(?:href|src)\s*=\s*["']([^"']+)["']''', re.I)
FORM = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
ATTR = re.compile(r'''(\w+)\s*=\s*["']([^"']*)["']''')
PASSWORD = re.compile(r'''<input[^>]+type\s*=\s*["']password["']''', re.I)


def _finding(key, title, severity, category, detail, evidence):
    return {"check_key": key, "title": title, "severity": severity,
            "category": category, "detail": detail, "evidence": evidence}


def inventory(ctx: ProbeContext, target: str) -> tuple[list[dict], list[str]]:
    findings, notes = [], []
    resp = ctx.fetch(target)
    body = resp.text()
    host = urlparse(resp.url).hostname

    links = {urljoin(resp.url, raw) for raw in LINK.findall(body)}
    same_host = [u for u in links if urlparse(u).hostname == host]
    notes.append(f"{len(same_host)} same-host link(s) on the landing page")

    if resp.url.startswith("https://"):
        mixed = [u for u in links if u.startswith("http://")]
        if mixed:
            findings.append(_finding(
                "mixed-content", "HTTPS page loads plain-HTTP resources",
                "low", "transport",
                "Mixed content weakens the page's transport security.",
                f"e.g. {mixed[0]}"))

    for attrs_raw, inner in FORM.findall(body):
        attrs = dict(ATTR.findall(attrs_raw))
        action = urljoin(resp.url, attrs.get("action", resp.url))
        if PASSWORD.search(inner) and action.startswith("http://"):
            findings.append(_finding(
                "password-form-http",
                "Password form submits over plain HTTP",
                "high", "forms",
                "Credentials would travel unencrypted.",
                f"form action {action}"))
        if PASSWORD.search(inner) and attrs.get("method", "get").lower() == "get":
            findings.append(_finding(
                "password-form-get",
                "Password form uses GET",
                "medium", "forms",
                "Credentials would land in URLs, logs, and history.",
                f"form action {action}"))

    try:
        robots = ctx.fetch(urljoin(resp.url, "/robots.txt"))
        disallowed = [line.split(":", 1)[1].strip()
                      for line in robots.text().splitlines()
                      if line.lower().startswith("disallow:")
                      and line.split(":", 1)[1].strip() not in ("", "/")]
        if robots.status == 200 and disallowed:
            notes.append("robots.txt disallows: " + ", ".join(disallowed[:8]))
    except Exception as err:
        notes.append(f"robots.txt skipped: {err}")
    return findings, notes
