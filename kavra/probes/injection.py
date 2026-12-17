# Kavra — by @kizakixd (github.com/KiZakiXD · instagram @iamkizakixd)
"""Injection surface probes (active, approval required).

Deliberately shallow: Kavra looks for the *smell* of injection, it
does not exploit anything. SQL checks send a single quote and watch
for database error signatures; the reflection check sends a unique
marker and sees whether it comes back unescaped. No UNION, no data
extraction, no payload chains.
"""

from __future__ import annotations

import re
import secrets
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .context import ProbeContext

SQL_ERRORS = [
    re.compile(r"SQL syntax.*(MySQL|MariaDB)", re.I),
    re.compile(r"Warning:\s*mysql_", re.I),
    re.compile(r"PostgreSQL.*ERROR|pg_query\(\)", re.I),
    re.compile(r"SQLite3::|sqlite3\.OperationalError", re.I),
    re.compile(r"Microsoft SQL Server|ODBC SQL Server Driver", re.I),
    re.compile(r"ORA-\d{5}", re.I),
    re.compile(r"SQLSTATE\[", re.I),
    re.compile(r"syntax error at or near", re.I),
]

COMMON_PARAMS = ("id", "q", "search", "page", "cat", "item")


def _finding(key, title, severity, category, detail, evidence):
    return {"check_key": key, "title": title, "severity": severity,
            "category": category, "detail": detail, "evidence": evidence}


def _with_param(url: str, name: str, value: str) -> str:
    parsed = urlparse(url)
    params = dict(parse_qsl(parsed.query))
    params[name] = value
    return urlunparse(parsed._replace(query=urlencode(params)))


def _param_names(target: str) -> list[str]:
    existing = [name for name, _ in parse_qsl(urlparse(target).query)]
    return existing or list(COMMON_PARAMS[:3])


def sql_errors(ctx: ProbeContext, target: str) -> tuple[list[dict], list[str]]:
    findings, notes = [], []
    for name in _param_names(target):
        url = _with_param(target, name, "1'")
        try:
            resp = ctx.fetch(url)
        except Exception as err:
            notes.append(f"GET {url} skipped: {err}")
            continue
        body = resp.text()
        matched = next((p.pattern for p in SQL_ERRORS if p.search(body)), None)
        notes.append(f"GET {url} -> {resp.status}"
                     + (" SQL ERROR SIGNATURE" if matched else ""))
        if matched:
            findings.append(_finding(
                f"sqli-error-{name}",
                f"Database error leaked via parameter '{name}'",
                "high", "injection",
                "A single quote in this parameter makes the database "
                "error visible in the response — a classic sign the "
                "value reaches a query unsanitised. Verify manually "
                "with a proper test case.",
                f"GET {url} -> {resp.status}, error signature matched"))
            break  # one proof is enough; do not hammer the target
    return findings, notes


def reflection(ctx: ProbeContext, target: str) -> tuple[list[dict], list[str]]:
    findings, notes = [], []
    marker = "kavra" + secrets.token_hex(4)
    probe_value = f'"><{marker}>'
    for name in _param_names(target):
        url = _with_param(target, name, probe_value)
        try:
            resp = ctx.fetch(url)
        except Exception as err:
            notes.append(f"GET {url} skipped: {err}")
            continue
        reflected_raw = f"<{marker}>" in resp.text()
        notes.append(f"GET {url} -> {resp.status}"
                     + (" RAW REFLECTION" if reflected_raw else ""))
        if reflected_raw:
            findings.append(_finding(
                f"xss-reflect-{name}",
                f"Parameter '{name}' reflects input unescaped",
                "high", "injection",
                "A unique marker sent in this parameter came back as "
                "raw HTML. That is the precondition for reflected XSS; "
                "confirm context and encoding before rating it.",
                f"GET {url} -> {resp.status}, marker reflected unescaped"))
            break
    return findings, notes


def run(ctx: ProbeContext, target: str) -> tuple[list[dict], list[str]]:
    findings, notes = sql_errors(ctx, target)
    more, more_notes = reflection(ctx, target)
    return findings + more, notes + more_notes
