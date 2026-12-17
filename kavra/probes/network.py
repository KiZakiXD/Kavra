# Kavra — by @kizakixd (github.com/KiZakiXD · instagram @iamkizakixd)
"""DNS and TLS probes (read-only, no packets beyond a handshake)."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse


def _finding(key, title, severity, category, detail, evidence):
    return {"check_key": key, "title": title, "severity": severity,
            "category": category, "detail": detail, "evidence": evidence}


def dns(target: str) -> tuple[list[dict], list[str]]:
    host = urlparse(target).hostname or ""
    notes: list[str] = []
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as err:
        return [_finding("dns-unresolvable", "Host does not resolve",
                         "info", "dns", str(err), host)], notes
    addresses = sorted({info[4][0] for info in infos})
    notes.append(f"{host} resolves to {', '.join(addresses)}")
    return [], notes


def tls(target: str) -> tuple[list[dict], list[str]]:
    parsed = urlparse(target)
    host = parsed.hostname or ""
    port = parsed.port or 443
    findings: list[dict] = []
    notes: list[str] = []
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=6) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
                protocol = tls_sock.version() or "unknown"
    except ssl.SSLCertVerificationError as err:
        return [_finding("tls-invalid-cert", "TLS certificate does not verify",
                         "high", "transport", str(err), f"{host}:{port}")], notes
    except OSError as err:
        return [_finding("tls-unreachable", "TLS handshake failed",
                         "medium", "transport", str(err), f"{host}:{port}")], notes

    notes.append(f"TLS {protocol} on {host}:{port}")
    if protocol in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append(_finding(
            "tls-old-protocol", f"Outdated TLS protocol negotiated: {protocol}",
            "medium", "transport",
            "TLS 1.2 or newer should be the floor.",
            f"{host}:{port} negotiated {protocol}"))
    not_after = cert.get("notAfter")
    if not_after:
        expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc)
        days = (expires - datetime.now(timezone.utc)).days
        notes.append(f"certificate expires in {days} days ({not_after})")
        if days < 0:
            findings.append(_finding(
                "tls-expired", "TLS certificate has expired", "high",
                "transport", f"Expired {abs(days)} days ago.", not_after))
        elif days < 21:
            findings.append(_finding(
                "tls-expiring", "TLS certificate expires soon", "low",
                "transport", f"Only {days} days left.", not_after))
    return findings, notes
