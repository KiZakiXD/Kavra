# Kavra — by @kizakixd (github.com/KiZakiXD · instagram @iamkizakixd)
"""Common-port probe (active, approval required).

Plain TCP connects to a short list of well-known ports on the
in-scope host. No banner grabbing beyond what the connect itself
reveals, no service exploitation — just "this door is open".
"""

from __future__ import annotations

import socket
from urllib.parse import urlparse

from .context import ProbeContext

# port -> (service, severity when open to the internet)
PORTS = {
    21: ("FTP", "medium"),
    22: ("SSH", "info"),
    23: ("Telnet", "high"),
    25: ("SMTP", "info"),
    53: ("DNS", "info"),
    80: ("HTTP", "info"),
    110: ("POP3", "low"),
    143: ("IMAP", "low"),
    443: ("HTTPS", "info"),
    445: ("SMB", "high"),
    3306: ("MySQL", "high"),
    3389: ("RDP", "high"),
    5432: ("PostgreSQL", "high"),
    6379: ("Redis", "critical"),
    8080: ("HTTP-alt", "low"),
    8443: ("HTTPS-alt", "info"),
    9200: ("Elasticsearch", "high"),
    27017: ("MongoDB", "critical"),
}


def scan(ctx: ProbeContext, target: str,
         timeout: float = 1.2) -> tuple[list[dict], list[str]]:
    host = urlparse(target).hostname or ""
    findings, notes = [], []
    for port, (service, severity) in PORTS.items():
        if ctx.spent >= ctx.budget:
            notes.append("port scan stopped: budget exhausted")
            break
        ctx.spent += 1
        try:
            with socket.create_connection((host, port), timeout=timeout):
                pass
        except OSError:
            continue
        notes.append(f"{host}:{port} open ({service})")
        if severity != "info":
            findings.append({
                "check_key": f"port-{port}-open",
                "title": f"{service} port {port} is reachable",
                "severity": severity,
                "category": "network",
                "detail": f"{service} answers TCP connects from outside. "
                          "If it is not meant to be public, firewall it "
                          "or bind it to localhost/VPN only.",
                "evidence": f"TCP connect {host}:{port} succeeded",
            })
    if not notes:
        notes.append(f"no listed ports open on {host}")
    return findings, notes
