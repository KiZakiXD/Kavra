# Kavra — by @kizakixd (github.com/KiZakiXD · instagram @iamkizakixd)
"""Domain posture probe: DNS records via DNS-over-HTTPS.

Checks the mail-authentication trio (SPF, DMARC) and CAA, and
inventories MX/NS so the report shows how the domain is wired.
Lookups go to a public DoH resolver; no packets touch the target.
"""

from __future__ import annotations

import json
import urllib.request
from urllib.parse import urlparse

DOH = "https://cloudflare-dns.com/dns-query"


def _finding(key, title, severity, category, detail, evidence):
    return {"check_key": key, "title": title, "severity": severity,
            "category": category, "detail": detail, "evidence": evidence}


def _doh(name: str, record_type: str) -> list[str]:
    request = urllib.request.Request(
        f"{DOH}?name={name}&type={record_type}",
        headers={"Accept": "application/dns-json"})
    with urllib.request.urlopen(request, timeout=8) as resp:
        data = json.loads(resp.read())
    return [answer["data"].strip('"') for answer in data.get("Answer", [])]


def check(target: str, resolver=_doh) -> tuple[list[dict], list[str]]:
    host = urlparse(target).hostname or ""
    # mail records live on the registrable domain, not the subdomain
    parts = host.split(".")
    domain = ".".join(parts[-2:]) if len(parts) > 2 else host
    findings, notes = [], []
    try:
        mx = resolver(domain, "MX")
        ns = resolver(domain, "NS")
        txt = resolver(domain, "TXT")
        dmarc = resolver(f"_dmarc.{domain}", "TXT")
        caa = resolver(domain, "CAA")
    except Exception as err:
        return [], [f"domain lookup failed: {err}"]

    notes.append(f"{domain} MX: {', '.join(mx) or 'none'}")
    notes.append(f"{domain} NS: {', '.join(ns) or 'none'}")

    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    if mx and not spf:
        findings.append(_finding(
            "spf-missing", "Domain sends mail but has no SPF record",
            "medium", "domain",
            "Without SPF, anyone can spoof mail from this domain more "
            "easily.", f"{domain} has MX but no v=spf1 TXT"))
    elif spf and any("+all" in t for t in spf):
        findings.append(_finding(
            "spf-plus-all", "SPF record ends in +all",
            "high", "domain",
            "+all authorises every host on the internet to send mail "
            "as this domain.", spf[0]))

    dmarc_records = [t for t in dmarc if t.lower().startswith("v=dmarc1")]
    if mx and not dmarc_records:
        findings.append(_finding(
            "dmarc-missing", "No DMARC record",
            "medium", "domain",
            "Receivers get no policy for mail that fails SPF/DKIM.",
            f"_dmarc.{domain} has no v=dmarc1 TXT"))
    elif dmarc_records and "p=none" in dmarc_records[0].lower():
        findings.append(_finding(
            "dmarc-none", "DMARC policy is p=none (monitor only)",
            "low", "domain",
            "Failures are reported but never quarantined or rejected.",
            dmarc_records[0]))

    if not caa:
        findings.append(_finding(
            "caa-missing", "No CAA record",
            "info", "domain",
            "Any CA may issue certificates for this domain; a CAA "
            "record narrows that down.", f"{domain} has no CAA"))
    return findings, notes
