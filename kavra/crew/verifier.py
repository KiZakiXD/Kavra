# Kavra — by @kizakixd (github.com/KiZakiXD · instagram @iamkizakixd)
"""Verifier: re-runs the check behind a finding and stamps a verdict.

A finding is ``confirmed`` when the same check still fires,
``resolved`` when it no longer does. The verdict and its timestamp
are kept on the finding, and the retest itself goes to the ledger.
"""

from __future__ import annotations

from urllib.parse import urlparse

from ..core.scope import Scope
from ..core.store import Store
from ..probes import crawl, domain, injection, network, ports, web
from ..probes.context import ProbeContext

# check_key prefix -> probe that can retest it
RETEST = [
    ("exposed", "exposure"),
    ("missing-", "web-baseline"),
    ("cookie-", "web-baseline"),
    ("cors-", "web-baseline"),
    ("server-", "web-baseline"),
    ("directory-", "web-baseline"),
    ("downgrade-", "web-baseline"),
    ("tls-", "tls"),
    ("dns-", "dns"),
    ("spf-", "domain"),
    ("dmarc-", "domain"),
    ("caa-", "domain"),
    ("mixed-", "crawl"),
    ("password-form-", "crawl"),
    ("sqli-", "injection"),
    ("xss-", "injection"),
    ("port-", "ports"),
]


def _probe_for(check_key: str) -> str | None:
    for prefix, kind in RETEST:
        if check_key.startswith(prefix):
            return kind
    return None


def verify_finding(store: Store, mission_id: int, finding_id: int,
                   delay: float = 0.1) -> dict:
    mission = store.get_mission(mission_id)
    finding = next((f for f in store.list_findings(mission_id)
                    if f["id"] == finding_id), None)
    if mission is None or finding is None:
        raise ValueError("mission or finding not found")
    kind = _probe_for(finding["check_key"])
    if kind is None:
        raise ValueError(f"no retest probe for {finding['check_key']}")
    if kind in ("exposure", "injection", "ports") \
            and not mission["active_approved"]:
        raise ValueError(f"{kind} retest needs active-check approval")

    target_port = urlparse(mission["target"]).port
    scope = Scope(hosts=mission["scope_hosts"],
                  allow_private=mission["allow_private"],
                  extra_ports={target_port} if target_port else set())
    ctx = ProbeContext(scope=scope, budget=mission["budget"], delay=delay)
    if kind == "dns":
        findings, _ = network.dns(mission["target"])
    elif kind == "tls":
        findings, _ = network.tls(mission["target"])
    elif kind == "domain":
        findings, _ = domain.check(mission["target"])
    elif kind == "crawl":
        findings, _ = crawl.inventory(ctx, mission["target"])
    elif kind == "exposure":
        findings, _ = web.exposure(ctx, mission["target"])
    elif kind == "injection":
        findings, _ = injection.run(ctx, mission["target"])
    elif kind == "ports":
        findings, _ = ports.scan(ctx, mission["target"])
    else:
        findings, _ = web.baseline(ctx, mission["target"])

    still = any(f["check_key"] == finding["check_key"] for f in findings)
    verdict = "confirmed" if still else "resolved"
    store.set_finding_status(finding_id, verdict)
    store.log(mission_id, "verifier", f"retest {finding['check_key']}", verdict)
    return {"finding_id": finding_id, "verdict": verdict}
