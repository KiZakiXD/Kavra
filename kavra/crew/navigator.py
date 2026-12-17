# Kavra — by @kizakixd (github.com/KiZakiXD · instagram @iamkizakixd)
"""Navigator: turns a mission into a route of check tasks.

The route is a coverage checklist, not a free-form plan: every
category Kavra knows how to check gets a task, and categories that
need active approval are marked so the operator can refuse them
when the mission was not approved for active checks.
"""

from __future__ import annotations

ROUTE = [
    ("dns", "DNS resolution", False),
    ("domain", "Domain posture: SPF, DMARC, CAA", False),
    ("tls", "TLS handshake and certificate", False),
    ("web-baseline", "HTTP baseline: headers, cookies, CORS", False),
    ("crawl", "Surface inventory: links, forms, robots", False),
    ("exposure", "Sensitive-path exposure sweep", True),
    ("injection", "Injection surface: SQL errors, reflection", True),
    ("ports", "Common-port reachability", True),
]


def plan(mission: dict) -> list[dict]:
    tasks = []
    for kind, label, needs_active in ROUTE:
        if kind == "tls" and not mission["target"].startswith("https://"):
            continue
        tasks.append({"kind": kind, "label": label,
                      "needs_active": needs_active})
    return tasks
