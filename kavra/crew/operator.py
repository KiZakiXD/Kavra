# Kavra — by @kizakixd (github.com/KiZakiXD · instagram @iamkizakixd)
"""Operator: runs the route, one task at a time, inside the guardrails.

Guardrails enforced here, in order: scope check on the target before
anything runs, active tasks refused without mission approval, a hard
request budget, and pacing between requests. Every outcome is written
to the ledger before the next task starts.
"""

from __future__ import annotations

from urllib.parse import urlparse

from urllib.parse import urlparse

from ..core.scope import Scope, ScopeError
from ..core.store import Store
from ..probes import crawl, domain, injection, network, ports, web
from ..probes.context import ProbeContext
from . import navigator


def run_mission(store: Store, mission_id: int, delay: float = 0.25) -> dict:
    mission = store.get_mission(mission_id)
    if mission is None:
        raise ValueError(f"no mission {mission_id}")
    target_port = urlparse(mission["target"]).port
    scope = Scope(hosts=mission["scope_hosts"],
                  allow_private=mission["allow_private"],
                  extra_ports={target_port} if target_port else set())
    store.set_mission_status(mission_id, "running")
    store.log(mission_id, "operator", "mission started",
              f"target={mission['target']} scope={mission['scope_hosts']} "
              f"budget={mission['budget']} active={mission['active_approved']}")
    try:
        scope.check_url(mission["target"])
    except ScopeError as err:
        store.log(mission_id, "operator", "refused: target outside scope", str(err))
        store.set_mission_status(mission_id, "failed")
        return {"status": "failed", "reason": str(err)}

    ctx = ProbeContext(scope=scope, budget=mission["budget"], delay=delay)
    route = navigator.plan(mission)
    store.log(mission_id, "navigator", "route drafted",
              ", ".join(t["kind"] for t in route))
    task_ids = {t["kind"]: store.add_task(mission_id, t["kind"], t["label"])
                for t in route}

    total_findings = 0
    for task in route:
        task_id = task_ids[task["kind"]]
        if task["needs_active"] and not mission["active_approved"]:
            store.set_task(task_id, "skipped",
                           "needs active-check approval on the mission")
            store.log(mission_id, "operator", f"skipped {task['kind']}",
                      "active checks not approved")
            continue
        store.set_task(task_id, "running")
        try:
            findings, notes = _dispatch(task["kind"], ctx, mission["target"])
        except Exception as err:
            store.set_task(task_id, "failed", str(err))
            store.log(mission_id, "operator", f"{task['kind']} failed", str(err))
            continue
        for draft in findings:
            store.upsert_finding(mission_id, draft)
        total_findings += len(findings)
        store.set_task(task_id, "done",
                       f"{len(findings)} finding(s); " + " | ".join(notes))
        store.log(mission_id, "operator", f"{task['kind']} done",
                  f"{len(findings)} finding(s), requests so far {ctx.spent}")

    store.set_mission_status(mission_id, "done")
    store.log(mission_id, "operator", "mission finished",
              f"{total_findings} finding(s), {ctx.spent} request(s)")
    return {"status": "done", "findings": total_findings, "requests": ctx.spent}


def _dispatch(kind: str, ctx: ProbeContext, target: str):
    if kind == "dns":
        return network.dns(target)
    if kind == "tls":
        return network.tls(target)
    if kind == "web-baseline":
        return web.baseline(ctx, target)
    if kind == "domain":
        return domain.check(target)
    if kind == "crawl":
        return crawl.inventory(ctx, target)
    if kind == "exposure":
        return web.exposure(ctx, target)
    if kind == "injection":
        return injection.run(ctx, target)
    if kind == "ports":
        return ports.scan(ctx, target)
    raise ValueError(f"unknown task kind: {kind}")
