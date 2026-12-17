# Kavra — by @kizakixd (github.com/KiZakiXD · instagram @iamkizakixd)
"""Markdown report export: summary, findings with evidence, ledger."""

from __future__ import annotations

from datetime import datetime, timezone

from ..crew.summary import summarize
from ..core.store import Store


def _ts(epoch: float | None) -> str:
    if not epoch:
        return "-"
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def render(store: Store, mission_id: int) -> str:
    mission = store.get_mission(mission_id)
    if mission is None:
        raise ValueError(f"no mission {mission_id}")
    findings = store.list_findings(mission_id)
    tasks = store.list_tasks(mission_id)
    ledger = store.list_ledger(mission_id)

    lines = [
        f"# Kavra report — {mission['name']}",
        "",
        f"- Target: {mission['target']}",
        f"- Scope: {', '.join(mission['scope_hosts'])}",
        f"- Status: {mission['status']}",
        f"- Started: {_ts(mission['created_at'])}",
        f"- Finished: {_ts(mission['finished_at'])}",
        "",
        "## Summary",
        "",
        summarize(findings),
        "",
        "## Findings",
        "",
    ]
    if not findings:
        lines.append("No findings recorded.")
    for finding in findings:
        lines += [
            f"### [{finding['severity'].upper()}] {finding['title']}",
            "",
            f"- Category: {finding['category']}",
            f"- Status: {finding['status']}",
            f"- Detail: {finding['detail']}",
            f"- Evidence: `{finding['evidence']}`",
            "",
        ]
    lines += ["## Route", ""]
    for task in tasks:
        lines.append(f"- {task['label']} — {task['status']}"
                     + (f" ({task['detail']})" if task["detail"] else ""))
    lines += ["", "## Ledger", ""]
    for entry in ledger:
        lines.append(f"- {_ts(entry['created_at'])} "
                     f"[{entry['actor']}] {entry['event']}"
                     + (f" — {entry['detail']}" if entry["detail"] else ""))
    lines.append("")
    return "\n".join(lines)
