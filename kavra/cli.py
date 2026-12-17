# Kavra — by @kizakixd (github.com/KiZakiXD · instagram @iamkizakixd)
"""Command line: serve the dashboard, or run a mission headless."""

from __future__ import annotations

import argparse
import json
import sys
from urllib.parse import urlparse

from .core.scope import normalize_target
from .core.store import Store
from .crew import operator
from .report.markdown import render as render_report
from .web.server import serve


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="kavra", description=__doc__)
    parser.add_argument("--db", default="kavra.db", help="SQLite file")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="run the dashboard")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8917)

    p_run = sub.add_parser("run", help="create and run a mission")
    p_run.add_argument("target")
    p_run.add_argument("--name", default="")
    p_run.add_argument("--scope", default="",
                       help="comma-separated hosts; default: target host")
    p_run.add_argument("--active", action="store_true",
                       help="approve active checks (exposure sweep). "
                            "Only for targets you own or may test.")
    p_run.add_argument("--allow-private", action="store_true",
                       help="allow private/lab addresses")
    p_run.add_argument("--budget", type=int, default=60)
    p_run.add_argument("--report", action="store_true",
                       help="print the markdown report when done")

    sub.add_parser("missions", help="list missions")
    p_report = sub.add_parser("report", help="print a mission report")
    p_report.add_argument("mission_id", type=int)
    p_report.add_argument("--format", choices=("md", "json"), default="md")

    args = parser.parse_args(argv)
    store = Store(args.db)

    if args.command == "serve":
        serve(store, host=args.host, port=args.port)
        return 0
    if args.command == "missions":
        for mission in store.list_missions():
            print(f"#{mission['id']} {mission['name']} "
                  f"{mission['target']} [{mission['status']}]")
        return 0
    if args.command == "report":
        if args.format == "json":
            mission = store.get_mission(args.mission_id)
            print(json.dumps({
                "mission": mission,
                "findings": store.list_findings(args.mission_id),
                "tasks": store.list_tasks(args.mission_id),
                "ledger": store.list_ledger(args.mission_id),
            }, indent=2))
        else:
            print(render_report(store, args.mission_id))
        return 0
    if args.command == "run":
        target = normalize_target(args.target)
        host = urlparse(target).hostname or ""
        scope = [s.strip() for s in args.scope.split(",") if s.strip()] or [host]
        mission_id = store.create_mission(
            name=args.name or host, target=target, scope_hosts=scope,
            allow_private=args.allow_private, active_approved=args.active,
            budget=args.budget)
        result = operator.run_mission(store, mission_id)
        print(f"mission #{mission_id}: {result['status']}"
              + (f", {result.get('findings', 0)} finding(s), "
                 f"{result.get('requests', 0)} request(s)"
                 if result["status"] == "done"
                 else f" — {result.get('reason', '')}"))
        if args.report and result["status"] == "done":
            print()
            print(render_report(store, mission_id))
        return 0 if result["status"] == "done" else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
