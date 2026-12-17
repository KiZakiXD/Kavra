# Kavra — by @kizakixd (github.com/KiZakiXD · instagram @iamkizakixd)
"""SQLite store: missions, route tasks, findings, and the ledger.

The ledger is append-only. Every decision the crew makes — plan,
probe, refusal, verdict — lands there with a timestamp, so a report
can always answer "who checked what, when, and what came back".
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS missions (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    target TEXT NOT NULL,
    scope_hosts TEXT NOT NULL,
    allow_private INTEGER NOT NULL DEFAULT 0,
    active_approved INTEGER NOT NULL DEFAULT 0,
    budget INTEGER NOT NULL DEFAULT 60,
    status TEXT NOT NULL DEFAULT 'draft',
    created_at REAL NOT NULL,
    finished_at REAL
);
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY,
    mission_id INTEGER NOT NULL REFERENCES missions(id),
    kind TEXT NOT NULL,
    label TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    detail TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    finished_at REAL
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    mission_id INTEGER NOT NULL REFERENCES missions(id),
    check_key TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    created_at REAL NOT NULL,
    verified_at REAL,
    UNIQUE (mission_id, check_key)
);
CREATE TABLE IF NOT EXISTS ledger (
    id INTEGER PRIMARY KEY,
    mission_id INTEGER NOT NULL REFERENCES missions(id),
    actor TEXT NOT NULL,
    event TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
"""


def _now() -> float:
    return time.time()


class Store:
    def __init__(self, path: str | Path = "kavra.db"):
        self.conn = sqlite3.connect(str(path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    # -- missions -----------------------------------------------------
    def create_mission(self, name, target, scope_hosts, allow_private=False,
                       active_approved=False, budget=60) -> int:
        cur = self.conn.execute(
            "INSERT INTO missions (name, target, scope_hosts, allow_private,"
            " active_approved, budget, created_at) VALUES (?,?,?,?,?,?,?)",
            (name, target, json.dumps(scope_hosts), int(allow_private),
             int(active_approved), budget, _now()),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def get_mission(self, mission_id: int) -> dict | None:
        row = self.conn.execute(
            "SELECT * FROM missions WHERE id = ?", (mission_id,)).fetchone()
        return self._mission(row) if row else None

    def list_missions(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM missions ORDER BY id DESC").fetchall()
        return [self._mission(r) for r in rows]

    @staticmethod
    def _mission(row: sqlite3.Row) -> dict:
        data = dict(row)
        data["scope_hosts"] = json.loads(data["scope_hosts"])
        data["allow_private"] = bool(data["allow_private"])
        data["active_approved"] = bool(data["active_approved"])
        return data

    def set_mission_status(self, mission_id: int, status: str) -> None:
        finished = _now() if status in ("done", "failed") else None
        self.conn.execute(
            "UPDATE missions SET status = ?, finished_at = ? WHERE id = ?",
            (status, finished, mission_id))
        self.conn.commit()

    # -- tasks --------------------------------------------------------
    def add_task(self, mission_id: int, kind: str, label: str) -> int:
        cur = self.conn.execute(
            "INSERT INTO tasks (mission_id, kind, label, created_at)"
            " VALUES (?,?,?,?)", (mission_id, kind, label, _now()))
        self.conn.commit()
        return int(cur.lastrowid)

    def set_task(self, task_id: int, status: str, detail: str = "") -> None:
        finished = _now() if status in ("done", "failed", "skipped") else None
        self.conn.execute(
            "UPDATE tasks SET status = ?, detail = ?, finished_at = ?"
            " WHERE id = ?", (status, detail, finished, task_id))
        self.conn.commit()

    def list_tasks(self, mission_id: int) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM tasks WHERE mission_id = ? ORDER BY id",
            (mission_id,)).fetchall()
        return [dict(r) for r in rows]

    # -- findings -----------------------------------------------------
    def upsert_finding(self, mission_id: int, draft: dict) -> int:
        cur = self.conn.execute(
            "INSERT INTO findings (mission_id, check_key, title, severity,"
            " category, detail, evidence, created_at)"
            " VALUES (?,?,?,?,?,?,?,?)"
            " ON CONFLICT (mission_id, check_key) DO UPDATE SET"
            " title = excluded.title, severity = excluded.severity,"
            " detail = excluded.detail, evidence = excluded.evidence,"
            " status = 'open'"
            " RETURNING id",
            (mission_id, draft["check_key"], draft["title"], draft["severity"],
             draft["category"], draft.get("detail", ""),
             draft.get("evidence", ""), _now()))
        row = cur.fetchone()
        self.conn.commit()
        return int(row[0])

    def list_findings(self, mission_id: int) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM findings WHERE mission_id = ?"
            " ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1"
            " WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id",
            (mission_id,)).fetchall()
        return [dict(r) for r in rows]

    def set_finding_status(self, finding_id: int, status: str) -> None:
        self.conn.execute(
            "UPDATE findings SET status = ?, verified_at = ? WHERE id = ?",
            (status, _now(), finding_id))
        self.conn.commit()

    # -- ledger -------------------------------------------------------
    def log(self, mission_id: int, actor: str, event: str, detail: str = "") -> None:
        self.conn.execute(
            "INSERT INTO ledger (mission_id, actor, event, detail, created_at)"
            " VALUES (?,?,?,?,?)", (mission_id, actor, event, detail, _now()))
        self.conn.commit()

    def list_ledger(self, mission_id: int) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM ledger WHERE mission_id = ? ORDER BY id",
            (mission_id,)).fetchall()
        return [dict(r) for r in rows]
