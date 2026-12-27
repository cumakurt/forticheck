"""Per-device state and compact monthly trends. Never persist configuration values."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from forticheck.management.inventory import compare


@dataclass(frozen=True)
class PendingRun:
    path: Path
    device: str
    today: date
    snapshot: dict[str, str]
    issues: set[str]
    metrics: dict[str, Any]

    def preview(self) -> dict[str, Any]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(mode=0o600, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            _schema(db)
            db.commit()
            db.execute("BEGIN IMMEDIATE")
            # Closing this connection rolls the preview back before PDF rendering.
            return self.apply(db)

    def commit(self, db: sqlite3.Connection, expected: dict[str, Any]) -> None:
        db.execute("ATTACH DATABASE ? AS history", (str(self.path),))
        if self.apply(db) != expected:
            raise ValueError("History changed during report generation")

    def apply(self, db: sqlite3.Connection) -> dict[str, Any]:
        return _record(db, self.device, self.today, self.snapshot, self.issues, self.metrics)


def record_run(
    path: Path,
    device: str,
    today: date,
    snapshot: dict[str, str],
    issues: set[str],
    metrics: dict[str, Any],
) -> dict[str, Any]:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch(mode=0o600, exist_ok=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        _schema(db)
        return _record(db, device, today, snapshot, issues, metrics)


def _schema(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS management_state (
        device TEXT PRIMARY KEY, observed TEXT, snapshot TEXT, first_seen TEXT)""")
    db.execute("""CREATE TABLE IF NOT EXISTS management_runs (
        id INTEGER PRIMARY KEY, device TEXT, observed TEXT, summary TEXT)""")
    db.execute("CREATE INDEX IF NOT EXISTS management_device ON management_runs(device,id)")


def _record(
    db: sqlite3.Connection,
    device: str,
    today: date,
    snapshot: dict[str, str],
    issues: set[str],
    metrics: dict[str, Any],
) -> dict[str, Any]:
    stamp = today.isoformat()
    previous = db.execute(
        "SELECT observed,snapshot,first_seen FROM management_state WHERE device=?", (device,)
    ).fetchone()
    if previous and previous[0] > stamp:
        raise ValueError("History contains a later observation for this device")
    prior = json.loads(previous[2]) if previous else {}
    active = {key: prior.get(key, stamp) for key in sorted(issues)}
    closed = sorted(prior.keys() - issues)
    opened = sorted(issues - prior.keys())
    days = sum((today - date.fromisoformat(prior[key])).days for key in closed)
    drift = compare(json.loads(previous[1]), snapshot) if previous else None
    event_counts = {key: len(changes) for key, changes in (drift or {}).items()}
    summary = dict(
        metrics,
        opened=len(opened),
        closed=len(closed),
        resolution_days=days,
        changes=sum(event_counts.values()),
        events=event_counts,
    )
    db.execute(
        "INSERT OR REPLACE INTO management_state VALUES (?,?,?,?)",
        (device, stamp, json.dumps(snapshot), json.dumps(active)),
    )
    db.execute(
        "INSERT INTO management_runs(device,observed,summary) VALUES (?,?,?)",
        (device, stamp, json.dumps(summary)),
    )
    months: dict[str, dict[str, Any]] = {}
    total_days = total_closed = 0
    for observed, raw in db.execute(
        "SELECT observed,summary FROM management_runs WHERE device=? ORDER BY id", (device,)
    ):
        row = json.loads(raw)
        month = observed[:7]
        bucket = months.setdefault(month, {"month": month, "opened": 0, "closed": 0, "changes": 0})
        for key in ("opened", "closed", "changes"):
            bucket[key] += row[key]
        for key in ("added", "removed", "changed", "reordered"):
            bucket[key] = bucket.get(key, 0) + row.get("events", {}).get(key, 0)
        for key in metrics:
            bucket[key] = row.get(key)
        total_days += row["resolution_days"]
        total_closed += row["closed"]
    return {
        "status": "recorded",
        "previous": previous[0] if previous else None,
        "drift": drift,
        "opened": opened,
        "closed": closed,
        "mean_resolution_days": round(total_days / total_closed, 1) if total_closed else None,
        "months": list(months.values())[-12:],
    }
