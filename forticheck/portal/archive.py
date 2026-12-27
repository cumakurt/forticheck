"""Immutable copies of completed reports. No source backups or local path references."""

from __future__ import annotations

import json
import logging
import sqlite3
import zlib
from contextlib import nullcontext
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from forticheck.diff import ConfigDiffResult
from forticheck.management.inventory import digest
from forticheck.portal.store import audit, connect, initialize, now

logger = logging.getLogger(__name__)
FORMATS = ("html", "json", "pdf")
PAGE_SIZE = 20


def management_summary(report: dict[str, Any]) -> dict[str, Any]:
    security = report["security"] or {}
    return {
        "policies": report["processed"],
        "coverage": report["coverage"],
        "governance": report["compliance"],
        "pending": report["pending"],
        "reliable": report["backup"]["reliable"],
        **{
            key: security[key]
            for key in ("risk", "cis", "findings", "vulnerabilities")
            if key in security
        },
    }


def diff_summary(result: ConfigDiffResult) -> dict[str, Any]:
    return {key: len(getattr(result, key)) for key in ("added", "removed", "changed")}


PackedFiles = list[tuple[str, str, bytes]]


def pack(outputs: dict[str, Path]) -> PackedFiles:
    if not outputs or not set(outputs).issubset(FORMATS):
        raise ValueError("Unknown report format")
    files = []
    for fmt, source in outputs.items():
        raw = source.read_bytes()
        files.append((fmt, digest(raw), zlib.compress(raw, 1)))
        del raw
    return files


def save(
    path: Path,
    actor: str,
    *,
    device: str,
    kind: str,
    summary: dict[str, Any],
    outputs: dict[str, Path] | PackedFiles,
    origin: str,
    observed: str | None = None,
    archived: bool = False,
    connection: sqlite3.Connection | None = None,
) -> int:
    """Prepare compression before taking the write lock, commit all formats together."""
    files = pack(outputs) if isinstance(outputs, dict) else outputs
    if connection is None:
        initialize(path)
    with nullcontext(connection) if connection is not None else connect(path, write=True) as db:
        if origin == "import":
            matches = {
                row[0]
                for _, checksum, _ in files
                for row in db.execute(
                    "SELECT report FROM report_files WHERE digest=? ORDER BY report DESC LIMIT 1",
                    (checksum,),
                )
            }
            if len(matches) > 1:
                raise ValueError("Files belong to different reports")
            if matches:
                key = int(matches.pop())
                for fmt, checksum, blob in files:
                    previous = db.execute(
                        "SELECT digest FROM report_files WHERE report=? AND format=?", (key, fmt)
                    ).fetchone()
                    if previous and previous[0] != checksum:
                        raise ValueError("Conflicting report files")
                    if not previous:
                        db.execute(
                            "INSERT INTO report_files VALUES(?,?,?,?)", (key, fmt, checksum, blob)
                        )
                        audit(db, actor, "report.attached", key)
                return key
        inserted = db.execute(
            """INSERT INTO reports(device, observed, kind, origin, summary, archived)
               VALUES(?,?,?,?,?,?)""",
            (device or "—", observed or now(), kind, origin, json.dumps(summary), archived),
        ).lastrowid
        if inserted is None:
            raise sqlite3.DatabaseError("Missing report ID")
        key = inserted
        db.executemany("INSERT INTO report_files VALUES(?,?,?,?)", [(key, *f) for f in files])
        audit(db, actor, "report." + origin, key)
        return key


def remove(db: sqlite3.Connection, key: int) -> bool:
    # Keep dated measurements, explicitly detach the deleted source (SQLite may reuse IDs).
    db.execute(
        """UPDATE observations SET metrics=json_set(metrics,'$.report_deleted',1,'$.report_id',-1)
        WHERE json_extract(metrics,'$.report_id')=?""",
        (key,),
    )
    db.execute(
        """UPDATE observations SET metrics=json_set(metrics,'$.security_report_id',-1)
        WHERE json_extract(metrics,'$.security_report_id')=?""",
        (key,),
    )
    db.execute("DELETE FROM backups WHERE report=?", (key,))
    db.execute("DELETE FROM report_files WHERE report=?", (key,))
    return bool(db.execute("DELETE FROM reports WHERE id=?", (key,)).rowcount)


def listing(
    db: sqlite3.Connection,
    page: int,
    query: str,
    kind: str,
    archived: bool,
    masked: bool,
    size: int = PAGE_SIZE,
    device: int | None = None,
) -> dict[str, Any]:
    where = " WHERE archived=?"
    params: list[int | str] = [int(archived)]
    if device is not None:
        where += " AND device=(SELECT name FROM devices WHERE id=?)"
        params.append(device)
    if kind:
        where += " AND kind=?"
        params.append(kind)
    if query:
        if masked:
            where += " AND (CAST(id AS TEXT)=? OR lower('R-' || CAST(id AS TEXT))=lower(?))"
            params.extend([query, query])
        else:
            where += " AND (instr(lower(device),lower(?)) OR CAST(id AS TEXT)=?)"
            params.extend([query, query])
    total = db.execute("SELECT count(*) FROM reports" + where, params).fetchone()[0]
    rows = []
    for item in db.execute(
        """SELECT *, (SELECT group_concat(format) FROM report_files
           WHERE report=reports.id) AS formats FROM reports"""
        + where
        + " ORDER BY observed DESC,id DESC LIMIT ? OFFSET ?",
        (*params, size, (page - 1) * size),
    ):
        row = dict(item)
        row["summary"] = json.loads(row["summary"])
        row["summary"].pop("_finding_index", None)
        row["formats"] = [] if masked else row["formats"].split(",")
        if not masked and row["kind"] in {"analyze", "manage"} and "json" in row["formats"]:
            row["formats"] = list(dict.fromkeys([*row["formats"], "xlsx", "docx"]))
        if masked:
            row["device"] = "R-" + str(row["id"])
        rows.append(row)
    return {"total": total, "page": page, "size": size, "rows": rows}


def timestamp(value: str) -> str:
    # Older CLI exports used local time without an explicit UTC offset.
    return datetime.fromisoformat(value).astimezone(UTC).isoformat(timespec="seconds")
