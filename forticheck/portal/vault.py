"""Optional encrypted backup retention for later re-analysis."""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from forticheck.management.inventory import digest
from forticheck.portal.store import audit, connect, now

RETENTION_DAYS = 30


def key_path(db: Path) -> Path:
    return db.with_suffix(db.suffix + ".key")


def load_key(db: Path) -> bytes:
    path = key_path(db)
    if path.exists():
        return path.read_bytes().strip()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = Fernet.generate_key()
    path.write_bytes(key)
    os.chmod(path, 0o600)
    return key


def store_backup(db_path: Path, actor: str, device: str, report: int, raw: bytes) -> int:
    token = Fernet(load_key(db_path)).encrypt(raw)
    expires = (datetime.now(UTC) + timedelta(days=RETENTION_DAYS)).date().isoformat()
    with connect(db_path, write=True) as db:
        db.execute(
            "DELETE FROM backups WHERE report=? OR expires<?",
            (report, datetime.now(UTC).date().isoformat()),
        )
        key = db.execute(
            """INSERT INTO backups(device,report,created,expires,digest,content)
               VALUES(?,?,?,?,?,?)""",
            (device, report, now(), expires, digest(raw), token),
        ).lastrowid
        audit(db, actor, "backup.stored", report)
    return int(key)


def load_backup(db_path: Path, report: int) -> bytes | None:
    with connect(db_path) as db:
        row = db.execute(
            "SELECT content,expires FROM backups WHERE report=? ORDER BY id DESC LIMIT 1",
            (report,),
        ).fetchone()
    if row is None:
        return None
    if row["expires"] < datetime.now(UTC).date().isoformat():
        return None
    try:
        return Fernet(load_key(db_path)).decrypt(row["content"])
    except InvalidToken:
        return None


def backup_status(db_path: Path, report: int) -> dict | None:
    with connect(db_path) as db:
        row = db.execute(
            "SELECT id,created,expires,digest FROM backups WHERE report=? ORDER BY id DESC LIMIT 1",
            (report,),
        ).fetchone()
    if row is None or row["expires"] < datetime.now(UTC).date().isoformat():
        return None
    return dict(row)


def drop_backup(db_path: Path, actor: str, report: int) -> bool:
    with connect(db_path, write=True) as db:
        removed = db.execute("DELETE FROM backups WHERE report=?", (report,)).rowcount
        if removed:
            audit(db, actor, "backup.deleted", report)
    return bool(removed)
