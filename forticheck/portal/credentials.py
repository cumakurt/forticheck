"""Remember the portal admin password so serve can print it."""

from __future__ import annotations

import json
import secrets
from pathlib import Path

from argon2.exceptions import VerificationError

from forticheck.portal.store import HASHER, account, connect, initialize


def secret_path(db: Path) -> Path:
    return db.with_name(db.name + ".admin")


def remember(db: Path, name: str, password: str) -> None:
    path = secret_path(db)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps({"name": name, "password": password}), encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(path)
    path.chmod(0o600)


def recall(db: Path) -> tuple[str, str] | None:
    path = secret_path(db)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        name = data["name"]
        password = data["password"]
    except (OSError, json.JSONDecodeError, KeyError, TypeError):
        return None
    if not isinstance(name, str) or not isinstance(password, str):
        return None
    return name, password


def portal_admin(db: Path):
    with connect(db) as conn:
        row = conn.execute(
            "SELECT name, password FROM accounts WHERE name='admin' AND role='admin' AND enabled"
        ).fetchone()
        if row:
            return row
        return conn.execute(
            "SELECT name, password FROM accounts WHERE role='admin' AND enabled ORDER BY name LIMIT 1"
        ).fetchone()


def current_password(db: Path) -> tuple[str, str] | None:
    row = portal_admin(db)
    saved = recall(db)
    if not row or not saved or saved[0] != row["name"]:
        return None
    try:
        if HASHER.verify(row["password"], saved[1]):
            return saved
    except VerificationError:
        return None
    return None


def reveal(db: Path, password: str | None = None) -> tuple[str, str]:
    """Return a working admin login, issuing a new password when the current one is unknown."""
    initialize(db)
    known = current_password(db)
    if known and (password is None or password == known[1]):
        return known
    row = portal_admin(db)
    if row is None:
        raise ValueError("missing_admin")
    if password is None:
        password = secrets.token_urlsafe(18)
    with connect(db, write=True) as conn:
        account(conn, "cli", row["name"], "admin", password, True)
    remember(db, row["name"], password)
    return row["name"], password
