"""SQLite state for the local portal. Raw backups stay out unless retention is requested."""

from __future__ import annotations

import json
import sqlite3
import tempfile
from collections import Counter, defaultdict
from contextlib import closing, contextmanager
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from argon2 import PasswordHasher

from forticheck.management.controls import Register, percentage
from forticheck.management.inventory import inspect_backup
from forticheck.management.report import Options
from forticheck.portal import MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH
from forticheck.runner import Assessment, assess_backup

HASHER = PasswordHasher()
ROLES = ("admin", "auditor", "viewer")
SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
  name TEXT PRIMARY KEY, role TEXT NOT NULL CHECK(role IN ('admin','auditor','viewer')),
  password TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, totp_secret TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
  digest TEXT PRIMARY KEY, account TEXT REFERENCES accounts(name), expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY, occurred TEXT NOT NULL, actor TEXT NOT NULL, event TEXT NOT NULL, target TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_lookup ON audit(actor, event, occurred);
CREATE TABLE IF NOT EXISTS devices (
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, asset TEXT DEFAULT '', license_until TEXT, support_until TEXT
);
CREATE TABLE IF NOT EXISTS observations (
  id INTEGER PRIMARY KEY, device INTEGER NOT NULL REFERENCES devices(id), observed TEXT NOT NULL, metrics TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS device_time ON observations(device, observed, id);
CREATE INDEX IF NOT EXISTS fleet_time ON observations(observed, id);
CREATE TABLE IF NOT EXISTS tasks (
  id INTEGER PRIMARY KEY, device INTEGER NOT NULL REFERENCES devices(id), ref TEXT NOT NULL,
  kind TEXT NOT NULL, owner TEXT NOT NULL, due TEXT, status TEXT NOT NULL, opened TEXT NOT NULL,
  closed TEXT, version INTEGER NOT NULL DEFAULT 1, UNIQUE(device,ref)
);
CREATE TABLE IF NOT EXISTS schedules (
  id INTEGER PRIMARY KEY, device INTEGER REFERENCES devices(id), interval_days INTEGER NOT NULL,
  next_run TEXT NOT NULL, format TEXT NOT NULL, lang TEXT NOT NULL, audience TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS artifacts (
  id INTEGER PRIMARY KEY, schedule INTEGER REFERENCES schedules(id), created TEXT NOT NULL,
  format TEXT NOT NULL, content BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY, device TEXT NOT NULL, observed TEXT NOT NULL, kind TEXT NOT NULL,
  origin TEXT NOT NULL, summary TEXT NOT NULL, archived INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS report_time ON reports(archived, observed, id);
CREATE TABLE IF NOT EXISTS report_files (
  report INTEGER NOT NULL REFERENCES reports(id), format TEXT NOT NULL,
  digest TEXT NOT NULL, content BLOB NOT NULL, PRIMARY KEY(report, format)
);
CREATE INDEX IF NOT EXISTS report_digest ON report_files(digest);
CREATE TABLE IF NOT EXISTS backups (
  id INTEGER PRIMARY KEY, device TEXT NOT NULL, report INTEGER NOT NULL,
  created TEXT NOT NULL, expires TEXT NOT NULL, digest TEXT NOT NULL, content BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS backup_report ON backups(report, id);
CREATE TABLE IF NOT EXISTS theme (
  id INTEGER PRIMARY KEY CHECK(id=1), title TEXT NOT NULL, color TEXT NOT NULL, logo TEXT
);
INSERT OR IGNORE INTO theme VALUES(1,'FortiCheck','#235bd9',NULL);
"""


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


@contextmanager
def connect(path: Path, *, write=False):
    with closing(sqlite3.connect(path, timeout=15)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        with db:
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db


SCHEMA_VERSION = 2


def initialize(path: Path) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not path.exists():
        path.touch(mode=0o600)
    with connect(path) as db:
        db.executescript(SCHEMA)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute(
            "CREATE TABLE IF NOT EXISTS schema_meta (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL)"
        )
        current = db.execute("SELECT version FROM schema_meta WHERE id=1").fetchone()
        if current is not None and current[0] > SCHEMA_VERSION:
            raise ValueError("Portal database schema is newer than this application")
        columns = {row[1] for row in db.execute("PRAGMA table_info(accounts)")}
        if "totp_secret" not in columns:
            db.execute("ALTER TABLE accounts ADD COLUMN totp_secret TEXT")
        if current is None:
            db.execute("INSERT INTO schema_meta VALUES(1,?)", (SCHEMA_VERSION,))
        elif current[0] < SCHEMA_VERSION:
            db.execute("UPDATE schema_meta SET version=? WHERE id=1", (SCHEMA_VERSION,))


def backup_database(path: Path) -> bytes:
    """Create a consistent SQLite snapshot without exposing an open WAL file."""
    with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False) as handle:
        temp_path = Path(handle.name)
    try:
        with closing(sqlite3.connect(path)) as source, closing(sqlite3.connect(temp_path)) as target:
            source.backup(target)
        return temp_path.read_bytes()
    finally:
        temp_path.unlink(missing_ok=True)


def restore_database(path: Path, raw: bytes) -> None:
    """Validate an uploaded SQLite portal snapshot before replacing current data."""
    required = {"accounts", "sessions", "devices", "observations", "tasks", "reports"}
    with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False) as handle:
        temp_path = Path(handle.name)
    try:
        temp_path.write_bytes(raw)
        try:
            with closing(sqlite3.connect(temp_path)) as uploaded:
                integrity = uploaded.execute("PRAGMA integrity_check").fetchone()
                if not integrity or integrity[0] != "ok":
                    raise ValueError("incomplete")
                tables = {
                    row[0]
                    for row in uploaded.execute("SELECT name FROM sqlite_master WHERE type='table'")
                }
                if not required.issubset(tables):
                    raise ValueError("incomplete")
                if not uploaded.execute(
                    "SELECT 1 FROM accounts WHERE role='admin' AND enabled=1"
                ).fetchone():
                    raise ValueError("incomplete")
                with closing(sqlite3.connect(path)) as target:
                    uploaded.backup(target)
        except sqlite3.DatabaseError as exc:
            raise ValueError("incomplete") from exc
    finally:
        temp_path.unlink(missing_ok=True)
    for suffix in ("-wal", "-shm"):
        sidecar = path.with_name(path.name + suffix)
        sidecar.unlink(missing_ok=True)
    initialize(path)


def audit(db, actor: str, event: str, target="") -> None:
    db.execute(
        "INSERT INTO audit(occurred,actor,event,target) VALUES(?,?,?,?)",
        (now(), actor, event, str(target)),
    )


def account(db, actor: str, name: str, role: str, password: str | None, enabled: bool) -> None:
    previous = db.execute("SELECT * FROM accounts WHERE name=?", (name,)).fetchone()
    if not previous and not password:
        raise ValueError("password_required")
    if role not in ROLES or (
        password is not None and not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH
    ):
        raise ValueError("invalid_account")
    if (
        previous
        and previous["role"] == "admin"
        and previous["enabled"]
        and (role != "admin" or not enabled)
        and not db.execute(
            "SELECT 1 FROM accounts WHERE role='admin' AND enabled AND name<>?", (name,)
        ).fetchone()
    ):
        raise ValueError("last_admin")
    encoded = HASHER.hash(password) if password else previous["password"]
    db.execute(
        """INSERT INTO accounts(name,role,password,enabled) VALUES(?,?,?,?)
        ON CONFLICT(name) DO UPDATE SET role=excluded.role,password=excluded.password,enabled=excluded.enabled""",
        (name, role, encoded, enabled),
    )
    db.execute("DELETE FROM sessions WHERE account=?", (name,))
    audit(
        db,
        actor,
        "account.updated" if previous else "account.created",
        f"{name} / {role} / {int(enabled)}",
    )


def reset_all(db: sqlite3.Connection, keep_account: str | None = None, keep_session: str | None = None) -> None:
    """Remove all portal data while keeping the signed-in administrator able to continue."""
    db.execute("DELETE FROM artifacts")
    db.execute("DELETE FROM schedules")
    db.execute("DELETE FROM backups")
    db.execute("DELETE FROM report_files")
    db.execute("DELETE FROM reports")
    db.execute("DELETE FROM tasks")
    db.execute("DELETE FROM observations")
    db.execute("DELETE FROM devices")
    db.execute("DELETE FROM audit")
    db.execute("UPDATE theme SET title='FortiCheck',color='#235bd9',logo=NULL WHERE id=1")
    if keep_account:
        db.execute("DELETE FROM sessions WHERE account<>? OR digest<>?", (keep_account, keep_session or ""))
        db.execute("DELETE FROM accounts WHERE name<>?", (keep_account,))
    else:
        db.execute("DELETE FROM sessions")
        db.execute("DELETE FROM accounts")
    audit(db, keep_account or "system", "data.reset")


def remove_device(db, key: int) -> str | None:
    row = db.execute("SELECT name FROM devices WHERE id=?", (key,)).fetchone()
    if row is None:
        return None
    name = row["name"]
    for schedule in db.execute("SELECT id FROM schedules WHERE device=?", (key,)):
        db.execute("DELETE FROM artifacts WHERE schedule=?", (schedule["id"],))
    db.execute("DELETE FROM schedules WHERE device=?", (key,))
    db.execute("DELETE FROM backups WHERE device=?", (name,))
    db.execute("DELETE FROM tasks WHERE device=?", (key,))
    db.execute("DELETE FROM observations WHERE device=?", (key,))
    for report in db.execute("SELECT id FROM reports WHERE device=?", (name,)):
        db.execute("DELETE FROM report_files WHERE report=?", (report["id"],))
    db.execute("DELETE FROM reports WHERE device=?", (name,))
    db.execute("DELETE FROM devices WHERE id=?", (key,))
    return name


def observation(report: dict[str, Any], today: date) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    policies = report["policies"]
    total = len(policies)

    def rate(field):
        return percentage(sum(bool(p[field]) for p in policies), total)

    metrics = {
        "policies": total,
        "domains": len(report["domains"]),
        "coverage": report["coverage"],
        "governance": report["compliance"],
        "ownership": rate("owner"),
        "approval": rate("approved_by"),
        "documentation": rate("documented"),
        "reviews": percentage(
            sum(not p["review_checks"] for p in policies),
            total,
        ),
        "exceptions": sum(e["status"] == "active" for e in report["exceptions"]),
        "pending": report["pending"],
    }
    if report["security"]:
        metrics.update(report["security"])
    actions = [a for a in report["actions"] if a["status"] == "pending"]
    if len({a["id"] for a in actions}) != len(actions):
        raise ValueError("duplicate_actions")
    return metrics, actions


def prepare(
    data: bytes,
    register: Register,
    today: date,
    *,
    trust_overrides: dict[str, int] | None = None,
    rules: str | None = None,
    expected_sha256: str | None = None,
    options: Options | None = None,
    min_severity: str | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]], Assessment]:
    inv = inspect_backup(data)
    if inv.errors or not any(c["tables"] for c in inv.counts.values()):
        raise ValueError("incomplete")
    settings = options or Options(expected_sha256=expected_sha256)
    if expected_sha256 and settings.expected_sha256 is None:
        settings.expected_sha256 = expected_sha256
    assessment = assess_backup(
        data,
        register,
        settings,
        today,
        trust_overrides=trust_overrides,
        rules=rules,
        min_severity=min_severity,
    )
    report = assessment.management
    if not report["backup"]["reliable"]:
        raise ValueError("checksum" if not inv.errors else "incomplete")
    metrics, actions = observation(report, today)
    return metrics, actions, assessment


def ingest(
    db,
    actor: str,
    name: str,
    metrics: dict,
    actions: list,
    observed: str,
    *,
    keep_findings: bool = False,
) -> int:
    db.execute("INSERT OR IGNORE INTO devices(name) VALUES(?)", (name,))
    device = db.execute("SELECT id FROM devices WHERE name=?", (name,)).fetchone()[0]
    old = {r["ref"]: r for r in db.execute("SELECT * FROM tasks WHERE device=?", (device,))}
    due = (date.fromisoformat(observed[:10]) + timedelta(days=30)).isoformat()
    opened = closed = 0
    for item in actions:
        ref = item["id"]
        prev = old.pop(ref, None)
        if not prev:
            db.execute(
                """INSERT INTO tasks(device,ref,kind,owner,due,status,opened)
                           VALUES(?,?,?,?,?,'open',?)""",
                (device, ref, item["check"], item["owner"], due, observed),
            )
            opened += 1
        elif prev["status"] in {"closed", "absent"}:
            db.execute(
                """UPDATE tasks SET opened=?,closed=NULL,due=?,status='open',
                           version=version+1 WHERE id=?""",
                (observed, due, prev["id"]),
            )
            opened += 1
    for item in old.values():
        if keep_findings and str(item["ref"]).startswith("finding/"):
            continue
        if item["status"] in {"open", "progress"}:
            db.execute(
                "UPDATE tasks SET status='absent',closed=?,version=version+1 WHERE id=?",
                (observed, item["id"]),
            )
            closed += 1
    db.execute(
        "INSERT INTO observations(device,observed,metrics) VALUES(?,?,?)",
        (device, observed, json.dumps(dict(metrics, opened=opened, absent=closed))),
    )
    audit(db, actor, "inventory.import", device)
    return device


def _observations(db, devices, device):
    """Read the recent fleet history, plus the last two records of inactive devices."""
    months = defaultdict(dict)
    history = []
    query = "SELECT device,observed,metrics FROM observations"
    order = " ORDER BY observed DESC, id DESC"
    where = " WHERE device=?"
    recent = db.execute(query + where + order, (device,)) if device else db.execute(query + order)

    def unpack(row):
        return dict(json.loads(row["metrics"]), observed=row["observed"])

    truncated = False
    for row in recent:
        key = row["device"]
        d = devices[key]
        month = row["observed"][:7]
        in_trend = month in months or len(months) < 12
        if len(history) == 48:
            if not in_trend:
                truncated = True
                break
            if key in months[month] and d["previous"] is not None:
                continue
        current = unpack(row)
        if "latest" not in d:
            d["latest"] = current
        elif d["previous"] is None:
            d["previous"] = current
        if in_trend:
            months[month].setdefault(key, current)
        if len(history) < 48:
            history.append(dict(current, device=key))

    if truncated:
        for d in devices.values():
            if d["previous"] is not None:
                continue
            rows = db.execute(query + where + order + " LIMIT 2", (d["id"],))
            for field, row in zip(("latest", "previous"), rows):
                d[field] = unpack(row)
    history.reverse()
    return months, history


def dashboard(db, device: int | None = None, masked: bool = False) -> dict:
    """Use the latest observation per device in each observed month."""
    params = (device,) if device else ()
    devices = {}
    for row in db.execute(
        "SELECT * FROM devices" + (" WHERE id=?" if device else "") + " ORDER BY id", params
    ):
        d = dict(row)
        if masked:
            d.update(name=f"FW-{d['id']:03}", asset="")
        d.update(previous=None, open=0, late=0)
        devices[d["id"]] = d
    if device and not devices:
        raise ValueError("missing_device")
    where = " WHERE device=?" if device else ""
    months, history = _observations(db, devices, device)
    trend = []
    for month, group in sorted(months.items()):
        rates = [r["governance"] for r in group.values() if r["governance"] is not None]
        trend.append(
            {
                "month": month,
                "devices": len(group),
                "governance": round(sum(rates) / len(rates), 1) if rates else None,
                "pending": sum(r["pending"] for r in group.values()),
            }
        )
    today = datetime.now(UTC).date()
    tasks = []
    aging = [0, 0, 0, 0]
    counts = Counter()
    for row in db.execute("SELECT * FROM tasks" + where + " ORDER BY id DESC", params):
        task = dict(row)
        if masked:
            task.update(ref=f"T-{task['id']}", owner="")
        age = (
            date.fromisoformat(task["closed"][:10]) if task["closed"] else today
        ) - date.fromisoformat(task["opened"][:10])
        task["age"] = max(0, age.days)
        task["late"] = bool(not task["closed"] and task["due"] and task["due"] < today.isoformat())
        if not task["closed"]:
            d = devices[task["device"]]
            d["open"] += 1
            d["late"] += int(task["late"])
            aging[sum(task["age"] > limit for limit in (7, 30, 90))] += 1
        counts[task["status"]] += 1
        tasks.append(task)
    axes = ["documentation", "ownership", "approval", "reviews", "governance"]
    scores = {}
    for field in axes:
        data = [d["latest"][field] for d in devices.values() if d["latest"][field] is not None]
        scores[field] = round(sum(data) / len(data), 1) if data else None
    security = {}
    for field in (
        "risk",
        "cis",
        "findings",
        "hardening",
        "coverage",
        "network",
        "nat",
        "secrets",
        "vulnerabilities",
    ):
        values = [
            d["latest"][field]
            for d in devices.values()
            if d.get("latest") and d["latest"].get(field) is not None
        ]
        security[field] = round(sum(values) / len(values), 1) if values else None
    theme = dict(db.execute("SELECT * FROM theme").fetchone())
    if masked:
        theme.update(title="FortiCheck", logo=None)
    return {
        "devices": list(devices.values()),
        "tasks": tasks,
        "aging": aging,
        "counts": counts,
        "trend": trend,
        "history": history,
        "scores": scores,
        "security": security,
        "theme": theme,
        "masked": masked,
        "date": today.isoformat(),
    }
