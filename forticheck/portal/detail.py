"""Structured analysis payloads for in-portal review."""

from __future__ import annotations

import json
import sqlite3
import zlib
from pathlib import Path
from typing import Any

from forticheck.analysis.scan_delta import compare_scans
from forticheck.management.inventory import identity
from forticheck.portal.store import connect
from forticheck.portal.vault import backup_status


def load_file(db: sqlite3.Connection, key: int, fmt: str) -> bytes | None:
    row = db.execute(
        "SELECT content FROM report_files WHERE report=? AND format=?", (key, fmt)
    ).fetchone()
    return None if row is None else zlib.decompress(row[0])


SENSITIVE_KEYS = {"owner", "approved_by", "justification", "reason"}


def mask_payload(payload: dict[str, Any], key: int) -> dict[str, Any]:
    label = f"R-{key}"
    data = json.loads(json.dumps(payload))
    hostnames = {
        str(data[field])
        for field in ("device_hostname", "before_hostname", "after_hostname")
        if isinstance(data.get(field), str) and data[field]
    }

    def scrub(value: Any) -> Any:
        if isinstance(value, dict):
            result = {}
            for name, item in value.items():
                if name in SENSITIVE_KEYS and isinstance(item, str):
                    result[name] = ""
                else:
                    result[name] = scrub(item)
            return result
        if isinstance(value, list):
            return [scrub(item) for item in value]
        if isinstance(value, str):
            for hostname in hostnames:
                if hostname and hostname in value:
                    value = value.replace(hostname, label)
            return value
        return value

    data = scrub(data)
    if not isinstance(data, dict):
        raise TypeError("Invalid report payload")
    if "device_hostname" in data:
        data["device_hostname"] = label
    if "before_hostname" in data:
        data["before_hostname"] = label
    if "after_hostname" in data:
        data["after_hostname"] = label
    management = data.get("management")
    if isinstance(management, dict):
        management["device"] = label
        if isinstance(management.get("baseline"), dict):
            management["baseline"]["file"] = (
                "baseline" if management["baseline"].get("file") else ""
            )
        for index, peer in enumerate(management.get("peers") or [], start=1):
            if isinstance(peer, dict) and peer.get("file"):
                peer["file"] = f"peer-{index}"
    scope = data.get("analysis_scope")
    inputs = scope.get("inputs") if isinstance(scope, dict) else None
    if isinstance(inputs, dict) and inputs.get("exceptions"):
        inputs["exceptions"] = "[redacted]"
    return data


def analysis_detail(path: Path, key: int, masked: bool) -> dict[str, Any] | None:
    with connect(path) as db:
        row = db.execute("SELECT * FROM reports WHERE id=?", (key,)).fetchone()
        if row is None:
            return None
        formats = [
            item[0]
            for item in db.execute(
                "SELECT format FROM report_files WHERE report=? ORDER BY format", (key,)
            )
        ]
        raw = load_file(db, key, "json")
        device = db.execute("SELECT id FROM devices WHERE name=?", (row["device"],)).fetchone()
        payload = json.loads(raw) if raw else None
        tasks: list[dict[str, Any]] = []
        previous = previous_raw = None
        if payload and row["kind"] == "analyze":
            previous = db.execute(
                """SELECT id,summary FROM reports WHERE device=? AND kind='analyze'
                   AND (observed,id)<(?,?) ORDER BY observed DESC,id DESC LIMIT 1""",
                (row["device"], row["observed"], key),
            ).fetchone()
            previous_raw = load_file(db, previous[0], "json") if previous else None
            if device and not masked:
                scope = (payload.get("analysis_scope") or {}).get("task_scope")
                prefix = ("finding", scope) if scope else ("finding",)
                refs = [
                    identity(*prefix, str(f.get("category")), str(f.get("id")))
                    for f in payload.get("findings") or []
                ]
                for offset in range(0, len(refs), 500):
                    batch = refs[offset : offset + 500]
                    placeholders = ",".join("?" for _ in batch)
                    tasks.extend(
                        dict(item)
                        for item in db.execute(
                            f"SELECT * FROM tasks WHERE device=? AND ref IN ({placeholders})",
                            (device[0], *batch),
                        )
                    )
    previous_payload = json.loads(previous_raw) if previous_raw else None
    summary = json.loads(row["summary"])
    after_ids = summary.pop("_finding_index", None)
    before_ids = json.loads(previous["summary"]).get("_finding_index") if previous else None
    delta = (
        compare_scans(previous_payload, payload, before_ids=before_ids, after_ids=after_ids)
        if row["kind"] == "analyze"
        else None
    )
    if delta and masked:
        for field in ("opened_findings", "closed_findings", "opened_paths", "closed_paths"):
            delta[field] = [f"#{n + 1}" for n in range(len(delta[field]))]
    if payload is not None and masked:
        payload = mask_payload(payload, key)
    record = dict(row)
    record["device_id"] = device[0] if device else None
    record["summary"] = summary
    record["formats"] = [] if masked else formats
    if not masked and row["kind"] in {"analyze", "manage"} and "json" in formats:
        record["formats"] = list(dict.fromkeys([*formats, "xlsx", "docx"]))
    if masked:
        record["device"] = f"R-{key}"
    record["payload"] = payload
    record["masked"] = masked
    record["tasks"] = tasks
    record["delta"] = delta
    record["previous_id"] = previous[0] if previous else None
    record["backup"] = None if masked else backup_status(path, key)
    return record
