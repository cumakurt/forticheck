"""Structured analysis payloads for in-portal review."""

from __future__ import annotations

import json
import zlib
from typing import Any

from forticheck.analysis.scan_delta import compare_scans
from forticheck.portal.store import connect
from forticheck.portal.vault import backup_status


def load_file(db, key: int, fmt: str) -> bytes | None:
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
            management["baseline"]["file"] = "baseline" if management["baseline"].get("file") else ""
        for index, peer in enumerate(management.get("peers") or [], start=1):
            if isinstance(peer, dict) and peer.get("file"):
                peer["file"] = f"peer-{index}"
    scope = data.get("analysis_scope")
    inputs = scope.get("inputs") if isinstance(scope, dict) else None
    if isinstance(inputs, dict) and inputs.get("exceptions"):
        inputs["exceptions"] = "[redacted]"
    return data


def analysis_detail(path, key: int, masked: bool) -> dict[str, Any] | None:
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
        previous = db.execute(
            """SELECT id FROM reports WHERE device=? AND kind='analyze' AND id<?
               ORDER BY id DESC LIMIT 1""",
            (row["device"], key),
        ).fetchone()
        previous_raw = load_file(db, previous[0], "json") if previous else None
        tasks = []
        if device:
            tasks = [
                dict(item)
                for item in db.execute(
                    "SELECT * FROM tasks WHERE device=? AND ref LIKE 'finding/%' ORDER BY id",
                    (device[0],),
                )
            ]
    payload = json.loads(raw) if raw else None
    previous_payload = json.loads(previous_raw) if previous_raw else None
    if payload is not None and masked:
        payload = mask_payload(payload, key)
        if previous_payload is not None:
            previous_payload = mask_payload(previous_payload, previous[0])
        for task in tasks:
            task.update(ref=f"T-{task['id']}", owner="")
    record = dict(row)
    record["device_id"] = device[0] if device else None
    record["summary"] = json.loads(record["summary"])
    record["formats"] = [] if masked else formats
    if not masked and row["kind"] == "analyze" and "json" in formats:
        record["formats"] = list(dict.fromkeys([*formats, "xlsx", "docx"]))
    if masked:
        record["device"] = f"R-{key}"
    record["payload"] = payload
    record["masked"] = masked
    record["tasks"] = tasks
    record["delta"] = compare_scans(previous_payload, payload) if row["kind"] == "analyze" else None
    record["previous_id"] = previous[0] if previous else None
    record["backup"] = None if masked else backup_status(path, key)
    return record
