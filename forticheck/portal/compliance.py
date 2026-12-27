"""Control evidence pinned to the portal observation that produced its score."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any

from forticheck.management.inventory import identity
from forticheck.portal.detail import load_file
from forticheck.portal.reports import CONTROLS
from forticheck.portal.store import connect, dashboard

CHECKS = {
    "documentation": {"missing-description"},
    "governance": {
        "missing-name",
        "naming-standard",
        "duplicate-name",
        "missing-description",
        "missing-owner",
        "approval-pending",
        "review-unscheduled",
        "review-overdue",
        "future-review-date",
    },
    "approval": {"approval-pending"},
    "ownership": {"missing-owner"},
    "reviews": {
        "review-unscheduled",
        "review-overdue",
        "future-review-date",
        "review-date-missing",
        "review-too-old",
    },
}


def evidence(policy: dict[str, Any], control: str, observed: str, masked: bool) -> dict[str, Any]:
    # Assess the source record first. Redacting a person's name must not remove evidence.
    checks = [code for code in policy.get("checks", []) if code in CHECKS[control]]
    if control == "reviews":
        if "review_checks" in policy:
            checks = policy["review_checks"]
        elif not policy.get("reviewed_on"):
            checks.append("review-date-missing")
        elif policy["reviewed_on"] > observed and "future-review-date" not in checks:
            checks.append("future-review-date")
    elif control == "approval":
        checks = [] if policy.get("approved_by") else ["approval-pending"]
    elif control == "ownership":
        checks = [] if policy.get("owner") else ["missing-owner"]
    elif control == "documentation":
        checks = [] if policy.get("documented") else ["missing-description"]
    return {
        **policy,
        "checks": checks,
        "passed": not checks,
        "owner": "" if masked else policy.get("owner", ""),
        "approved_by": "" if masked else policy.get("approved_by", ""),
        "has_owner": bool(policy.get("owner")),
        "approved": bool(policy.get("approved_by")),
    }


def control_view(path: Path, control: str, device: int | None, masked: bool) -> dict[str, Any]:
    mapping = {key: title for title, key in CONTROLS}
    mapping["ownership"] = "FortiCheck"
    if control not in mapping:
        raise KeyError(control)
    with connect(path) as db:
        data = dashboard(db, device, masked)
        tasks = defaultdict(list)
        for task in data["tasks"]:
            if task["kind"] in CHECKS[control] and task["status"] != "absent":
                tasks[task["device"]].append(task)
        devices = []
        for item in data["devices"]:
            latest = item["latest"]
            observed = latest.get("assessment_date", latest["observed"][:10])
            # Legacy observations have no report ID. Only match a web report at the
            # same import time, never an unrelated CLI export or an older backup.
            source = db.execute(
                """SELECT r.id FROM reports r JOIN devices d ON d.name=r.device
                   WHERE d.id=? AND r.archived=0 AND r.origin='web'
                   AND r.kind IN ('analyze','manage')
                   AND (r.id=? OR (? IS NULL AND r.observed=?))
                   ORDER BY r.id DESC LIMIT 1""",
                (item["id"], latest.get("report_id"), latest.get("report_id"), latest["observed"]),
            ).fetchone()
            raw = load_file(db, source["id"], "json") if source else None
            payload = json.loads(raw) if raw else {}
            management = payload.get("management") or payload
            policies = []
            waived = {a["id"] for a in management.get("actions", []) if a["status"] == "excepted"}
            for policy in management.get("policies", []):
                row = evidence(policy, control, observed, masked)
                row["excepted"] = [
                    code
                    for code in row["checks"]
                    if any(
                        identity(prefix, row["vdom"], str(row["id"]), code) in waived
                        for prefix in ("policy", "review")
                    )
                ]
                policies.append(row)
            devices.append(
                {
                    "id": item["id"],
                    "name": item["name"],
                    "score": latest.get(control),
                    "observed": observed,
                    "analysis": source["id"] if raw else None,
                    "policies": policies,
                    "tasks": tasks[item["id"]],
                    "failed": sum(not row["passed"] for row in policies),
                    "legacy": control == "reviews"
                    and any("review_checks" not in p for p in policies),
                }
            )
    return {
        "control": control,
        "title": mapping[control],
        "score": data["scores"].get(control),
        "devices": devices,
        "date": data["date"],
        "masked": masked,
    }


def overview(path: Path, device: int | None, masked: bool) -> dict[str, Any]:
    with connect(path) as db:
        data = dashboard(db, device, masked)

    def summary(title: str, key: str) -> dict[str, Any]:
        return {
            "title": title,
            "key": key,
            "score": data["scores"].get(key),
            "devices": sum(d["latest"].get(key) is not None for d in data["devices"]),
            "open": sum(t["kind"] in CHECKS[key] and not t["closed"] for t in data["tasks"]),
        }

    return {
        "controls": [summary(title, key) for title, key in CONTROLS],
        "internal": [summary("FortiCheck", "ownership")],
        "date": data["date"],
        "masked": masked,
    }
