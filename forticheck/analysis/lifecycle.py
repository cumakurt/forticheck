"""Calendar-day evidence from FortiOS policy expiry and direct one-time schedules."""

from __future__ import annotations

from calendar import monthrange
from datetime import UTC, date, datetime
from typing import Any


def review_evidence(reviewed: date | None, due: date | None, today: date) -> list[str]:
    """Keep review evidence distinct from the governance requirement to schedule a review."""
    checks = []
    if not reviewed:
        checks.append("review-date-missing")
    elif reviewed > today:
        checks.append("future-review-date")
    else:
        year = reviewed.year + int(reviewed.month > 6)
        month = (reviewed.month + 5) % 12 + 1
        day = min(reviewed.day, monthrange(year, month)[1])
        if (year, month, day) < (today.year, today.month, today.day):
            checks.append("review-too-old")
    if not due:
        checks.append("review-unscheduled")
    elif due < today:
        checks.append("review-overdue")
    return checks


def _timestamp(local: str, utc: str, fmt: str) -> datetime:
    if utc and utc != "0":
        return datetime.fromtimestamp(int(utc), UTC)
    return datetime.strptime(local, fmt)


def deadlines(
    policies: list[dict[str, Any]],
    schedules: dict[tuple[str, str], dict[str, Any]],
    today: date,
    window: int,
) -> list[dict[str, Any]]:
    rows = []
    for policy in policies:
        if not policy["enabled"]:
            continue
        domain, pid = policy["vdom"], policy["id"]
        sources = []
        if policy["policy_expiry"]:
            sources.append(
                (
                    "policy",
                    {
                        "end": policy["policy_expiry_date"],
                        "end-utc": policy["policy_expiry_date_utc"],
                    },
                    "%Y-%m-%d %H:%M:%S",
                )
            )
        schedule = schedules.get((domain, policy["schedule"]))
        if schedule is not None:
            sources.append(("schedule", schedule, "%H:%M %Y/%m/%d"))
        for source, fields, fmt in sources:
            row = {
                "vdom": domain,
                "id": pid,
                "name": policy["name"],
                "source": source,
                "schedule": policy["schedule"] if source == "schedule" else "",
                "expires": None,
                "days": None,
                "status": "invalid",
                "basis": None,
            }
            try:
                end = _timestamp(fields.get("end", ""), fields.get("end-utc", ""), fmt)
                if fields.get("start") or fields.get("start-utc"):
                    start = _timestamp(fields.get("start", ""), fields.get("start-utc", ""), fmt)
                    if start.tzinfo == end.tzinfo and start >= end:
                        raise ValueError("Invalid time range")
                days = (end.date() - today).days
                row.update(
                    expires=end.date().isoformat(),
                    days=days,
                    basis="UTC" if end.tzinfo else "local",
                    status="expired" if days < 0 else "expiring" if days <= window else "later",
                )
            except (ValueError, OverflowError, OSError):
                pass
            rows.append(row)
    return sorted(rows, key=lambda row: row["expires"] or "")
