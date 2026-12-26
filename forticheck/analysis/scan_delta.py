"""Compare two stored analysis payloads for operational follow-up."""

from __future__ import annotations

from typing import Any


def _finding_ids(payload: dict[str, Any]) -> set[str]:
    return {str(item.get("id")) for item in payload.get("findings") or [] if item.get("id")}


def _path_ids(payload: dict[str, Any]) -> set[str]:
    keys = set()
    for path in payload.get("attack_paths") or []:
        keys.add(
            " → ".join(
                [str(path.get("start_zone") or "")]
                + [str(hop.get("destination_zone") or "") for hop in path.get("hops") or []]
            )
        )
    return keys


def compare_scans(previous: dict[str, Any] | None, current: dict[str, Any] | None) -> dict[str, Any] | None:
    """Return score and finding deltas between two analysis payloads."""
    if not previous or not current:
        return None
    if previous.get("management", {}).get("standalone") or current.get("management", {}).get("standalone"):
        return None
    before_findings = _finding_ids(previous)
    after_findings = _finding_ids(current)
    before_paths = _path_ids(previous)
    after_paths = _path_ids(current)
    return {
        "previous_risk": previous.get("device_risk_score"),
        "current_risk": current.get("device_risk_score"),
        "risk_delta": _delta(previous.get("device_risk_score"), current.get("device_risk_score")),
        "previous_cis": previous.get("cis_score"),
        "current_cis": current.get("cis_score"),
        "cis_delta": _delta(previous.get("cis_score"), current.get("cis_score")),
        "previous_findings": len(before_findings),
        "current_findings": len(after_findings),
        "opened_findings": sorted(after_findings - before_findings),
        "closed_findings": sorted(before_findings - after_findings),
        "opened_paths": sorted(after_paths - before_paths),
        "closed_paths": sorted(before_paths - after_paths),
    }


def _delta(before: Any, after: Any) -> float | None:
    try:
        return round(float(after) - float(before), 1)
    except (TypeError, ValueError):
        return None
