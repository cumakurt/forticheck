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


def _scope(payload: dict[str, Any]) -> tuple[object, ...]:
    scope = payload.get("analysis_scope") or {}
    inputs = scope.get("inputs") or {}
    return (
        scope.get("vdom") or "root",
        scope.get("task_scope") or "",
        bool(scope.get("only_target")),
        sorted(scope.get("targets") or []),
        inputs.get("rules") or "",
        inputs.get("exceptions") or "",
        inputs.get("trust_overrides") or {},
        bool(scope.get("exceptions")),
    )


def compare_scans(
    previous: dict[str, Any] | None,
    current: dict[str, Any] | None,
    *,
    before_ids: list[str] | None = None,
    after_ids: list[str] | None = None,
) -> dict[str, Any] | None:
    """Return score and finding deltas between two analysis payloads."""
    if not previous or not current:
        return None
    if (previous.get("management") or {}).get("standalone") or (
        current.get("management") or {}
    ).get("standalone"):
        return None
    if _scope(previous) != _scope(current):
        return None
    for payload, ids in ((previous, before_ids), (current, after_ids)):
        summary = payload.get("finding_summary") or {}
        total = summary.get("total")
        if ids is None and (
            summary.get("minimum_severity")
            or (total is not None and total != len(payload.get("findings") or []))
        ):
            # Legacy/externally filtered files lack a complete comparison index.
            return None
    before_findings = set(before_ids) if before_ids is not None else _finding_ids(previous)
    after_findings = set(after_ids) if after_ids is not None else _finding_ids(current)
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
