"""Accepted-risk exceptions loaded from YAML."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from forticheck.models.findings import Finding


@dataclass
class AcceptedRisk:
    finding_pattern: str = ""
    policy_id_pattern: str = ""
    category_pattern: str = ""
    justification: str = ""
    approved_by: str = ""
    expires: str = ""


DEFAULT_EXCEPTION_FILES = (
    "exceptions.yaml",
    "exceptions.local.yaml",
    "accepted_risks.yaml",
    "config/exceptions.yaml",
)


def discover_exceptions(
    explicit: str | Path | None = None, config: str | Path | None = None
) -> Path | None:
    """Return an explicit exceptions file, or the first default file that exists."""
    if explicit:
        return Path(explicit)
    candidates: list[Path] = []
    if config:
        parent = Path(config).resolve().parent
        candidates.extend(parent / name for name in DEFAULT_EXCEPTION_FILES)
    candidates.extend(Path(name) for name in DEFAULT_EXCEPTION_FILES)
    seen: set[Path] = set()
    for path in candidates:
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        if path.is_file():
            return path
    return None


def load_exceptions(path: str | Path | None) -> list[AcceptedRisk]:
    if not path:
        return []
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not data:
        return []
    if not isinstance(data, dict) or not isinstance(data.get("accepted_risks", []), list):
        raise TypeError("Accepted risks YAML must contain an accepted_risks list")
    result: list[AcceptedRisk] = []
    for item in data.get("accepted_risks", []):
        if not isinstance(item, dict):
            continue
        result.append(
            AcceptedRisk(
                finding_pattern=str(item.get("finding_pattern", "") or ""),
                policy_id_pattern=str(item.get("policy_id_pattern", "") or ""),
                category_pattern=str(item.get("category_pattern", "") or ""),
                justification=str(item.get("justification", "") or ""),
                approved_by=str(item.get("approved_by", "") or ""),
                expires=str(item.get("expires", "") or ""),
            )
        )
    return result


def _expired(value: str) -> bool:
    if not value:
        return False
    try:
        expires = datetime.fromisoformat(value)
    except ValueError:
        return False
    now = datetime.now(UTC) if expires.tzinfo else datetime.now()
    return now > expires


def finding_matches(finding: Finding, exception: AcceptedRisk) -> bool:
    if _expired(exception.expires):
        return False
    haystack = f"{finding.title} {finding.description}".lower()
    if exception.finding_pattern and exception.finding_pattern.lower() not in haystack:
        return False
    if exception.policy_id_pattern and exception.policy_id_pattern not in finding.affected_policies:
        return False
    category = finding.category.value.replace("_", " ")
    if exception.category_pattern:
        needle = exception.category_pattern.lower()
        if needle not in finding.category.value.lower() and needle not in category:
            return False
    return bool(
        exception.finding_pattern or exception.policy_id_pattern or exception.category_pattern
    )


def split_accepted(
    findings: list[Finding], exceptions: list[AcceptedRisk]
) -> tuple[list[Finding], list[dict[str, Any]]]:
    remaining: list[Finding] = []
    accepted: list[dict[str, Any]] = []
    for finding in findings:
        matched = next((item for item in exceptions if finding_matches(finding, item)), None)
        if matched is None:
            remaining.append(finding)
            continue
        accepted.append(
            {
                "id": finding.id,
                "title": finding.title,
                "category": finding.category.value,
                "severity": finding.severity.value,
                "affected_policies": finding.affected_policies,
                "justification": matched.justification,
                "approved_by": matched.approved_by,
                "expires": matched.expires,
            }
        )
    return remaining, accepted
