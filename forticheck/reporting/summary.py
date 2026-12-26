"""Aggregate existing findings for HTML, JSON and console reports."""

from __future__ import annotations

from collections import Counter, defaultdict

from forticheck.models.findings import Finding, FindingCategory, Severity


def export_levels(minimum: Severity | None) -> tuple[Severity, ...]:
    """Severity is declared from critical to informational."""
    levels = tuple(Severity)
    return levels[: levels.index(minimum) + 1] if minimum else levels


class FindingSummary:
    """Keep full assessment counts separate from the exported subset."""

    def __init__(self, findings: list[Finding], minimum: Severity | None = None) -> None:
        levels = tuple(Severity)
        allowed = set(export_levels(minimum))
        self.full_counts = {level.value: 0 for level in levels}
        self.by_severity: dict[str, list[Finding]] = {level.value: [] for level in levels}
        self.visible: list[Finding] = []
        self.cis_findings: list[Finding] = []
        self.hidden_cis = 0
        counts: dict[str, Counter[str]] = defaultdict(Counter)
        for finding in findings:
            severity = finding.severity.value
            self.full_counts[severity] += 1
            if finding.severity not in allowed:
                if finding.category == FindingCategory.CIS_BENCHMARK:
                    self.hidden_cis += 1
                continue
            self.visible.append(finding)
            self.by_severity[severity].append(finding)
            counts[finding.category.value][severity] += 1
            if finding.category == FindingCategory.CIS_BENCHMARK:
                self.cis_findings.append(finding)

        self.severity_counts = {key: len(group) for key, group in self.by_severity.items()}
        self.category_counts = {key: group.total() for key, group in counts.items()}
        self.categories = [
            {
                "key": key,
                "name": key.replace("_", " ").title(),
                "count": self.category_counts[key],
                "severities": {level.value: counts[key][level.value] for level in levels},
            }
            for key in sorted(counts, key=lambda key: (-self.category_counts[key], key))
        ]
