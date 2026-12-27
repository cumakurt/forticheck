"""Detect mergeable policies that share match criteria except one dimension."""

from __future__ import annotations

from collections import defaultdict

from forticheck.models.canonical import PolicyRule
from forticheck.models.findings import Finding, FindingCategory, Severity


def _key(values: list[str]) -> tuple[str, ...]:
    return tuple(sorted(item.lower() for item in values))


class MergeableRuleDetector:
    """Find allow rules that can be collapsed without changing intent."""

    def detect(self, policies: list[PolicyRule]) -> list[Finding]:
        enabled = [policy for policy in policies if policy.enabled]
        findings: list[Finding] = []
        findings.extend(self._service_merge(enabled))
        findings.extend(self._address_merge(enabled))
        return findings

    def _service_merge(self, policies: list[PolicyRule]) -> list[Finding]:
        buckets: dict[tuple[object, ...], list[PolicyRule]] = defaultdict(list)
        for policy in policies:
            buckets[
                (
                    _key(policy.source_zones),
                    _key(policy.destination_zones),
                    _key(policy.source_addresses),
                    _key(policy.destination_addresses),
                    policy.action.value,
                )
            ].append(policy)
        findings: list[Finding] = []
        for group in buckets.values():
            if len(group) < 2:
                continue
            services = {_key(policy.services) for policy in group}
            if len(services) == 1:
                continue
            ids = [policy.id for policy in group]
            combined = sorted({service for policy in group for service in policy.services})
            findings.append(
                Finding(
                    id="MERGE-SVC-" + "-".join(ids),
                    category=FindingCategory.MERGEABLE_RULE,
                    severity=Severity.MEDIUM,
                    title=f"Mergeable rules (service): {', '.join(ids)}",
                    description=(
                        "These policies share source, destination and action but use "
                        f"different services. Combined services: {', '.join(combined)}."
                    ),
                    affected_policies=ids,
                    remediation="Merge the rules into one policy with the combined service set.",
                    details={"merge": "service", "services": combined},
                )
            )
        return findings

    def _address_merge(self, policies: list[PolicyRule]) -> list[Finding]:
        buckets: dict[tuple[object, ...], list[PolicyRule]] = defaultdict(list)
        for policy in policies:
            buckets[
                (
                    _key(policy.source_zones),
                    _key(policy.destination_zones),
                    _key(policy.services),
                    policy.action.value,
                )
            ].append(policy)
        findings: list[Finding] = []
        for group in buckets.values():
            if len(group) < 2:
                continue
            addresses = {
                (_key(policy.source_addresses), _key(policy.destination_addresses))
                for policy in group
            }
            if len(addresses) == 1:
                continue
            ids = [policy.id for policy in group]
            findings.append(
                Finding(
                    id="MERGE-ADDR-" + "-".join(ids),
                    category=FindingCategory.MERGEABLE_RULE,
                    severity=Severity.LOW,
                    title=f"Mergeable rules (address): {', '.join(ids)}",
                    description=(
                        "These policies share interfaces, services and action but use "
                        "different address objects that could be grouped."
                    ),
                    affected_policies=ids,
                    remediation="Combine the address objects into groups and keep a single policy.",
                    details={"merge": "address"},
                )
            )
        return findings
