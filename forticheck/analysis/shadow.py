"""Shadow and redundancy detection engines."""

from __future__ import annotations

import logging
from collections import defaultdict
from collections.abc import Iterator
from ipaddress import ip_network

from forticheck.analysis.logic import PolicyLogicEngine, selectors
from forticheck.models.canonical import PolicyRule
from forticheck.models.findings import Finding, FindingCategory, Severity

logger = logging.getLogger(__name__)


def _candidates(policies: list[PolicyRule]) -> Iterator[tuple[PolicyRule, list[PolicyRule]]]:
    """A covering rule must contain the first source address. Index earlier prefixes."""
    groups: dict[tuple[object, ...], list[PolicyRule]] = defaultdict(list)
    for rule in policies:
        if rule.enabled:
            groups[
                (frozenset(rule.source_zones), frozenset(rule.destination_zones), *selectors(rule))
            ].append(rule)
    for group in groups.values():
        prefixes: dict[tuple[int, int, int], list[int]] = defaultdict(list)
        masks: set[tuple[int, int]] = set()
        fallback: list[int] = []
        group.sort(key=lambda rule: rule.sequence)
        for i, rule in enumerate(group):
            try:
                nets = [ip_network(c, strict=False) for c in rule.resolved_src_cidrs]
            except ValueError:
                nets = []
            if not nets or rule.source_addresses_negate:
                yield rule, group[:i]
                fallback.append(i)
                continue
            first = nets[0]
            matches = set(fallback)
            for version, bits in masks:
                if version == first.version:
                    matches.update(
                        prefixes.get((version, bits, int(first.network_address) >> bits), ())
                    )
            if matches:
                yield rule, [group[j] for j in sorted(matches)]
            for net in nets:
                bits = net.max_prefixlen - net.prefixlen
                masks.add((net.version, bits))
                prefixes[(net.version, bits, int(net.network_address) >> bits)].append(i)


class ShadowDetector:
    """Detect shadow rules — policies that never match any traffic
    because they are fully covered by rules with higher priority (lower sequence).
    Uses zone-pair grouping to reduce comparisons (O(n²) only within each zone pair).
    """

    def __init__(self, logic_engine: PolicyLogicEngine | None = None) -> None:
        self.logic = logic_engine or PolicyLogicEngine()

    def detect(self, policies: list[PolicyRule]) -> list[Finding]:
        """Find all shadowed policies."""
        findings: list[Finding] = []
        for candidate, earlier in _candidates(policies):
            for upper in earlier:
                if self.logic.is_shadowed_by(candidate, upper):
                    is_conflict = candidate.action != upper.action
                    severity = Severity.HIGH if is_conflict else Severity.MEDIUM
                    shadow_type = "conflicting" if is_conflict else "full"

                    finding = Finding(
                        id=f"SHADOW-{candidate.id}",
                        category=FindingCategory.SHADOW_RULE,
                        severity=severity,
                        title=f"Shadow Rule Detected: Policy {candidate.id}",
                        description=(
                            f"Policy {candidate.id} is fully shadowed by policy "
                            f"{upper.id} (seq {upper.sequence}). "
                            f"Shadow type: {shadow_type}. "
                            f"{'Actions conflict.' if is_conflict else 'Same action — rule is unreachable.'}"
                        ),
                        affected_policies=[candidate.id, upper.id],
                        affected_zones=candidate.source_zones + candidate.destination_zones,
                        remediation=(
                            f"Review policy {candidate.id}. "
                            f"{'This rule has a conflicting action — potential security risk!' if is_conflict else 'Consider removing this unreachable rule.'}"
                        ),
                        details={
                            "shadowed_policy": candidate.id,
                            "shadowing_policy": upper.id,
                            "shadow_type": shadow_type,
                            "candidate_action": candidate.action.value,
                            "upper_action": upper.action.value,
                        },
                    )
                    findings.append(finding)
                    break  # One shadow finding per policy is enough

        logger.info("Shadow detection: found %d shadowed rules", len(findings))
        return findings


class RedundancyDetector:
    """Detect redundant rules — policies that, if removed,
    would not change the firewall's behavior.
    Uses zone-pair grouping to reduce comparisons.
    """

    def __init__(self, logic_engine: PolicyLogicEngine | None = None) -> None:
        self.logic = logic_engine or PolicyLogicEngine()

    def detect(self, policies: list[PolicyRule]) -> list[Finding]:
        """Find all redundant policies. Each pair (A, B) is reported only once."""
        findings: list[Finding] = []
        for candidate, earlier in _candidates(policies):
            for other in earlier:
                if self.logic.is_redundant_with(candidate, other) and candidate.id != other.id:
                    pair_key = tuple(sorted([candidate.id, other.id]))
                    finding = Finding(
                        id=f"REDUNDANT-{pair_key[0]}-{pair_key[1]}",
                        category=FindingCategory.REDUNDANT_RULE,
                        severity=Severity.LOW,
                        title=f"Redundant Rules: Policy {candidate.id} and {other.id}",
                        description=(
                            f"Policies {candidate.id} and {other.id} are redundant. "
                            f"Both have action '{candidate.action.value}' "
                            f"and cover overlapping traffic sets. Consider consolidating."
                        ),
                        affected_policies=[candidate.id, other.id],
                        remediation=(
                            f"Consider consolidating policies {candidate.id} and "
                            f"{other.id} to simplify the rule base."
                        ),
                        details={
                            "redundant_policy": candidate.id,
                            "covered_by": other.id,
                        },
                    )
                    findings.append(finding)
                    break

        logger.info("Redundancy detection: found %d redundant pairs", len(findings))
        return findings
