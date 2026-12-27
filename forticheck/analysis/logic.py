"""Policy logic engine — determines subset/superset relationships between policies.

This is the foundation for shadow and redundancy detection.
Uses IP set comparison via netaddr for accurate CIDR overlap analysis.
"""

from __future__ import annotations

import logging
from enum import Enum
from functools import lru_cache

from netaddr import IPSet
from netaddr.core import AddrFormatError

from forticheck.models.canonical import PolicyRule

logger = logging.getLogger(__name__)


class PolicyRelation(str, Enum):
    """Relationship between two policies."""

    SUBSET = "subset"  # A ⊂ B (A is fully covered by B)
    SUPERSET = "superset"  # A ⊃ B (A fully covers B)
    EQUAL = "equal"  # A = B
    OVERLAP = "overlap"  # A ∩ B ≠ ∅ (partial overlap)
    DISJOINT = "disjoint"  # A ∩ B = ∅ (no overlap)


class PolicyLogicEngine:
    """Compares policies as traffic sets to determine logical relationships."""

    def compare(self, policy_a: PolicyRule, policy_b: PolicyRule) -> PolicyRelation:
        """Determine the relationship between two policies.

        A policy is modeled as: (src_ip_set × dst_ip_set × zone_pair × service_set)
        """
        # Zone pair must match for comparison to be relevant
        if not self._zones_overlap(policy_a, policy_b):
            return PolicyRelation.DISJOINT

        if set(policy_a.source_zones) != set(policy_b.source_zones) or set(
            policy_a.destination_zones
        ) != set(policy_b.destination_zones):
            return PolicyRelation.OVERLAP
        if selectors(policy_a) != selectors(policy_b):
            return PolicyRelation.OVERLAP
        relations = []
        for side in ("src", "dst"):
            left = getattr(policy_a, f"resolved_{side}_cidrs")
            right = getattr(policy_b, f"resolved_{side}_cidrs")
            if not left or not right:
                field = "source_addresses" if side == "src" else "destination_addresses"
                if left != right or set(getattr(policy_a, field)) != set(getattr(policy_b, field)):
                    return PolicyRelation.OVERLAP
            relation = self._compare_cidr_sets(left, right)
            negated = (
                policy_a.source_addresses_negate
                if side == "src"
                else policy_a.destination_addresses_negate
            )
            if negated and relation != PolicyRelation.EQUAL:
                return PolicyRelation.OVERLAP
            if relation == PolicyRelation.DISJOINT:
                return relation
            relations.append(relation)
        svc = _transport_relation(policy_a, policy_b)
        if policy_a.service_negate and svc != PolicyRelation.EQUAL:
            return PolicyRelation.OVERLAP
        return _combine([*relations, svc])

    def is_shadowed_by(self, candidate: PolicyRule, upper: PolicyRule) -> bool:
        """Check if candidate is shadowed (fully covered) by upper policy.

        candidate is shadowed if:
        - upper has higher priority (lower sequence)
        - candidate's traffic set is a subset of upper's traffic set
        """
        if upper.sequence >= candidate.sequence:
            return False

        relation = self.compare(candidate, upper)
        return relation in (PolicyRelation.SUBSET, PolicyRelation.EQUAL)

    def is_redundant_with(self, candidate: PolicyRule, other: PolicyRule) -> bool:
        """Check if candidate is redundant (removing it changes nothing).

        candidate is redundant if:
        - There's another rule (above or below) that covers the same traffic
        - Both have the same action
        """
        if (
            candidate.action != other.action
            or candidate.log != other.log
            or candidate.log_mode != other.log_mode
            or candidate.nat != other.nat
            or candidate.utm_enabled != other.utm_enabled
            or candidate.inspection_mode != other.inspection_mode
            or candidate.security_profiles != other.security_profiles
        ):
            return False

        relation = self.compare(candidate, other)
        return relation in (PolicyRelation.SUBSET, PolicyRelation.EQUAL)

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _zones_overlap(a: PolicyRule, b: PolicyRule) -> bool:
        """Check if two policies can match the same zone pair."""
        src_overlap = (
            set(a.source_zones) & set(b.source_zones)
            or "any" in a.source_zones
            or "any" in b.source_zones
        )
        dst_overlap = (
            set(a.destination_zones) & set(b.destination_zones)
            or "any" in a.destination_zones
            or "any" in b.destination_zones
        )
        return bool(src_overlap and dst_overlap)

    @staticmethod
    def _compare_cidr_sets(cidrs_a: list[str], cidrs_b: list[str]) -> PolicyRelation:
        """Compare two sets of CIDRs."""
        if not cidrs_a and not cidrs_b:
            return PolicyRelation.EQUAL
        if not cidrs_a or not cidrs_b:
            return PolicyRelation.DISJOINT

        try:
            set_a = _ipset(tuple(cidrs_a))
            set_b = _ipset(tuple(cidrs_b))
        except (ValueError, TypeError, AddrFormatError):
            # Fallback: treat as overlapping if we can't parse
            return PolicyRelation.OVERLAP

        if set_a == set_b:
            return PolicyRelation.EQUAL
        if set_a.issubset(set_b):
            return PolicyRelation.SUBSET
        if set_a.issuperset(set_b):
            return PolicyRelation.SUPERSET
        if set_a & set_b:
            return PolicyRelation.OVERLAP
        return PolicyRelation.DISJOINT

    @staticmethod
    def _compare_service_sets(svcs_a: list[str], svcs_b: list[str]) -> PolicyRelation:
        """Compare two sets of service port ranges."""
        try:
            a, b = _intervals(tuple(svcs_a)), _intervals(tuple(svcs_b))
        except ValueError:
            return PolicyRelation.OVERLAP
        if a == b:
            return PolicyRelation.EQUAL
        if not a or not b:
            return PolicyRelation.DISJOINT
        if _covers(b, a):
            return PolicyRelation.SUBSET
        if _covers(a, b):
            return PolicyRelation.SUPERSET
        i = j = 0
        while i < len(a) and j < len(b):
            if a[i][1] < b[j][0]:
                i += 1
            elif b[j][1] < a[i][0]:
                j += 1
            else:
                return PolicyRelation.OVERLAP
        return PolicyRelation.DISJOINT


Ranges = tuple[tuple[int, int], ...]


@lru_cache(maxsize=4096)
def _ipset(cidrs: tuple[str, ...]) -> IPSet:
    return IPSet(list(cidrs))


@lru_cache(maxsize=4096)
def _intervals(values: tuple[str, ...]) -> Ranges:
    ranges = []
    for value in values:
        start, _, end = value.partition("-")
        lo, hi = int(start), int(end or start)
        if not 0 <= lo <= hi <= 65535:
            raise ValueError(value)
        ranges.append((lo, hi))
    merged: list[tuple[int, int]] = []
    for lo, hi in sorted(ranges):
        if merged and merged[-1][1] + 1 >= lo:
            merged[-1] = (merged[-1][0], max(hi, merged[-1][1]))
        else:
            merged.append((lo, hi))
    return tuple(merged)


def _covers(outer: Ranges, inner: Ranges) -> bool:
    i = 0
    for lo, hi in inner:
        while i < len(outer) and outer[i][1] < lo:
            i += 1
        if i == len(outer) or outer[i][0] > lo or outer[i][1] < hi:
            return False
    return True


def _combine(relations: list[PolicyRelation]) -> PolicyRelation:
    kinds = set(relations) - {PolicyRelation.EQUAL}
    if not kinds:
        return PolicyRelation.EQUAL
    if PolicyRelation.DISJOINT in kinds:
        return PolicyRelation.DISJOINT
    return kinds.pop() if len(kinds) == 1 else PolicyRelation.OVERLAP


def _transport_relation(a: PolicyRule, b: PolicyRule) -> PolicyRelation:
    left, right = a.transport_ports, b.transport_ports
    compare = PolicyLogicEngine._compare_service_sets
    if not left and not right:
        if (
            not a.resolved_services
            and not b.resolved_services
            and set(a.services) != set(b.services)
        ):
            return PolicyRelation.OVERLAP
        return compare(a.resolved_services, b.resolved_services)
    if "*" in left or "*" in right:
        if "*" in left and "*" in right:
            return PolicyRelation.EQUAL
        return PolicyRelation.SUPERSET if "*" in left else PolicyRelation.SUBSET
    common = left.keys() & right.keys()
    if not common:
        return PolicyRelation.DISJOINT
    relations = [compare(left[k], right[k]) for k in common]
    if left.keys() - right.keys():
        relations.append(PolicyRelation.SUPERSET)
    if right.keys() - left.keys():
        relations.append(PolicyRelation.SUBSET)
    if PolicyRelation.DISJOINT in relations and len(common) > 1:
        return PolicyRelation.OVERLAP
    return _combine(relations)


def selectors(rule: PolicyRule) -> tuple[object, ...]:
    return (
        rule.schedule,
        rule.policy_expiry,
        rule.policy_expiry_date,
        rule.policy_expiry_date_utc,
        rule.source_addresses_negate,
        rule.destination_addresses_negate,
        rule.service_negate,
        frozenset(rule.users),
        frozenset(rule.groups),
        frozenset(rule.fsso_groups),
        rule.internet_service,
        frozenset(rule.internet_service_names),
        rule.internet_service_src,
        frozenset(rule.internet_service_src_names),
    )
