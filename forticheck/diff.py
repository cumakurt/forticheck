"""Config diff — compare two FortiGate configurations (policy add/remove/change)."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from forticheck.models.canonical import VDOM, Device, PolicyRule
from forticheck.normalizer.policy import PolicyNormalizer
from forticheck.normalizer.resolver import ObjectResolver
from forticheck.parsers.fortigate import FortiGateParser

logger = logging.getLogger(__name__)


@dataclass
class PolicyDiff:
    """Single policy change (added, removed, or modified)."""

    policy_id: str
    change_type: str  # "added" | "removed" | "changed"
    before: dict[str, Any] | None = None
    after: dict[str, Any] | None = None
    changed_fields: list[str] = field(default_factory=list)
    vdom: str = "root"


@dataclass
class ConfigDiffResult:
    """Result of comparing two configurations."""

    before_hostname: str = ""
    after_hostname: str = ""
    added: list[PolicyDiff] = field(default_factory=list)
    removed: list[PolicyDiff] = field(default_factory=list)
    changed: list[PolicyDiff] = field(default_factory=list)

    @property
    def total_changes(self) -> int:
        return len(self.added) + len(self.removed) + len(self.changed)


def policy_device(parser: FortiGateParser) -> Device:
    """Read policy definitions for diff without building unrelated device inventory."""
    nested = parser.get_section("vdom")
    domains: dict[str, list[dict[str, Any]]] = {}
    if isinstance(nested, list):
        for domain in nested:
            name = domain.get("__name__") or "root"
            policies = list(domain.get("firewall policy") or [])
            for raw in domain.get("firewall policy6") or []:
                item = dict(raw)
                item["__name__"] = f"v6-{raw.get('__name__', '')}"
                if not item.get("srcaddr") and item.get("srcaddr6"):
                    item["srcaddr"] = item["srcaddr6"]
                if not item.get("dstaddr") and item.get("dstaddr6"):
                    item["dstaddr"] = item["dstaddr6"]
                policies.append(item)
            domains[name] = policies
    else:
        domains["root"] = list(parser.get_firewall_policies())

    hostname = parser.get_section("global", "system global", "hostname") or parser.get_hostname()
    device = Device(hostname=hostname)
    original = parser.raw_config
    nested = isinstance(original.get("vdom"), list)
    for name, raw in domains.items():
        parser.raw_config = original
        if nested:
            parser.apply_vdom(name)
        resolver = ObjectResolver()
        resolver.build_network_objects(parser.get_firewall_addresses(), parser.get_firewall_addrgrps())
        resolver.build_service_objects(parser.get_firewall_services(), parser.get_firewall_service_groups())
        normalizer = PolicyNormalizer(resolver)
        rules = normalizer.normalize_policies(raw)
        if len(rules) != len(raw):
            raise ValueError(f"Cannot compare incomplete policy data in VDOM {name!r}")
        device.vdoms.append(VDOM(name=name, policies=rules))
    parser.raw_config = original
    return device


def _policy_snapshot(p: PolicyRule) -> dict[str, Any]:
    """Minimal comparable snapshot of a policy (for change detection)."""
    return {
        "id": p.id,
        "name": p.name,
        "schedule": p.schedule,
        "policy_expiry": p.policy_expiry,
        "policy_expiry_date": p.policy_expiry_date,
        "policy_expiry_date_utc": p.policy_expiry_date_utc,
        "comments": p.comments,
        "source_addresses_negate": p.source_addresses_negate,
        "destination_addresses_negate": p.destination_addresses_negate,
        "security_profiles": p.security_profiles.model_dump(mode="json", exclude_none=True),
        "source_zones": sorted(p.source_zones),
        "destination_zones": sorted(p.destination_zones),
        "source_addresses": sorted(p.source_addresses),
        "destination_addresses": sorted(p.destination_addresses),
        "services": sorted(p.services),
        "resolved_src_cidrs": sorted(p.resolved_src_cidrs),
        "resolved_dst_cidrs": sorted(p.resolved_dst_cidrs),
        "resolved_services": sorted(p.resolved_services),
        "action": p.action.value,
        "enabled": p.enabled,
        "nat": p.nat,
        "log": p.log,
    }


def _index(policies: list[PolicyRule], domain: str) -> dict[str, PolicyRule]:
    index: dict[str, PolicyRule] = {}
    for policy in policies:
        if policy.id in index:
            raise ValueError(f"Ambiguous policy ID {policy.id!r} in VDOM {domain!r}")
        index[policy.id] = policy
    return index


def _shared_ranks(
    policies: dict[str, PolicyRule],
    other: dict[str, PolicyRule],
) -> dict[str, int]:
    retained = (pid for pid in policies if pid in other)
    return {pid: rank for rank, pid in enumerate(retained, start=1)}


def diff_devices(before: Device, after: Device) -> ConfigDiffResult:
    """Compare two devices (policy sets). Returns added, removed, and changed policies."""
    result = ConfigDiffResult(
        before_hostname=before.hostname,
        after_hostname=after.hostname,
    )
    old_domains = {domain.name: domain.policies for domain in before.vdoms}
    new_domains = {domain.name: domain.policies for domain in after.vdoms}
    for name in sorted(old_domains.keys() | new_domains.keys()):
        old = _index(old_domains.get(name, []), name)
        new = _index(new_domains.get(name, []), name)

        # Rank only retained policies so insertions and removals do not cause
        # spurious reorder events. Dict iteration follows configuration order.
        old_rank = _shared_ranks(old, new)
        new_rank = _shared_ranks(new, old)
        for pid, policy in old.items():
            if pid not in new:
                result.removed.append(
                    PolicyDiff(
                        pid,
                        "removed",
                        before=_policy_snapshot(policy),
                        vdom=name,
                    )
                )
                continue
            moved = old_rank[pid] != new_rank[pid]
            if not moved and policy == new[pid]:
                continue
            previous = _policy_snapshot(policy)
            current = _policy_snapshot(new[pid])
            if moved:
                previous["relative_position"] = old_rank[pid]
                current["relative_position"] = new_rank[pid]
            changes = [key for key in previous if previous[key] != current[key]]
            if changes:
                result.changed.append(
                    PolicyDiff(
                        pid,
                        "changed",
                        before=previous,
                        after=current,
                        changed_fields=changes,
                        vdom=name,
                    )
                )
        for pid, policy in new.items():
            if pid not in old:
                result.added.append(
                    PolicyDiff(
                        pid,
                        "added",
                        after=_policy_snapshot(policy),
                        vdom=name,
                    )
                )

    logger.info(
        "Config diff: %d added, %d removed, %d changed",
        len(result.added),
        len(result.removed),
        len(result.changed),
    )
    return result
