"""Collect IPv6 policies and address objects for inspection."""

from __future__ import annotations

from typing import Any

from forticheck.models.canonical import Device
from forticheck.normalizer.resolver import ObjectResolver
from forticheck.parsers.fortigate import FortiGateParser


def build_ipv6_inventory(device: Device, resolver: ObjectResolver, parser: FortiGateParser) -> dict[str, Any]:
    """Return IPv6 policies, addresses, and a simple exposure summary."""
    policies: list[dict[str, Any]] = []
    for policy in device.all_policies:
        if not policy.id.startswith("v6-"):
            continue
        policies.append(
            {
                "id": policy.id,
                "name": policy.name,
                "enabled": policy.enabled,
                "action": policy.action.value,
                "source_zones": policy.source_zones,
                "destination_zones": policy.destination_zones,
                "source_addresses": policy.source_addresses,
                "destination_addresses": policy.destination_addresses,
                "services": policy.services,
                "resolved_src": policy.resolved_src_cidrs,
                "resolved_dst": policy.resolved_dst_cidrs,
            }
        )
    addresses = []
    for raw in parser.get_section("firewall address6") or []:
        if not isinstance(raw, dict):
            continue
        name = raw.get("__name__", "")
        obj = resolver.network_objects.get(name)
        addresses.append(
            {
                "name": name,
                "prefix": (obj.value if obj else "") or raw.get("ip6") or raw.get("subnet") or "",
                "resolved": list(obj.resolved_cidrs) if obj else [],
            }
        )
    internet = [
        policy["id"]
        for policy in policies
        if policy["enabled"]
        and policy["action"] == "accept"
        and any(zone.lower() in {"wan", "wan1", "wan2", "internet"} for zone in policy["source_zones"])
    ]
    return {
        "policies": policies,
        "addresses": addresses,
        "internet_accepts": internet,
        "policy_count": len(policies),
        "address_count": len(addresses),
    }
