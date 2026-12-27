"""Target IP analysis — bidirectional access for specified hosts and subnets."""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any

from forticheck.models.canonical import Device, PolicyAction, PolicyRule, VirtualIP
from forticheck.normalizer.resolver import ObjectResolver

WAN_NAMES = ("wan", "internet", "outside", "untrust", "external")
RISKY_SOURCES = ("dmz", "vpn", "guest", "iot", "untrust", "external", "wan")


def load_targets(path: str | Path | None = None, text: str = "") -> list[str]:
    """Load IP/CIDR targets from a file and/or newline-separated text."""
    lines: list[str] = []
    if path:
        lines.extend(Path(path).read_text(encoding="utf-8").splitlines())
    if text:
        lines.extend(text.splitlines())
    targets: list[str] = []
    seen: set[str] = set()
    for raw in lines:
        value = raw.strip()
        if not value or value.startswith("#"):
            continue
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid target address: {value}") from exc
        if value not in seen:
            seen.add(value)
            targets.append(value)
    return targets


def networks_overlap(left: str, right: str) -> bool:
    try:
        return ipaddress.ip_network(left, strict=False).overlaps(
            ipaddress.ip_network(right, strict=False)
        )
    except ValueError:
        return False


def vip_index(device: Device) -> dict[str, VirtualIP]:
    return {vip.name: vip for vip in device.all_vip_objects}


def address_cidrs(
    names: list[str],
    resolver: ObjectResolver,
    vips: dict[str, VirtualIP],
    *,
    include_any: bool,
) -> list[str]:
    cidrs: list[str] = []
    for name in names:
        lowered = name.lower()
        if lowered in {"all", "any"}:
            if include_any:
                cidrs.extend(["0.0.0.0/0", "::/0"])
            continue
        vip = vips.get(name)
        if vip:
            for value in (vip.mapped_ip, vip.external_ip):
                if value:
                    width = 128 if ":" in value else 32
                    cidrs.append(value if "/" in value else f"{value}/{width}")
            continue
        resolved = resolver.resolve_address_names([name])
        if resolved:
            cidrs.extend(resolved)
            continue
        try:
            ipaddress.ip_network(name, strict=False)
            cidrs.append(name)
        except ValueError:
            continue
    return cidrs


def policy_covers_target(
    policy: PolicyRule,
    target: str,
    resolver: ObjectResolver,
    vips: dict[str, VirtualIP],
    *,
    explicit: bool,
) -> tuple[bool, bool]:
    src = address_cidrs(
        policy.source_addresses, resolver, vips, include_any=not explicit
    ) or list(policy.resolved_src_cidrs)
    dst = address_cidrs(
        policy.destination_addresses, resolver, vips, include_any=not explicit
    ) or list(policy.resolved_dst_cidrs)
    if explicit:
        src = [cidr for cidr in src if cidr not in {"0.0.0.0/0", "::/0"}]
        dst = [cidr for cidr in dst if cidr not in {"0.0.0.0/0", "::/0"}]
    in_src = any(networks_overlap(target, cidr) for cidr in src)
    in_dst = any(networks_overlap(target, cidr) for cidr in dst)
    return in_src, in_dst


def filter_policies_by_targets(
    device: Device,
    targets: list[str],
    resolver: ObjectResolver,
) -> list[PolicyRule]:
    """Keep policies whose source or destination explicitly overlaps a target."""
    vips = vip_index(device)
    matched: list[PolicyRule] = []
    for policy in device.all_policies:
        if any(
            any(policy_covers_target(policy, target, resolver, vips, explicit=True))
            for target in targets
        ):
            matched.append(policy)
    return matched


def wan_interfaces(device: Device) -> set[str]:
    names: set[str] = set()
    for iface in device.all_interfaces:
        role = iface.role.lower()
        label = iface.name.lower()
        zone_name = (iface.zone or "").lower()
        if role == "wan" or any(token in label or token in zone_name for token in WAN_NAMES):
            names.add(iface.name)
    for zone in device.all_zones:
        if zone.trust_level <= 10 or any(token in zone.name.lower() for token in WAN_NAMES):
            names.update(zone.interfaces)
            names.add(zone.name)
    return names


def analyze_targets(
    device: Device,
    targets: list[str],
    resolver: ObjectResolver,
) -> list[dict[str, Any]]:
    vips = vip_index(device)
    wan = wan_interfaces(device)
    results: list[dict[str, Any]] = []
    for target in targets:
        inbound: list[dict[str, Any]] = []
        outbound: list[dict[str, Any]] = []
        internet_accessible = False
        for policy in device.all_policies:
            if not policy.enabled:
                continue
            in_src, in_dst = policy_covers_target(
                policy, target, resolver, vips, explicit=False
            )
            via_vip = any(name in vips for name in policy.destination_addresses)
            entry = {
                "policy_id": policy.id,
                "policy_name": policy.name,
                "source_zones": policy.source_zones,
                "destination_zones": policy.destination_zones,
                "source_addresses": policy.source_addresses,
                "destination_addresses": policy.destination_addresses,
                "services": policy.services,
                "action": policy.action.value,
                "logging": policy.log,
                "nat": policy.nat,
                "via_vip": via_vip,
            }
            if in_dst:
                inbound.append({**entry, "direction": "inbound"})
                if policy.action == PolicyAction.ACCEPT and (
                    set(policy.source_zones) & wan
                    or any(any(token in zone.lower() for token in WAN_NAMES) for zone in policy.source_zones)
                ):
                    internet_accessible = True
            if in_src and policy.action == PolicyAction.ACCEPT:
                outbound.append({**entry, "direction": "outbound"})
        lateral = any(
            item["action"] == "accept"
            and any(
                any(token in zone.lower() for token in RISKY_SOURCES)
                for zone in item["source_zones"]
            )
            for item in inbound
        )
        summaries: list[str] = []
        highest = "info"
        if internet_accessible:
            summaries.append("Target is reachable from a WAN or Internet-facing interface.")
            highest = "critical"
        if lateral:
            summaries.append("A DMZ, VPN, guest or other untrusted zone can reach this target.")
            if highest != "critical":
                highest = "high"
        if any(not item["logging"] and item["action"] == "accept" for item in inbound + outbound):
            summaries.append("One or more matching allow rules do not log traffic.")
            if highest in {"info", "low"}:
                highest = "medium"
        if not inbound and not outbound:
            summaries.append("No enabled policy currently matches this target.")
        results.append(
            {
                "target": target,
                "inbound": inbound,
                "outbound": outbound,
                "internet_accessible": internet_accessible,
                "lateral_movement_risk": lateral,
                "highest_risk": highest,
                "risk_summary": summaries,
            }
        )
    return results
