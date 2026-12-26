"""Classify zones that participate in policy traffic versus unused inventory zones."""

from __future__ import annotations

from forticheck.models.canonical import Device, InterfaceStatus


def classify_zones(device: Device) -> dict[str, list[str]]:
    """Return active and unused zone names.

    A zone is active when an enabled policy references it, or when one of its
    interfaces is up and has an address. Remaining zones stay in inventory.
    """
    referenced: set[str] = set()
    for policy in device.all_policies:
        if not policy.enabled:
            continue
        referenced.update(policy.source_zones)
        referenced.update(policy.destination_zones)

    live_interfaces = {
        iface.name
        for iface in device.all_interfaces
        if iface.status == InterfaceStatus.UP and (iface.ip_address or iface.connected_networks)
    }

    active: list[str] = []
    unused: list[str] = []
    for zone in device.all_zones:
        in_policy = zone.name in referenced
        live = any(name in live_interfaces for name in zone.interfaces)
        if in_policy or live or zone.trust_level == 0:
            active.append(zone.name)
        else:
            unused.append(zone.name)
    return {"active": sorted(active), "unused": sorted(unused)}


def filter_matrix(matrix: dict[str, dict[str, list[str]]], active: list[str]) -> dict[str, dict[str, list[str]]]:
    """Keep matrix rows and columns that belong to active zones."""
    allowed = set(active)
    filtered: dict[str, dict[str, list[str]]] = {}
    for source, destinations in matrix.items():
        if source not in allowed:
            continue
        kept = {
            target: services
            for target, services in destinations.items()
            if target in allowed
        }
        if kept:
            filtered[source] = kept
    return filtered
