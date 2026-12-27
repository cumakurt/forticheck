"""Internet exposure inventory, including VIP/DNAT mappings."""

from __future__ import annotations

from typing import Any

from forticheck.analysis.targets import vip_index, wan_interfaces
from forticheck.models.canonical import Device, PolicyAction
from forticheck.normalizer.resolver import ObjectResolver

MANAGEMENT = {"22", "23", "80", "443", "161", "3389", "ssh", "telnet", "http", "https", "snmp", "rdp"}


def build_exposure_inventory(device: Device, resolver: ObjectResolver) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    vips = vip_index(device)
    wan = wan_interfaces(device)
    services: list[dict[str, Any]] = []
    for policy in device.all_policies:
        if not policy.enabled or policy.action != PolicyAction.ACCEPT:
            continue
        from_wan = bool(set(policy.source_zones) & wan) or any(
            any(token in zone.lower() for token in ("wan", "internet", "untrust", "outside"))
            for zone in policy.source_zones
        )
        if not from_wan:
            continue
        vip_hits = [vips[name] for name in policy.destination_addresses if name in vips]
        internal = ", ".join(vip.mapped_ip or vip.name for vip in vip_hits) or ", ".join(
            policy.destination_addresses
        )
        ports = resolver.resolve_service_names(policy.services) or policy.resolved_services
        management = any(
            token.lower() in MANAGEMENT or token.split("/")[0] in MANAGEMENT
            for token in policy.services + ports
        )
        services.append(
            {
                "policy_id": policy.id,
                "policy_name": policy.name,
                "source_zones": policy.source_zones,
                "destination_addresses": policy.destination_addresses,
                "services": policy.services,
                "ports": ports,
                "vip_forwarded": bool(vip_hits),
                "internal_ip": internal,
                "management": management,
                "logging": policy.log,
            }
        )
    mappings = [
        {
            "name": vip.name,
            "external_ip": vip.external_ip,
            "mapped_ip": vip.mapped_ip,
            "external_interface": vip.external_interface,
            "protocol": vip.protocol,
            "external_port": vip.external_port,
            "mapped_port": vip.mapped_port,
            "port_forward": vip.port_forward,
        }
        for vip in device.all_vip_objects
    ]
    return services, mappings
