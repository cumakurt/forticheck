"""Interface, addressing and reference integrity checks from a FortiGate backup."""

from __future__ import annotations

from typing import Any

from netaddr import IPAddress, IPNetwork, IPSet
from netaddr.core import AddrFormatError

from forticheck.models.canonical import Device
from forticheck.models.findings import Finding, FindingCategory, Severity
from forticheck.parsers.fortigate import FortiGateParser

CLEARTEXT_MANAGEMENT = {"http", "telnet"}
VALID_SCHEDULES = {"always", "none"}


def _text(value: Any) -> str:
    if isinstance(value, list):
        return " ".join(str(item) for item in value)
    return "" if value is None else str(value)


def _tokens(value: Any) -> list[str]:
    return [part for part in _text(value).replace(",", " ").split() if part]


def _name(row: dict[str, Any]) -> str:
    return _text(row.get("__name__") or row.get("name") or "unnamed")


def _rows(parser: FortiGateParser, *names: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for name in names:
        value = parser.get_section(name)
        if isinstance(value, list):
            rows.extend(item for item in value if isinstance(item, dict))
        elif isinstance(value, dict) and value.get("__name__"):
            rows.append(value)
    return rows


def _network(value: Any) -> IPNetwork | None:
    tokens = _tokens(value)
    if not tokens:
        return None
    if len(tokens) == 2 and "." in tokens[1]:
        candidate = f"{tokens[0]}/{tokens[1]}"
    elif len(tokens) == 1 and "/" in tokens[0]:
        candidate = tokens[0]
    else:
        return None
    try:
        return IPNetwork(candidate, flags=0).cidr
    except (AddrFormatError, ValueError, TypeError):
        return None


def _zone_members(zone: dict[str, Any]) -> list[str]:
    members = _tokens(zone.get("interface"))
    nested = zone.get("member")
    if isinstance(nested, list):
        for row in nested:
            if isinstance(row, dict):
                members.extend(_tokens(row.get("interface-name") or row.get("interface")))
    return members


def _finding(
    ident: str,
    category: FindingCategory,
    severity: Severity,
    title: str,
    description: str,
    remediation: str,
    details: dict[str, Any] | None = None,
) -> Finding:
    return Finding(
        id=ident,
        category=category,
        severity=severity,
        title=title,
        description=description,
        remediation=remediation,
        details=details or {},
    )


class NetworkAudit:
    """Detect addressing conflicts, cleartext management and dangling references."""

    def analyze(
        self, parser: FortiGateParser, device: Device
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        interfaces, overlaps, cleartext, vlan_conflicts = self._interfaces(parser, findings)
        zones, duplicate_zone_members, empty_zones = self._zones(parser, findings)
        references = self._references(parser, findings)
        routes = self._routes(parser, interfaces, findings)
        areas = {
            "interfaces": not (overlaps or cleartext or vlan_conflicts),
            "zones": not (duplicate_zone_members or empty_zones),
            "references": not any(references["missing"].values()),
            "routing": not (
                routes["invalid"] or routes["gateway_issues"] or routes["missing_devices"]
            ),
        }
        checks = list(areas.values())
        inventory = {
            **areas,
            "interfaces": interfaces,
            "overlaps": overlaps,
            "cleartext_management": cleartext,
            "vlan_conflicts": vlan_conflicts,
            "zones": zones,
            "duplicate_zone_members": duplicate_zone_members,
            "empty_zones": empty_zones,
            "references": references,
            "routes": routes,
            "checks": checks,
            "passed": sum(1 for item in checks if item),
            "failed": sum(1 for item in checks if not item),
            "score": round(sum(1 for item in checks if item) / len(checks) * 100.0, 1),
        }
        return findings, inventory

    def _interfaces(
        self, parser: FortiGateParser, findings: list[Finding]
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str], list[dict[str, Any]]]:
        rows: list[dict[str, Any]] = []
        networks: list[tuple[str, IPNetwork]] = []
        cleartext: list[str] = []
        vlans: dict[tuple[str, str], list[str]] = {}
        for raw in parser.get_system_interfaces():
            name = _name(raw)
            network = _network(raw.get("ip"))
            allow = [item.lower() for item in _tokens(raw.get("allowaccess"))]
            role = _text(raw.get("role")).lower()
            vlan_id = _text(raw.get("vlanid"))
            parent = _text(raw.get("interface") or raw.get("parent-interface"))
            status = _text(raw.get("status") or "up").lower()
            row = {
                "name": name,
                "ip": str(network) if network else _text(raw.get("ip")),
                "role": role,
                "type": _text(raw.get("type") or ("vlan" if vlan_id else "physical")),
                "vlan_id": vlan_id,
                "parent": parent,
                "allowaccess": allow,
                "status": status,
            }
            rows.append(row)
            if network is not None:
                networks.append((name, network))
            if status != "down" and CLEARTEXT_MANAGEMENT & set(allow) and role != "wan":
                cleartext.append(name)
            if vlan_id and parent:
                vlans.setdefault((parent, vlan_id), []).append(name)

        overlaps: list[dict[str, Any]] = []
        for index, (first, left) in enumerate(networks):
            for second, right in networks[index + 1 :]:
                if len(IPSet([left]) & IPSet([right])) == 0:
                    continue
                duplicate = left == right
                overlaps.append(
                    {
                        "a": first,
                        "b": second,
                        "network": str(left),
                        "kind": "duplicate" if duplicate else "overlap",
                    }
                )
        if overlaps:
            exact = [item for item in overlaps if item["kind"] == "duplicate"]
            findings.append(
                _finding(
                    "NET-INTERFACE-OVERLAP",
                    FindingCategory.ROUTING_RISK,
                    Severity.HIGH if exact else Severity.MEDIUM,
                    "Interface subnets duplicate or overlap",
                    "These interfaces use duplicate or overlapping IPv4 subnets, which makes "
                    "routing and source selection ambiguous: "
                    + ", ".join(f"{item['a']}/{item['b']}" for item in overlaps)
                    + ".",
                    "Assign a unique, non-overlapping subnet to each interface.",
                    {"overlaps": overlaps},
                )
            )
        if cleartext:
            findings.append(
                _finding(
                    "NET-MGMT-CLEARTEXT",
                    FindingCategory.MANAGEMENT_EXPOSURE,
                    Severity.MEDIUM,
                    "HTTP or Telnet administration enabled on internal interfaces",
                    "These non-WAN interfaces allow cleartext administrative protocols: "
                    + ", ".join(cleartext)
                    + ".",
                    "Remove http and telnet from allowaccess and use HTTPS or SSH.",
                    {"interfaces": cleartext},
                )
            )
        vlan_conflicts = [
            {"parent": parent, "vlan_id": vlan_id, "interfaces": names}
            for (parent, vlan_id), names in vlans.items()
            if len(names) > 1
        ]
        if vlan_conflicts:
            findings.append(
                _finding(
                    "NET-VLAN-DUPLICATE",
                    FindingCategory.ROUTING_RISK,
                    Severity.MEDIUM,
                    "Duplicate VLAN IDs on the same parent interface",
                    "Multiple VLAN interfaces share a parent interface and VLAN ID: "
                    + ", ".join(
                        f"{item['parent']} VLAN {item['vlan_id']} ({'/'.join(item['interfaces'])})"
                        for item in vlan_conflicts
                    )
                    + ".",
                    "Use a unique VLAN ID per sub-interface.",
                    {"conflicts": vlan_conflicts},
                )
            )
        return rows, overlaps, cleartext, vlan_conflicts

    def _zones(
        self, parser: FortiGateParser, findings: list[Finding]
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
        rows: list[dict[str, Any]] = []
        membership: dict[str, list[str]] = {}
        empty: list[str] = []
        for raw in _rows(parser, "system zone"):
            name = _name(raw)
            members = _zone_members(raw)
            row = {
                "name": name,
                "interfaces": members,
                "intrazone": _text(raw.get("intrazone") or "deny"),
            }
            rows.append(row)
            if not members:
                empty.append(name)
            for member in members:
                membership.setdefault(member, [])
                if name not in membership[member]:
                    membership[member].append(name)
        duplicate_members = [
            {"interface": member, "zones": zones}
            for member, zones in sorted(membership.items())
            if len(zones) > 1
        ]
        if duplicate_members:
            findings.append(
                _finding(
                    "NET-ZONE-DUPLICATE",
                    FindingCategory.ZONE_ISOLATION,
                    Severity.HIGH,
                    "Interfaces belong to multiple zones",
                    "These interfaces are members of more than one zone, so zone trust "
                    "and policy matching become ambiguous: "
                    + ", ".join(
                        f"{item['interface']} ({'/'.join(item['zones'])})"
                        for item in duplicate_members
                    )
                    + ".",
                    "Keep each interface in exactly one zone.",
                    {"interfaces": duplicate_members},
                )
            )
        if empty:
            findings.append(
                _finding(
                    "NET-ZONE-EMPTY",
                    FindingCategory.ZONE_ISOLATION,
                    Severity.LOW,
                    "Zones have no member interfaces",
                    "These zones are defined without any interface: " + ", ".join(empty) + ".",
                    "Remove unused zones or attach the intended interfaces.",
                    {"zones": empty},
                )
            )
        return rows, duplicate_members, empty

    def _references(self, parser: FortiGateParser, findings: list[Finding]) -> dict[str, Any]:
        interface_names = {_name(row) for row in parser.get_system_interfaces()}
        zones = _rows(parser, "system zone")
        zone_names = {_name(row) for row in zones}
        valid_interfaces = interface_names | zone_names | {"any"}
        addresses = {
            _name(row)
            for row in _rows(
                parser,
                "firewall address",
                "firewall address6",
                "firewall addrgrp",
                "firewall addrgrp6",
                "firewall vip",
                "firewall vipgrp",
            )
        } | {"all", "any"}
        services = {
            _name(row) for row in _rows(parser, "firewall service custom", "firewall service group")
        } | {"all", "any"}
        schedules = {
            _name(row)
            for row in _rows(parser, "firewall schedule recurring", "firewall schedule onetime")
        } | VALID_SCHEDULES
        missing: dict[str, list[str]] = {
            "interfaces": [],
            "addresses": [],
            "services": [],
            "schedules": [],
            "zone_members": [],
            "group_members": [],
            "vip_interfaces": [],
        }

        normalized_interfaces = {item.lower() for item in valid_interfaces}
        normalized_addresses = {item.lower() for item in addresses}
        normalized_services = {item.lower() for item in services}
        normalized_schedules = {item.lower() for item in schedules}
        seen: set[tuple[str, str]] = set()

        def add(kind: str, item: str) -> None:
            if (kind, item) not in seen:
                missing[kind].append(item)
                seen.add((kind, item))

        for zone in zones:
            for member in _zone_members(zone):
                if member not in interface_names:
                    add("zone_members", f"{_name(zone)}:{member}")

        for section, members_section in (
            ("firewall addrgrp", {"firewall address", "firewall addrgrp"}),
            ("firewall addrgrp6", {"firewall address6", "firewall addrgrp6"}),
        ):
            catalog = {_name(row).lower() for row in _rows(parser, *members_section)} | {
                "all",
                "any",
            }
            for group in _rows(parser, section):
                for member in _tokens(group.get("member")):
                    if member.lower() not in catalog:
                        add("group_members", f"{_name(group)}:{member}")
        for group in _rows(parser, "firewall service group"):
            for member in _tokens(group.get("member")):
                if member.lower() not in normalized_services:
                    add("group_members", f"{_name(group)}:{member}")
        vip_catalog = {_name(row) for row in _rows(parser, "firewall vip", "firewall vipgrp")}
        for group in _rows(parser, "firewall vipgrp"):
            for member in _tokens(group.get("member")):
                if member not in vip_catalog:
                    add("group_members", f"{_name(group)}:{member}")

        for raw in parser.get_firewall_policies():
            pid = _name(raw)
            for field in ("srcintf", "dstintf"):
                for value in _tokens(raw.get(field)):
                    if value.lower() not in normalized_interfaces:
                        add("interfaces", f"{pid}:{value}")
            for field in ("srcaddr", "dstaddr", "srcaddr6", "dstaddr6"):
                for value in _tokens(raw.get(field)):
                    if value.lower() not in normalized_addresses:
                        add("addresses", f"{pid}:{value}")
            for value in _tokens(raw.get("service")):
                if value.lower() not in normalized_services:
                    add("services", f"{pid}:{value}")
            schedule = _text(raw.get("schedule"))
            if schedule and schedule.lower() not in normalized_schedules:
                add("schedules", f"{pid}:{schedule}")

        route_devices: list[str] = []
        for route in parser.get_static_routes():
            device_name = _text(route.get("device"))
            if device_name and device_name not in interface_names:
                route_devices.append(f"route:{device_name}")
        for route in _rows(parser, "router policy", "router policy6"):
            for field in ("input-device", "output-device"):
                value = _text(route.get(field))
                if value and value not in interface_names:
                    add("interfaces", f"router-policy:{value}")
        for vip in parser.get_vip_objects():
            extintf = _text(vip.get("extintf"))
            if extintf and extintf.lower() not in {"any"} and extintf not in interface_names:
                add("vip_interfaces", f"{_name(vip)}:{extintf}")

        labels = {
            "interfaces": (
                "Policy or route references an undefined interface or zone",
                "REF-INTERFACE",
                "Define the referenced interface/zone or correct the policy selectors.",
            ),
            "addresses": (
                "Policy references an undefined address object",
                "REF-ADDRESS",
                "Create the address object or replace the reference with a defined address.",
            ),
            "services": (
                "Policy references an undefined service object",
                "REF-SERVICE",
                "Create the service object or replace the reference with a defined service.",
            ),
            "schedules": (
                "Policy references an undefined schedule",
                "REF-SCHEDULE",
                "Create the schedule or set the policy schedule to always.",
            ),
            "zone_members": (
                "Zone references an undefined interface",
                "REF-ZONE-MEMBER",
                "Remove the missing interface from the zone or define the interface.",
            ),
            "group_members": (
                "Address, service or VIP group references an undefined member",
                "REF-GROUP-MEMBER",
                "Remove or define the missing group member.",
            ),
            "vip_interfaces": (
                "VIP references an undefined external interface",
                "REF-VIP-INTERFACE",
                "Bind the VIP to a configured interface.",
            ),
        }
        for kind, values in missing.items():
            if not values:
                continue
            title, ident, remediation = labels[kind]
            findings.append(
                _finding(
                    ident,
                    FindingCategory.ROUTING_RISK,
                    Severity.MEDIUM,
                    title,
                    f"{len(values)} dangling reference(s): "
                    + ", ".join(values[:30])
                    + (" ..." if len(values) > 30 else "")
                    + ".",
                    remediation,
                    {kind: values},
                )
            )
        return {"missing": missing, "routes": route_devices}

    def _routes(
        self, parser: FortiGateParser, interfaces: list[dict[str, Any]], findings: list[Finding]
    ) -> dict[str, Any]:
        by_name = {row["name"]: row for row in interfaces}
        rows: list[dict[str, Any]] = []
        invalid: list[str] = []
        gateway_issues: list[dict[str, Any]] = []
        missing_devices: list[str] = []
        defaults: list[dict[str, Any]] = []
        interface_networks: dict[str, IPNetwork] = {}
        for row in interfaces:
            if row["ip"] and "/" in row["ip"]:
                try:
                    interface_networks[row["name"]] = IPNetwork(row["ip"])
                except (AddrFormatError, ValueError, TypeError):
                    pass
        for raw in parser.get_static_routes():
            ident = _name(raw)
            destination = _text(raw.get("dst"))
            network = _network(destination)
            if network is not None:
                destination = str(network)
            elif not destination and not raw.get("dstaddr"):
                destination = "0.0.0.0/0"
            gateway = _text(raw.get("gateway"))
            device_name = _text(raw.get("device"))
            status = _text(raw.get("status") or "enable").lower()
            try:
                if destination:
                    IPNetwork(destination)
            except (AddrFormatError, ValueError, TypeError):
                invalid.append(f"{ident}:{destination}")
            row = {
                "id": ident,
                "destination": destination,
                "gateway": gateway,
                "device": device_name,
                "distance": _text(raw.get("distance")),
                "priority": _text(raw.get("priority")),
                "status": status,
            }
            rows.append(row)
            if destination in {"0.0.0.0/0", "::/0"}:
                defaults.append(row)
            if device_name and device_name not in by_name:
                missing_devices.append(f"{ident}:{device_name}")
            if (
                status != "disable"
                and gateway
                and gateway not in {"0.0.0.0", "::"}
                and device_name in interface_networks
            ):
                try:
                    if IPAddress(gateway) not in IPSet([interface_networks[device_name]]):
                        gateway_issues.append(
                            {
                                "id": ident,
                                "destination": destination or "0.0.0.0/0",
                                "gateway": gateway,
                                "device": device_name,
                                "interface_subnet": str(interface_networks[device_name]),
                            }
                        )
                except (AddrFormatError, ValueError, TypeError):
                    gateway_issues.append(
                        {
                            "id": ident,
                            "destination": destination or "0.0.0.0/0",
                            "gateway": gateway,
                            "device": device_name,
                            "interface_subnet": str(interface_networks[device_name]),
                        }
                    )
        if invalid:
            findings.append(
                _finding(
                    "ROUTE-INVALID-DESTINATION",
                    FindingCategory.ROUTING_RISK,
                    Severity.MEDIUM,
                    "Static route has an invalid destination",
                    "These static routes use an unparsable destination prefix: "
                    + ", ".join(invalid)
                    + ".",
                    "Correct the route destination to a valid CIDR prefix.",
                    {"routes": invalid},
                )
            )
        if gateway_issues:
            findings.append(
                _finding(
                    "ROUTE-GATEWAY-UNREACHABLE",
                    FindingCategory.ROUTING_RISK,
                    Severity.MEDIUM,
                    "Static route gateway is outside the interface subnet",
                    "These static routes use a next hop that is not on the connected subnet "
                    "of the egress interface: "
                    + ", ".join(
                        f"{item['id']} ({item['gateway']} via {item['device']})"
                        for item in gateway_issues
                    )
                    + ".",
                    "Set a gateway inside the interface subnet or use an explicit reverse route.",
                    {"routes": gateway_issues},
                )
            )
        if missing_devices:
            findings.append(
                _finding(
                    "ROUTE-DEVICE-MISSING",
                    FindingCategory.ROUTING_RISK,
                    Severity.MEDIUM,
                    "Static route references a missing interface",
                    "These routes use an egress interface that is not configured: "
                    + ", ".join(missing_devices)
                    + ".",
                    "Correct the route device or define the interface.",
                    {"routes": missing_devices},
                )
            )
        distances: dict[str, set[str]] = {}
        for row in defaults:
            if row["status"] != "disable":
                distances.setdefault(row["distance"], set()).add(row["gateway"])
        return {
            "static": rows,
            "defaults": defaults,
            "invalid": invalid,
            "gateway_issues": gateway_issues,
            "missing_devices": missing_devices,
            "equal_cost_defaults": [
                {"distance": distance, "gateways": sorted(gateways)}
                for distance, gateways in distances.items()
                if len(gateways) > 1
            ],
        }


def analyze_network_audit(
    parser: FortiGateParser, device: Device
) -> tuple[list[Finding], dict[str, Any]]:
    return NetworkAudit().analyze(parser, device)
