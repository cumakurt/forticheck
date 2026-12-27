"""Zone isolation matrix and DMZ/WAN violation detection."""

from __future__ import annotations

from typing import Any

from forticheck.analysis.targets import wan_interfaces
from forticheck.models.canonical import Device, PolicyAction
from forticheck.models.findings import Finding, FindingCategory, Severity

MGMT = ("mgmt", "management", "oob")
DMZ = ("dmz",)


def _zone_sets(device: Device) -> tuple[set[str], set[str], set[str]]:
    wan = {zone.name for zone in device.all_zones if zone.trust_level <= 10}
    wan.update(wan_interfaces(device))
    mgmt = {
        zone.name
        for zone in device.all_zones
        if zone.trust_level >= 90 or any(token in zone.name.lower() for token in MGMT)
    }
    dmz = {zone.name for zone in device.all_zones if any(token in zone.name.lower() for token in DMZ)}
    for iface in device.all_interfaces:
        if iface.zone and any(token in iface.name.lower() for token in DMZ):
            dmz.add(iface.zone)
        if iface.zone and any(token in iface.name.lower() for token in MGMT):
            mgmt.add(iface.zone)
    return wan, mgmt, dmz


def _classify(src: str, dst: str, wan: set[str], mgmt: set[str], dmz: set[str]) -> tuple[str, bool, str]:
    src_wan = src in wan or any(token in src.lower() for token in ("wan", "internet", "untrust"))
    src_dmz = src in dmz or "dmz" in src.lower()
    dst_mgmt = dst in mgmt or any(token in dst.lower() for token in MGMT)
    dst_wan = dst in wan or any(token in dst.lower() for token in ("wan", "internet", "untrust"))
    dst_dmz = dst in dmz or "dmz" in dst.lower()
    if src_wan and dst_mgmt:
        return "critical", True, "Internet to management access"
    if src_dmz and dst_mgmt:
        return "critical", True, "DMZ to management access"
    if src_wan and not dst_wan and not dst_dmz:
        return "critical", True, "Internet to internal access"
    if src_dmz and not dst_wan and not dst_dmz:
        return "high", True, "DMZ to internal LAN access"
    if src_wan and dst_dmz:
        return "medium", False, "Internet to DMZ service publication"
    return "info", False, ""


def analyze_zone_isolation(device: Device) -> tuple[dict[str, Any], list[Finding]]:
    wan, mgmt, dmz = _zone_sets(device)
    matrix: dict[str, dict[str, dict[str, Any]]] = {}
    violations: list[dict[str, Any]] = []
    findings: list[Finding] = []
    for policy in device.all_policies:
        if not policy.enabled or policy.action != PolicyAction.ACCEPT:
            continue
        for src in policy.source_zones:
            for dst in policy.destination_zones:
                cell = matrix.setdefault(src, {}).setdefault(
                    dst, {"policies": [], "risk": "info", "violation": False, "description": ""}
                )
                cell["policies"].append(policy.id)
                risk, violation, description = _classify(src, dst, wan, mgmt, dmz)
                if violation or risk != "info":
                    cell["risk"] = risk
                    cell["violation"] = violation
                    cell["description"] = description
                if violation:
                    entry = {
                        "source": src,
                        "destination": dst,
                        "policies": list(cell["policies"]),
                        "risk": risk,
                        "description": description,
                    }
                    if entry not in violations:
                        violations.append(entry)
    seen: set[tuple[str, str]] = set()
    for item in violations:
        key = (item["source"], item["destination"])
        if key in seen:
            continue
        seen.add(key)
        severity = Severity.CRITICAL if item["risk"] == "critical" else Severity.HIGH
        findings.append(
            Finding(
                id=f"ZONE-ISO-{item['source']}-{item['destination']}",
                category=FindingCategory.ZONE_ISOLATION,
                severity=severity,
                title=f"Zone isolation: {item['source']} → {item['destination']}",
                description=item["description"],
                affected_policies=item["policies"],
                affected_zones=[item["source"], item["destination"]],
                remediation="Restrict or deny this zone pair unless a documented business need exists.",
                details=item,
            )
        )
    return {
        "wan_zones": sorted(wan),
        "management_zones": sorted(mgmt),
        "dmz_zones": sorted(dmz),
        "matrix": matrix,
        "violations": violations,
    }, findings
