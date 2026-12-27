"""Virtual IP, destination NAT and policy NAT auditing."""

from __future__ import annotations

from typing import Any

from forticheck.models.canonical import Device
from forticheck.models.findings import Finding, FindingCategory, Severity
from forticheck.parsers.fortigate import FortiGateParser

WIDE_PORTS = {"0", "1-65535", "0-65535"}
FULL_MAPPING = "0"


def _text(value: Any) -> str:
    if isinstance(value, list):
        return " ".join(str(item) for item in value)
    return "" if value is None else str(value)


def _tokens(value: Any) -> list[str]:
    return [part for part in _text(value).replace(",", " ").split() if part]


def _name(row: dict[str, Any]) -> str:
    return _text(row.get("__name__") or row.get("name") or "unnamed")


def _on(value: Any, default: str = "disable") -> bool:
    return _text(value if value is not None else default).lower() in {
        "enable",
        "enabled",
        "1",
        "true",
    }


def _rows(parser: FortiGateParser, *names: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for name in names:
        value = parser.get_section(name)
        if isinstance(value, list):
            rows.extend(item for item in value if isinstance(item, dict))
        elif isinstance(value, dict) and value.get("__name__"):
            rows.append(value)
    return rows


def _ports(value: Any) -> str:
    tokens = _tokens(value)
    return tokens[0] if tokens else FULL_MAPPING


def _finding(
    ident: str,
    category: FindingCategory,
    severity: Severity,
    title: str,
    description: str,
    remediation: str,
    details: dict[str, Any] | None = None,
    policies: list[str] | None = None,
) -> Finding:
    return Finding(
        id=ident,
        category=category,
        severity=severity,
        title=title,
        description=description,
        remediation=remediation,
        details=details or {},
        affected_policies=policies or [],
    )


class NatAudit:
    """Review VIP mappings, VIP conflicts and policy NAT references."""

    def analyze(
        self, parser: FortiGateParser, device: Device
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        policies = parser.get_firewall_policies()
        referenced = self._referenced_destinations(policies)
        vips, conflicts, wide_ports, unreferenced = self._vips(parser, referenced, findings)
        policy_nat, pools, pool_issues = self._policies(parser, policies, findings)
        areas = {
            "vips": not (conflicts or wide_ports or unreferenced),
            "policy_nat": not pool_issues,
        }
        checks = list(areas.values())
        inventory = {
            **areas,
            "vips": vips,
            "conflicts": conflicts,
            "wide_ports": wide_ports,
            "unreferenced": unreferenced,
            "policy_nat": policy_nat,
            "pools": pools,
            "checks": checks,
            "passed": sum(1 for item in checks if item),
            "failed": sum(1 for item in checks if not item),
            "score": round(sum(1 for item in checks if item) / len(checks) * 100.0, 1),
        }
        return findings, inventory

    @staticmethod
    def _referenced_destinations(policies: list[dict[str, Any]]) -> set[str]:
        names: set[str] = set()
        for policy in policies:
            names.update(_tokens(policy.get("dstaddr")))
            names.update(_tokens(policy.get("dstaddr6")))
        return names

    def _vips(self, parser: FortiGateParser, referenced: set[str], findings: list[Finding]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str], list[str]]:
        rows: list[dict[str, Any]] = []
        conflicts_map: dict[tuple[str, str, str, str], list[str]] = {}
        wide_ports: list[str] = []
        unreferenced: list[str] = []
        vip_groups = _rows(parser, "firewall vipgrp")
        group_members: dict[str, list[str]] = {}
        used_by_group: set[str] = set()
        for group in vip_groups:
            members = _tokens(group.get("member"))
            group_members[_name(group)] = members
            if any(name in referenced for name in (_name(group), *members)):
                used_by_group.update(members)
        for raw in parser.get_vip_objects():
            name = _name(raw)
            status = _text(raw.get("status") or "enable").lower()
            enabled = status != "disable"
            forwarded = _on(raw.get("portforward"), "disable")
            extip = _text(raw.get("extip") or raw.get("extaddr"))
            mapped = _text(raw.get("mappedip") or raw.get("mappedip6"))
            extintf = _text(raw.get("extintf") or "any")
            protocol = _text(raw.get("protocol") or "tcp").lower()
            extport = _ports(raw.get("extport"))
            mappedport = _ports(raw.get("mappedport"))
            row = {
                "name": name,
                "status": status,
                "type": _text(raw.get("type") or ("port-forward" if forwarded else "static-nat")),
                "external_ip": extip,
                "mapped_ip": mapped,
                "external_interface": extintf,
                "protocol": protocol,
                "external_port": extport,
                "mapped_port": mappedport,
                "port_forward": forwarded,
                "referenced": name in referenced or name in used_by_group,
                "source_filter": _text(raw.get("src-filter")),
            }
            rows.append(row)
            if not enabled:
                continue
            if forwarded and extport.lower() in WIDE_PORTS:
                wide_ports.append(name)
            key = (
                extintf.lower() if extintf.lower() != "any" else "any",
                extip.lower(),
                protocol,
                "any" if forwarded and extport.lower() in WIDE_PORTS else extport.lower(),
            )
            conflicts_map.setdefault(key, []).append(name)
            if not row["referenced"]:
                unreferenced.append(name)
        conflicts = [
            {
                "interface": key[0],
                "external_ip": key[1],
                "protocol": key[2],
                "external_port": key[3],
                "vips": names,
            }
            for key, names in conflicts_map.items()
            if len(names) > 1
        ]
        if conflicts:
            findings.append(
                _finding(
                    "VIP-CONFLICT",
                    FindingCategory.INTERNET_EXPOSURE,
                    Severity.MEDIUM,
                    "Virtual IPs share the same external endpoint",
                    "These VIPs overlap on external interface, address, protocol and port: "
                    + ", ".join("/".join(item["vips"]) for item in conflicts)
                    + ".",
                    "Remove duplicate VIPs or distinguish them by port or protocol.",
                    {"conflicts": conflicts},
                )
            )
        if wide_ports:
            findings.append(
                _finding(
                    "VIP-WIDE-PORT",
                    FindingCategory.INTERNET_EXPOSURE,
                    Severity.HIGH,
                    "Port-forward VIP maps every external port",
                    "These port-forward VIPs use an empty or full 0-65535 external port range: "
                    + ", ".join(wide_ports)
                    + ".",
                    "Restrict extport and mappedport to the required service ports.",
                    {"vips": wide_ports},
                )
            )
        if unreferenced:
            findings.append(
                _finding(
                    "VIP-UNREFERENCED",
                    FindingCategory.STALE_RULE,
                    Severity.LOW,
                    "Virtual IPs are not used by any policy",
                    "These enabled VIPs are not referenced by any firewall policy destination: "
                    + ", ".join(unreferenced)
                    + ".",
                    "Remove unused VIPs or add the intended policy restriction.",
                    {"vips": unreferenced},
                )
            )
        return rows, conflicts, wide_ports, unreferenced

    def _policies(self, parser: FortiGateParser, policies: list[dict[str, Any]], findings: list[Finding]) -> tuple[list[dict[str, Any]], list[str], list[dict[str, str]]]:
        pool_names = {
            _name(row) for row in _rows(parser, "firewall ippool", "firewall ippool6")
        }
        rows: list[dict[str, Any]] = []
        issues: list[dict[str, str]] = []
        for raw in policies:
            pid = _name(raw)
            nat = _on(raw.get("nat"), "disable")
            ippool = _on(raw.get("ippool"), "disable")
            pool = _text(raw.get("poolname"))
            if not nat and not ippool and not pool:
                continue
            row = {
                "id": pid,
                "action": _text(raw.get("action") or "deny").lower(),
                "nat": nat,
                "ippool": ippool,
                "poolname": pool,
                "pool_defined": bool(pool) and pool in pool_names,
                "srcintf": _tokens(raw.get("srcintf")),
                "dstintf": _tokens(raw.get("dstintf")),
                "srcaddr": _tokens(raw.get("srcaddr") or raw.get("srcaddr6")),
                "dstaddr": _tokens(raw.get("dstaddr") or raw.get("dstaddr6")),
                "service": _tokens(raw.get("service")),
            }
            rows.append(row)
            if ippool and (not pool or pool not in pool_names):
                issues.append({"policy": pid, "pool": pool or "(empty)"})
            elif pool and pool not in pool_names:
                issues.append({"policy": pid, "pool": pool})
        if issues:
            findings.append(
                _finding(
                    "NAT-POOL-MISSING",
                    FindingCategory.PROXY_EXPOSURE,
                    Severity.MEDIUM,
                    "Policy NAT references an undefined IP pool",
                    "These policies enable NAT with a missing or undefined IP pool: "
                    + ", ".join(f"{item['policy']} -> {item['pool']}" for item in issues)
                    + ".",
                    "Define the IP pool under firewall ippool or clear poolname.",
                    {"policies": issues},
                    [item["policy"] for item in issues],
                )
            )
        return rows, sorted(pool_names), issues


def analyze_nat_audit(
    parser: FortiGateParser, device: Device
) -> tuple[list[Finding], dict[str, Any]]:
    return NatAudit().analyze(parser, device)
