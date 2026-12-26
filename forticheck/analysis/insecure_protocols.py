"""Detect policies that allow plaintext or legacy management protocols."""

from __future__ import annotations

from forticheck.models.canonical import Device, PolicyAction
from forticheck.models.findings import Finding, FindingCategory, Severity
from forticheck.normalizer.resolver import ObjectResolver

INSECURE = {
    "ftp": ("FTP", "SFTP or FTPS"),
    "21": ("FTP", "SFTP or FTPS"),
    "telnet": ("Telnet", "SSH"),
    "23": ("Telnet", "SSH"),
    "tftp": ("TFTP", "SFTP"),
    "69": ("TFTP", "SFTP"),
    "http": ("HTTP", "HTTPS"),
    "80": ("HTTP", "HTTPS"),
    "snmp": ("SNMP", "SNMPv3"),
    "161": ("SNMP", "SNMPv3"),
}


class InsecureProtocolAnalyzer:
    def analyze(self, device: Device, resolver: ObjectResolver) -> list[Finding]:
        findings: list[Finding] = []
        for policy in device.all_policies:
            if not policy.enabled or policy.action != PolicyAction.ACCEPT:
                continue
            hits: list[str] = []
            tokens = [item.lower() for item in policy.services + policy.resolved_services]
            ports = resolver.resolve_service_names(policy.services)
            tokens.extend(port.split("/")[0].lower() for port in ports)
            for token in tokens:
                for key, (name, replacement) in INSECURE.items():
                    if token == key or token.startswith(f"{key}-") or f"/{key}" in token:
                        label = f"{name} → {replacement}"
                        if label not in hits:
                            hits.append(label)
            if not hits:
                continue
            findings.append(
                Finding(
                    id=f"INSECURE-{policy.id}",
                    category=FindingCategory.INSECURE_PROTOCOL,
                    severity=Severity.MEDIUM,
                    title=f"Insecure protocol: Policy {policy.id}",
                    description=(
                        f"Policy {policy.id} allows plaintext or legacy protocols: "
                        + ", ".join(hits)
                    ),
                    affected_policies=[policy.id],
                    affected_zones=policy.source_zones + policy.destination_zones,
                    remediation="Replace insecure protocols with encrypted equivalents.",
                    details={"protocols": hits},
                )
            )
        return findings
