"""Credential and secret hygiene checks for exported FortiGate backups."""

from __future__ import annotations

from typing import Any

from forticheck.models.canonical import Device
from forticheck.models.findings import Finding, FindingCategory, Severity
from forticheck.parsers.fortigate import FortiGateParser

SECRET_FIELDS: dict[str, tuple[str, ...]] = {
    "system admin": ("password",),
    "system api-user": ("api-key",),
    "user local": ("password",),
    "user radius": ("secret",),
    "user ldap": ("password",),
    "user tacacs+": ("key",),
    "user tacacs": ("key",),
    "vpn ipsec phase1-interface": ("psksecret",),
    "vpn ipsec phase1": ("psksecret",),
    "system ha": ("password",),
    "system email-server": ("password",),
    "system central-management": ("password",),
    "system csf": ("group-password", "password"),
    "log fortianalyzer setting": ("password", "secret"),
    "log fortianalyzer2 setting": ("password", "secret"),
    "log fortianalyzer3 setting": ("password", "secret"),
    "log syslogd setting": ("password", "secret"),
    "log syslogd2 setting": ("password", "secret"),
    "log syslogd3 setting": ("password", "secret"),
    "vpn ssl settings": ("password",),
}
CERTIFICATE_SECTIONS = (
    "vpn certificate local",
    "vpn certificate ca",
    "certificate local",
    "certificate ca",
)
WEAK_COMMUNITIES = {
    "public",
    "private",
    "admin",
    "administrator",
    "fortinet",
    "fortigate",
    "snmp",
    "password",
    "read",
    "write",
    "1234",
    "12345",
    "123456",
}
CRITICAL_SECTIONS = {
    "system admin",
    "system api-user",
    "user local",
    "vpn ipsec phase1-interface",
    "vpn ipsec phase1",
}


def _text(value: Any) -> str:
    if isinstance(value, list):
        return " ".join(str(item) for item in value)
    return "" if value is None else str(value)


def _name(row: dict[str, Any]) -> str:
    return _text(row.get("__name__") or row.get("name") or "settings")


def _is_encrypted(value: str) -> bool:
    tokens = value.strip().split()
    return bool(tokens) and tokens[0].upper() == "ENC"


def _entries(parser: FortiGateParser, section: str) -> list[dict[str, Any]]:
    value = parser.get_section(section)
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    if isinstance(value, dict):
        return [value]
    return []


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


class SecretsAudit:
    """Report credential exposure without ever repeating secret values."""

    def analyze(
        self, parser: FortiGateParser, device: Device
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        plaintext: list[dict[str, str]] = []
        private_keys: list[dict[str, Any]] = []
        weak_snmp: list[str] = []
        encrypted = 0
        scanned = 0

        for section, fields in SECRET_FIELDS.items():
            for row in _entries(parser, section):
                object_name = _name(row)
                for field in fields:
                    raw = _text(row.get(field))
                    if not raw:
                        continue
                    scanned += 1
                    if _is_encrypted(raw):
                        encrypted += 1
                        continue
                    plaintext.append(
                        {"section": section, "object": object_name, "field": field}
                    )

        for section in CERTIFICATE_SECTIONS:
            for row in _entries(parser, section):
                raw = _text(row.get("private-key"))
                if not raw:
                    continue
                scanned += 1
                encrypted_key = _is_encrypted(raw)
                if encrypted_key:
                    encrypted += 1
                private_keys.append(
                    {
                        "section": section,
                        "object": _name(row),
                        "encrypted": encrypted_key,
                        "pem": "PRIVATE KEY" in raw.upper(),
                    }
                )

        for row in _entries(parser, "system snmp community"):
            status = _text(row.get("status") or "enable").lower()
            if status == "disable":
                continue
            community = _text(row.get("community"))
            if not community:
                continue
            if community.lower() in WEAK_COMMUNITIES or len(community) < 8:
                weak_snmp.append(_name(row))

        if plaintext:
            severity = (
                Severity.CRITICAL
                if any(item["section"] in CRITICAL_SECTIONS for item in plaintext)
                else Severity.HIGH
            )
            locations = ", ".join(
                f"{item['section']}/{item['object']}/{item['field']}"
                for item in plaintext[:20]
            )
            if len(plaintext) > 20:
                locations += " ..."
            findings.append(
                _finding(
                    "SECRET-PLAINTEXT",
                    FindingCategory.CONTROL_PLANE,
                    severity,
                    "Credentials are stored without ENC protection",
                    f"{len(plaintext)} secret field(s) are not ENC-protected in this backup: "
                    + locations
                    + ".",
                    "Enable private-data-encryption and export the backup with encrypted secrets; "
                    "rotate any credential that was stored in clear text.",
                    {"fields": plaintext},
                )
            )
        plaintext_keys = [item for item in private_keys if not item["encrypted"] or item["pem"]]
        encrypted_keys = [item for item in private_keys if item not in plaintext_keys]
        if plaintext_keys:
            findings.append(
                _finding(
                    "SECRET-PRIVATE-KEY",
                    FindingCategory.CERTIFICATE_RISK,
                    Severity.CRITICAL,
                    "Private key material is exposed in the backup",
                    "These certificate entries contain readable private key material: "
                    + ", ".join(f"{item['section']}/{item['object']}" for item in plaintext_keys)
                    + ".",
                    "Remove local private keys from exported backups and revoke/rotate exposed keys.",
                    {"certificates": plaintext_keys},
                )
            )
        if encrypted_keys:
            findings.append(
                _finding(
                    "SECRET-PRIVATE-KEY-ENCRYPTED",
                    FindingCategory.CERTIFICATE_RISK,
                    Severity.MEDIUM,
                    "Encrypted private key material is included in the backup",
                    "These certificate entries include encrypted private key material: "
                    + ", ".join(f"{item['section']}/{item['object']}" for item in encrypted_keys)
                    + ".",
                    "Store backups as confidential files and avoid exporting private keys unless required.",
                    {"certificates": encrypted_keys},
                )
            )
        if weak_snmp:
            findings.append(
                _finding(
                    "SNMP-WEAK-COMMUNITY",
                    FindingCategory.CONTROL_PLANE,
                    Severity.HIGH,
                    "SNMP communities use weak or default strings",
                    "These SNMP communities use a short or well-known community string: "
                    + ", ".join(weak_snmp)
                    + ".",
                    "Use long random community strings or migrate to SNMPv3 with authentication and privacy.",
                    {"communities": weak_snmp},
                )
            )
        checks = [not plaintext, not plaintext_keys, not weak_snmp]
        inventory = {
            "ok": all(checks),
            "plaintext": plaintext,
            "private_keys": private_keys,
            "weak_snmp": weak_snmp,
            "encrypted_count": encrypted,
            "scanned_fields": scanned,
            "checks": checks,
            "passed": sum(1 for item in checks if item),
            "failed": sum(1 for item in checks if not item),
            "score": round(sum(1 for item in checks if item) / len(checks) * 100.0, 1),
        }
        return findings, inventory


def analyze_secrets_audit(
    parser: FortiGateParser, device: Device
) -> tuple[list[Finding], dict[str, Any]]:
    return SecretsAudit().analyze(parser, device)
