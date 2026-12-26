"""Map FortiCheck findings to MITRE ATT&CK techniques."""

from __future__ import annotations

from forticheck.models.findings import Finding, FindingCategory

CATEGORY_MITRE: dict[FindingCategory, list[str]] = {
    FindingCategory.ANY_ANY_ANY: ["T1190"],
    FindingCategory.OVERLY_PERMISSIVE: ["T1190", "T1021"],
    FindingCategory.INTERNET_EXPOSURE: ["T1133", "T1190"],
    FindingCategory.EAST_WEST_EXPOSURE: ["T1021", "T1210"],
    FindingCategory.TRUST_VIOLATION: ["T1021", "T1210"],
    FindingCategory.ZONE_ISOLATION: ["T1021", "T1210"],
    FindingCategory.MISSING_LOG: ["T1562.004"],
    FindingCategory.INSECURE_PROTOCOL: ["T1040"],
    FindingCategory.SECURITY_PROFILE_GAP: ["T1190"],
    FindingCategory.ATTACK_PATH: ["T1021", "T1210"],
    FindingCategory.LATERAL_MOVEMENT: ["T1021", "T1210"],
    FindingCategory.WIDE_SERVICE: ["T1021"],
    FindingCategory.VPN_WEAK_CRYPTO: ["T1040", "T1133"],
    FindingCategory.USER_NO_MFA: ["T1078", "T1133"],
    FindingCategory.CONTROL_PLANE: ["T1078", "T1133"],
    FindingCategory.MANAGEMENT_EXPOSURE: ["T1133", "T1040"],
    FindingCategory.LOGGING_GAP: ["T1562.004"],
    FindingCategory.SSL_VPN_RISK: ["T1133", "T1040"],
    FindingCategory.PROFILE_WEAKNESS: ["T1190", "T1040"],
    FindingCategory.IDENTITY_GAP: ["T1078"],
    FindingCategory.UTM_BYPASS: ["T1562.001", "T1190"],
    FindingCategory.AUTH_SERVER_RISK: ["T1040", "T1557"],
    FindingCategory.HA_WEAKNESS: ["T1499"],
    FindingCategory.AUTOMATION_RISK: ["T1562.001", "T1078"],
    FindingCategory.PROXY_EXPOSURE: ["T1190"],
    FindingCategory.WIRELESS_RISK: ["T1557", "T1040"],
    FindingCategory.CERTIFICATE_RISK: ["T1553", "T1040"],
    FindingCategory.ROUTING_RISK: ["T1557", "T1040"],
    FindingCategory.FABRIC_RISK: ["T1078", "T1199"],
    FindingCategory.TUNNEL_RISK: ["T1040", "T1133"],
    FindingCategory.USER_DISABLED: ["T1078"],
    FindingCategory.VPN_SPLIT_TUNNEL: ["T1133"],
}

SERVICE_MITRE: dict[str, list[str]] = {
    "rdp": ["T1021.001", "T1133"],
    "3389": ["T1021.001", "T1133"],
    "ssh": ["T1021.004", "T1133"],
    "22": ["T1021.004", "T1133"],
    "telnet": ["T1021.004", "T1133", "T1040"],
    "23": ["T1021.004", "T1133", "T1040"],
    "smb": ["T1021.002", "T1210"],
    "445": ["T1021.002", "T1210"],
    "ftp": ["T1040"],
    "21": ["T1040"],
    "http": ["T1040", "T1557"],
    "80": ["T1040", "T1557"],
}


def techniques_for(finding: Finding) -> list[str]:
    found: list[str] = []
    for item in CATEGORY_MITRE.get(finding.category, []):
        if item not in found:
            found.append(item)
    haystack = " ".join(
        [
            finding.title,
            finding.description,
            " ".join(str(value) for value in finding.details.values()),
        ]
    ).lower()
    for token, techniques in SERVICE_MITRE.items():
        if token in haystack:
            for item in techniques:
                if item not in found:
                    found.append(item)
    return found


def annotate_findings(findings: list[Finding]) -> list[Finding]:
    for finding in findings:
        finding.mitre = techniques_for(finding)
    return findings
