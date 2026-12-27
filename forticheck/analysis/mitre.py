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
    FindingCategory.FIRMWARE_VULNERABILITY: ["T1190", "T1068", "T1203"],
}

MITRE_TACTICS: dict[str, str] = {
    "TA0001": "Initial Access",
    "TA0002": "Execution",
    "TA0003": "Persistence",
    "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion",
    "TA0006": "Credential Access",
    "TA0007": "Discovery",
    "TA0008": "Lateral Movement",
    "TA0009": "Collection",
    "TA0010": "Exfiltration",
    "TA0011": "Command and Control",
    "TA0040": "Impact",
}

MITRE_TECHNIQUES: dict[str, tuple[str, list[str]]] = {
    "T1040": ("Network Sniffing", ["TA0006", "TA0007"]),
    "T1068": ("Exploitation for Privilege Escalation", ["TA0004"]),
    "T1078": ("Valid Accounts", ["TA0001", "TA0003", "TA0004", "TA0005"]),
    "T1133": ("External Remote Services", ["TA0001", "TA0003"]),
    "T1190": ("Exploit Public-Facing Application", ["TA0001"]),
    "T1199": ("Trusted Relationship", ["TA0001"]),
    "T1203": ("Exploitation for Client Execution", ["TA0002"]),
    "T1210": ("Exploitation of Remote Services", ["TA0008"]),
    "T1021": ("Remote Services", ["TA0008"]),
    "T1021.001": ("Remote Services: Remote Desktop Protocol", ["TA0008"]),
    "T1021.002": ("Remote Services: SMB/Windows Admin Shares", ["TA0008"]),
    "T1021.004": ("Remote Services: SSH", ["TA0008"]),
    "T1499": ("Endpoint Denial of Service", ["TA0040"]),
    "T1553": ("Subvert Trust Controls", ["TA0005"]),
    "T1557": ("Adversary-in-the-Middle", ["TA0006", "TA0009"]),
    "T1562": ("Impair Defenses", ["TA0005"]),
    "T1562.001": ("Impair Defenses: Disable or Modify Tools", ["TA0005"]),
    "T1562.004": ("Impair Defenses: Disable or Modify System Firewall", ["TA0005"]),
}


def technique_name(identifier: str) -> str:
    return MITRE_TECHNIQUES.get(identifier, (identifier, []))[0]


def tactic_name(identifier: str) -> str:
    return MITRE_TACTICS.get(identifier, identifier)


def technique_url(identifier: str) -> str:
    parts = identifier.split(".")
    if len(parts) == 2:
        return f"https://attack.mitre.org/techniques/{parts[0]}/{parts[1]}/"
    return f"https://attack.mitre.org/techniques/{parts[0]}/"


def tactic_url(identifier: str) -> str:
    return f"https://attack.mitre.org/tactics/{identifier}/"


def tactics_for(techniques: list[str]) -> list[str]:
    tactics: list[str] = []
    for identifier in techniques:
        for tactic in MITRE_TECHNIQUES.get(identifier, ("", []))[1]:
            if tactic not in tactics:
                tactics.append(tactic)
    return tactics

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
        finding.mitre_tactics = tactics_for(finding.mitre)
    return findings
