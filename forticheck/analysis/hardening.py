"""Control-plane and management-surface checks from a FortiGate backup."""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from typing import Any

from forticheck.models.canonical import Device
from forticheck.models.findings import Finding, FindingCategory, Severity
from forticheck.parsers.fortigate import FortiGateParser

MANAGEMENT = {"https", "http", "ssh", "telnet", "snmp", "fgfm"}
WEAK_DH = {"1", "2", "5"}
WEAK_TLS = {"ssl3", "tls1-0", "tls1-1", "tls1.0", "tls1.1"}
ADMIN_PORTS = {"22", "23", "80", "443", "3389", "5900", "8080", "8443"}
PROFILE_SECTIONS = {
    "antivirus": "antivirus profile",
    "ips": "ips sensor",
    "webfilter": "webfilter profile",
    "application": "application list",
    "ssl": "firewall ssl-ssh-profile",
    "dnsfilter": "dnsfilter profile",
}


def _text(value: Any) -> str:
    if isinstance(value, list):
        return " ".join(str(item) for item in value)
    return "" if value is None else str(value)


def _tokens(value: Any) -> list[str]:
    return [part for part in _text(value).replace(",", " ").split() if part]


def _on(value: Any, default: str = "disable") -> bool:
    return _text(value if value is not None else default).lower() in {
        "enable",
        "enabled",
        "1",
        "true",
    }


def _settings(parser: FortiGateParser, name: str) -> dict[str, Any]:
    value = parser.get_section(name)
    return value if isinstance(value, dict) else {}


def _rows(parser: FortiGateParser, *names: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for name in names:
        value = parser.get_section(name)
        if isinstance(value, list):
            rows.extend(item for item in value if isinstance(item, dict))
        elif isinstance(value, dict) and value.get("__name__"):
            rows.append(value)
    return rows


def _name(row: dict[str, Any]) -> str:
    return _text(row.get("__name__") or row.get("name") or "unnamed")


def _public_ip(value: str) -> bool:
    host = value.split()[0] if value else ""
    try:
        address = ipaddress.ip_interface(host if "/" in host else f"{host}/32").ip
    except ValueError:
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return False
    return bool(address.is_global)


def _wan_interface(row: dict[str, Any]) -> bool:
    name = _name(row).lower()
    role = _text(row.get("role")).lower()
    return role == "wan" or name.startswith("wan") or _public_ip(_text(row.get("ip")))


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


class HardeningAnalyzer:
    """Score management-plane posture and emit findings for exposed controls."""

    def analyze(
        self, parser: FortiGateParser, device: Device
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        controls: list[dict[str, Any]] = []

        def record(
            ident: str,
            domain: str,
            title: str,
            passed: bool,
            severity: str,
            detail: str,
            weight: int = 1,
        ) -> None:
            controls.append(
                {
                    "id": ident,
                    "domain": domain,
                    "title": title,
                    "passed": passed,
                    "severity": severity,
                    "detail": detail,
                    "weight": weight,
                }
            )

        admins = self._admins(parser, findings, record)
        interfaces = self._interfaces(parser, findings, record)
        logging = self._logging(parser, findings, record)
        snmp = self._snmp(parser, findings, record)
        ssl_vpn = self._ssl_vpn(parser, findings, record)
        ha = self._ha(parser, record)
        edge = self._edge(parser, findings, record)
        vpn = self._vpn(parser, device, findings, record)
        profiles = self._profiles(parser, device, findings, record)
        vips = self._vips(parser, findings, record)
        system = self._system(parser, findings, record)

        total = sum(item["weight"] for item in controls) or 1
        earned = sum(item["weight"] for item in controls if item["passed"])
        domains: dict[str, dict[str, int]] = {}
        for item in controls:
            bucket = domains.setdefault(item["domain"], {"passed": 0, "failed": 0})
            bucket["passed" if item["passed"] else "failed"] += 1

        inventory = {
            "score": round(earned / total * 100.0, 1),
            "controls": controls,
            "domains": [
                {"name": name, **counts} for name, counts in sorted(domains.items())
            ],
            "admins": admins,
            "interfaces": interfaces,
            "logging": logging,
            "snmp": snmp,
            "ssl_vpn": ssl_vpn,
            "ha": ha,
            "edge": edge,
            "vpn": vpn,
            "profiles": profiles,
            "vips": vips,
            "system": system,
            "failed": sum(1 for item in controls if not item["passed"]),
            "passed": sum(1 for item in controls if item["passed"]),
        }
        return findings, inventory

    def _admins(self, parser: FortiGateParser, findings: list[Finding], record: Callable[..., None]) -> list[dict[str, Any]]:
        rows = []
        missing_trust = []
        super_admins = []
        for admin in parser.get_system_admin():
            name = _name(admin)
            hosts = [
                _text(admin.get(f"trusthost{index}"))
                for index in range(1, 11)
                if _text(admin.get(f"trusthost{index}"))
                and not _text(admin.get(f"trusthost{index}")).startswith("0.0.0.0")
            ]
            profile = _text(admin.get("accprofile") or "super_admin")
            mfa = _text(admin.get("two-factor")).lower() not in {"", "disable"}
            rows.append(
                {
                    "name": name,
                    "profile": profile,
                    "mfa": mfa,
                    "trusted_hosts": hosts,
                    "vdom": _text(admin.get("vdom") or "root"),
                }
            )
            if not hosts:
                missing_trust.append(name)
            if profile == "super_admin":
                super_admins.append(name)
        record(
            "admin-trusted-hosts",
            "administrators",
            "Administrator trusted hosts",
            not missing_trust,
            "high",
            "Administrators without trusted hosts: " + (", ".join(missing_trust) or "none"),
            3,
        )
        if missing_trust:
            findings.append(
                _finding(
                    "ADMIN-NO-TRUSTHOST",
                    FindingCategory.CONTROL_PLANE,
                    Severity.HIGH,
                    "Administrators without trusted hosts",
                    "These administrators can sign in from any source: "
                    + ", ".join(missing_trust)
                    + ".",
                    "Set trusthost1-10 on every administrator account.",
                    {"admins": missing_trust},
                )
            )
        record(
            "admin-super-admin-count",
            "administrators",
            "Limited super_admin accounts",
            len(super_admins) <= 2,
            "medium",
            f"{len(super_admins)} super_admin account(s): " + (", ".join(super_admins) or "none"),
            1,
        )
        if len(super_admins) > 2:
            findings.append(
                _finding(
                    "ADMIN-SUPER-ADMIN-COUNT",
                    FindingCategory.CONTROL_PLANE,
                    Severity.MEDIUM,
                    "More than two super_admin administrators",
                    "There are " + str(len(super_admins)) + " super_admin accounts: "
                    + ", ".join(super_admins)
                    + ". Broad administrative access increases the attack surface.",
                    "Reduce super_admin accounts and use least-privilege accprofiles.",
                    {"admins": super_admins},
                )
            )
        return rows

    def _interfaces(self, parser: FortiGateParser, findings: list[Finding], record: Callable[..., None]) -> list[dict[str, Any]]:
        rows = []
        exposed = []
        insecure = []
        for iface in parser.get_system_interfaces():
            allow = [item.lower() for item in _tokens(iface.get("allowaccess"))]
            management = [item for item in allow if item in MANAGEMENT]
            wan = _wan_interface(iface)
            row: dict[str, Any] = {
                "name": _name(iface),
                "ip": _text(iface.get("ip")),
                "role": _text(iface.get("role")),
                "allowaccess": allow,
                "wan": wan,
                "management": management,
            }
            rows.append(row)
            if wan and management:
                exposed.append(f"{row['name']} ({', '.join(management)})")
            if wan and ({"http", "telnet"} & set(allow)):
                insecure.append(row["name"])
        record(
            "wan-management-exposure",
            "management",
            "No management services on WAN",
            not exposed,
            "critical",
            "WAN or public interfaces expose management: " + (", ".join(exposed) or "none"),
            3,
        )
        if exposed:
            findings.append(
                _finding(
                    "MGMT-WAN-EXPOSURE",
                    FindingCategory.MANAGEMENT_EXPOSURE,
                    Severity.CRITICAL,
                    "Management services exposed on WAN",
                    "Administrative services are reachable on Internet-facing interfaces: "
                    + ", ".join(exposed)
                    + ".",
                    "Remove HTTPS, SSH, HTTP, Telnet and SNMP from WAN allowaccess, or restrict them with local-in policy and trusted hosts.",
                    {"interfaces": exposed},
                )
            )
        record(
            "wan-cleartext-management",
            "management",
            "No cleartext management on WAN",
            not insecure,
            "high",
            "WAN interfaces with HTTP or Telnet: " + (", ".join(insecure) or "none"),
            2,
        )
        return rows

    def _logging(self, parser: FortiGateParser, findings: list[Finding], record: Callable[..., None]) -> dict[str, Any]:
        syslog = _settings(parser, "log syslogd setting")
        faz = _settings(parser, "log fortianalyzer setting")
        cloud = _settings(parser, "log fortiguard setting")
        disk = _settings(parser, "log disk setting")
        event = _settings(parser, "log eventfilter")
        remote = _on(syslog.get("status")) or _on(faz.get("status")) or _on(cloud.get("status"))
        record(
            "remote-logging",
            "logging",
            "Remote logging enabled",
            remote,
            "high",
            "Syslog, FortiAnalyzer or FortiCloud logging is "
            + ("enabled" if remote else "disabled"),
            3,
        )
        if not remote:
            findings.append(
                _finding(
                    "LOG-NO-REMOTE",
                    FindingCategory.LOGGING_GAP,
                    Severity.HIGH,
                    "No remote log collector",
                    "The backup has no enabled syslog, FortiAnalyzer or FortiCloud destination.",
                    "Enable log syslogd, log fortianalyzer, or log fortiguard setting.",
                )
            )
        disk_on = _on(disk.get("status"), "enable") if disk else False
        record(
            "disk-logging",
            "logging",
            "Local disk logging available",
            disk_on or remote,
            "medium",
            "Disk logging is " + ("enabled" if disk_on else "disabled or absent"),
            1,
        )
        event_on = _on(event.get("event"), "enable") if event else True
        record(
            "event-logging",
            "logging",
            "Event logging enabled",
            event_on,
            "medium",
            "Event logging is " + ("enabled" if event_on else "disabled"),
            1,
        )
        if event and not event_on:
            findings.append(
                _finding(
                    "LOG-EVENT-DISABLED",
                    FindingCategory.LOGGING_GAP,
                    Severity.MEDIUM,
                    "Event logging disabled",
                    "System event logging is disabled, so administrator and VPN events may be lost.",
                    "Enable log eventfilter event.",
                )
            )
        return {
            "syslog": _on(syslog.get("status")),
            "fortianalyzer": _on(faz.get("status")),
            "forticloud": _on(cloud.get("status")),
            "disk": disk_on,
            "event": event_on,
            "remote": remote,
        }

    def _snmp(self, parser: FortiGateParser, findings: list[Finding], record: Callable[..., None]) -> dict[str, Any]:
        sysinfo = _settings(parser, "system snmp sysinfo")
        communities = _rows(parser, "system snmp community")
        users = _rows(parser, "system snmp user")
        enabled = _on(sysinfo.get("status"))
        unrestricted = []
        v2 = []
        for community in communities:
            if _text(community.get("status") or "enable").lower() == "disable":
                continue
            name = _name(community)
            hosts = community.get("hosts") or community.get("hosts6")
            v2.append(name)
            if not hosts:
                unrestricted.append(name)
        record(
            "snmp-restricted",
            "snmp",
            "SNMP communities restricted",
            not enabled or not unrestricted,
            "high",
            "Unrestricted SNMP communities: " + (", ".join(unrestricted) or "none"),
            2,
        )
        if enabled and unrestricted:
            findings.append(
                _finding(
                    "SNMP-NO-HOSTS",
                    FindingCategory.CONTROL_PLANE,
                    Severity.HIGH,
                    "SNMP communities without trusted hosts",
                    "SNMP is enabled and these communities accept queries from any host: "
                    + ", ".join(unrestricted)
                    + ".",
                    "Add SNMP hosts or migrate to SNMPv3.",
                    {"communities": unrestricted},
                )
            )
        record(
            "snmpv3",
            "snmp",
            "SNMPv3 used when SNMP is enabled",
            not enabled or bool(users) or not v2,
            "medium",
            "SNMPv3 users: " + str(len(users)),
            1,
        )
        return {
            "enabled": enabled,
            "communities": [_name(item) for item in communities],
            "v3_users": [_name(item) for item in users],
            "unrestricted": unrestricted,
        }

    def _ssl_vpn(self, parser: FortiGateParser, findings: list[Finding], record: Callable[..., None]) -> dict[str, Any]:
        settings = _settings(parser, "vpn ssl settings")
        sources = _tokens(settings.get("source-interface"))
        enabled = bool(settings) and (
            _on(settings.get("status"), "enable") or bool(sources) or bool(settings.get("port"))
        )
        proto = _text(settings.get("ssl-min-proto-ver") or settings.get("ssl-min-proto-version")).lower()
        weak = proto in WEAK_TLS
        record(
            "sslvpn-tls",
            "ssl_vpn",
            "SSL-VPN minimum TLS 1.2",
            not enabled or not weak,
            "high",
            "SSL-VPN minimum protocol is " + (proto or "unset"),
            2,
        )
        if enabled and weak:
            findings.append(
                _finding(
                    "SSLVPN-WEAK-TLS",
                    FindingCategory.SSL_VPN_RISK,
                    Severity.HIGH,
                    "SSL-VPN allows TLS 1.1 or older",
                    f"SSL-VPN minimum protocol is {proto}.",
                    "Set vpn ssl settings ssl-min-proto-ver tls1-2 or higher.",
                )
            )
        record(
            "sslvpn-source",
            "ssl_vpn",
            "SSL-VPN source interfaces defined",
            not enabled or bool(sources),
            "medium",
            "SSL-VPN source interfaces: " + (", ".join(sources) or "none"),
            1,
        )
        if enabled and not sources:
            findings.append(
                _finding(
                    "SSLVPN-NO-SOURCE",
                    FindingCategory.SSL_VPN_RISK,
                    Severity.MEDIUM,
                    "SSL-VPN has no source interface",
                    "SSL-VPN settings are present without a source-interface restriction.",
                    "Bind SSL-VPN to the intended WAN interfaces only.",
                )
            )
        portals = _rows(parser, "vpn ssl web portal")
        return {
            "enabled": enabled,
            "port": _text(settings.get("port") or "443"),
            "source_interfaces": sources,
            "min_proto": proto,
            "idle_timeout": _text(settings.get("idle-timeout")),
            "portals": [_name(item) for item in portals],
        }

    def _ha(self, parser: FortiGateParser, record: Callable[..., None]) -> dict[str, Any]:
        settings = _settings(parser, "system ha")
        mode = _text(settings.get("mode") or "standalone")
        record(
            "ha-documented",
            "availability",
            "HA mode recorded",
            True,
            "info",
            "HA mode is " + mode,
            1,
        )
        return {
            "mode": mode,
            "group": _text(settings.get("group-name")),
            "monitor": _tokens(settings.get("monitor")),
            "hbdev": _tokens(settings.get("hbdev")),
        }

    def _edge(self, parser: FortiGateParser, findings: list[Finding], record: Callable[..., None]) -> dict[str, Any]:
        dos = _rows(parser, "firewall DoS-policy", "firewall dos-policy")
        local_in = _rows(parser, "firewall local-in-policy", "firewall local-in-policy6")
        wan = [_name(iface) for iface in parser.get_system_interfaces() if _wan_interface(iface)]
        record(
            "dos-policy",
            "edge",
            "DoS policy present for WAN",
            not wan or bool(dos),
            "medium",
            f"{len(dos)} DoS policy(ies) for WAN interfaces: " + (", ".join(wan) or "none"),
            2,
        )
        if wan and not dos:
            findings.append(
                _finding(
                    "DOS-POLICY-MISSING",
                    FindingCategory.CONTROL_PLANE,
                    Severity.MEDIUM,
                    "No DoS policy on WAN",
                    "WAN interfaces exist but the backup has no firewall DoS-policy.",
                    "Add DoS policies for flood and anomaly protection on WAN.",
                    {"wan": wan},
                )
            )
        record(
            "local-in-policy",
            "edge",
            "Local-in policy present",
            bool(local_in) or not wan,
            "medium",
            f"{len(local_in)} local-in policy(ies)",
            2,
        )
        if wan and not local_in:
            findings.append(
                _finding(
                    "LOCAL-IN-MISSING",
                    FindingCategory.CONTROL_PLANE,
                    Severity.MEDIUM,
                    "No local-in policy",
                    "The backup has no local-in policy to restrict traffic destined to the firewall itself.",
                    "Add local-in policies for management and VPN services.",
                )
            )
        return {"dos_policies": len(dos), "local_in_policies": len(local_in), "wan": wan}

    def _vpn(self, parser: FortiGateParser, device: Device, findings: list[Finding], record: Callable[..., None]) -> dict[str, Any]:
        weak_dh = []
        aggressive = []
        for tunnel in device.all_vpn_tunnels:
            groups = [str(item) for item in tunnel.phase1_dh_group]
            if groups and set(groups) & WEAK_DH:
                weak_dh.append(tunnel.name)
        for phase1 in parser.get_vpn_ipsec_phase1():
            if _text(phase1.get("mode")).lower() == "aggressive":
                aggressive.append(_name(phase1))
        record(
            "vpn-dh-groups",
            "vpn",
            "IPsec DH groups 14 or stronger",
            not weak_dh,
            "high",
            "Tunnels with weak DH groups: " + (", ".join(weak_dh) or "none"),
            2,
        )
        if weak_dh:
            findings.append(
                _finding(
                    "VPN-WEAK-DH",
                    FindingCategory.VPN_WEAK_CRYPTO,
                    Severity.HIGH,
                    "Weak IPsec Diffie-Hellman groups",
                    "These tunnels still allow DH groups 1, 2 or 5: " + ", ".join(weak_dh) + ".",
                    "Use DH groups 14, 19, 20 or 21.",
                    {"tunnels": weak_dh},
                )
            )
        record(
            "vpn-ike-mode",
            "vpn",
            "No IKEv1 aggressive mode",
            not aggressive,
            "high",
            "Aggressive-mode tunnels: " + (", ".join(aggressive) or "none"),
            2,
        )
        if aggressive:
            findings.append(
                _finding(
                    "VPN-AGGRESSIVE",
                    FindingCategory.VPN_WEAK_CRYPTO,
                    Severity.HIGH,
                    "IPsec aggressive mode enabled",
                    "Aggressive mode exposes identity hashes: " + ", ".join(aggressive) + ".",
                    "Use main mode or IKEv2.",
                    {"tunnels": aggressive},
                )
            )
        return {"weak_dh": weak_dh, "aggressive": aggressive, "tunnels": len(device.all_vpn_tunnels)}

    def _profiles(self, parser: FortiGateParser, device: Device, findings: list[Finding], record: Callable[..., None]) -> dict[str, Any]:
        defined = {
            key: [_name(row) for row in _rows(parser, section)]
            for key, section in PROFILE_SECTIONS.items()
        }
        assigned = {key: 0 for key in PROFILE_SECTIONS}
        missing_ssl = []
        for policy in device.all_policies:
            if not policy.enabled or policy.action.value != "accept":
                continue
            profiles = policy.security_profiles
            mapping = {
                "antivirus": profiles.antivirus,
                "ips": profiles.ips,
                "webfilter": profiles.web_filter,
                "application": profiles.app_control,
                "ssl": profiles.ssl_inspection,
                "dnsfilter": None,
            }
            for key, value in mapping.items():
                if value:
                    assigned[key] += 1
            services = {item.lower() for item in policy.services}
            if ({"https", "http", "all", "ALL"} & services or policy.is_any_service) and not profiles.ssl_inspection:
                missing_ssl.append(policy.id)
        record(
            "ssl-inspection-coverage",
            "profiles",
            "HTTPS policies use SSL inspection",
            not missing_ssl,
            "medium",
            f"{len(missing_ssl)} accept policy(ies) allow web traffic without SSL inspection",
            2,
        )
        if missing_ssl:
            findings.append(
                _finding(
                    "SSL-INSPECT-GAP",
                    FindingCategory.PROFILE_WEAKNESS,
                    Severity.MEDIUM,
                    "Web policies without SSL inspection",
                    "Accept policies allow HTTP or HTTPS without an SSL inspection profile.",
                    "Attach an ssl-ssh-profile to outbound and inbound web policies.",
                    {"policies": missing_ssl[:40]},
                )
            )
        weak_ssl = []
        for profile in _rows(parser, "firewall ssl-ssh-profile"):
            https = profile["https"] if isinstance(profile.get("https"), dict) else {}
            status = _text(https.get("status") or profile.get("ssl-inspection") or "").lower()
            if status in {"disable", "certificate-inspection"}:
                weak_ssl.append(_name(profile))
        record(
            "ssl-deep-inspection",
            "profiles",
            "SSL profiles inspect encrypted traffic",
            not weak_ssl,
            "medium",
            "Certificate-only or disabled SSL profiles: " + (", ".join(weak_ssl) or "none"),
            1,
        )
        if weak_ssl:
            findings.append(
                _finding(
                    "SSL-PROFILE-WEAK",
                    FindingCategory.PROFILE_WEAKNESS,
                    Severity.MEDIUM,
                    "SSL inspection profiles do not decrypt traffic",
                    "These SSL profiles disable inspection or only check certificates: "
                    + ", ".join(weak_ssl)
                    + ".",
                    "Use deep inspection where policy and privacy rules allow it.",
                    {"profiles": weak_ssl},
                )
            )
        return {"defined": defined, "assigned": assigned, "missing_ssl": missing_ssl, "weak_ssl": weak_ssl}

    def _vips(self, parser: FortiGateParser, findings: list[Finding], record: Callable[..., None]) -> list[dict[str, Any]]:
        rows = []
        risky = []
        for vip in parser.get_vip_objects():
            ports = set(_tokens(vip.get("extport") or vip.get("mappedport")))
            forwarded = _on(vip.get("portforward"), "disable")
            row: dict[str, Any] = {
                "name": _name(vip),
                "extip": _text(vip.get("extip")),
                "mappedip": _text(vip.get("mappedip")),
                "extport": _text(vip.get("extport")),
                "mappedport": _text(vip.get("mappedport")),
                "portforward": forwarded,
            }
            rows.append(row)
            if forwarded and ports & ADMIN_PORTS:
                risky.append(row["name"])
        record(
            "vip-admin-ports",
            "exposure",
            "VIPs do not publish management ports",
            not risky,
            "high",
            "VIPs forwarding management ports: " + (", ".join(risky) or "none"),
            2,
        )
        if risky:
            findings.append(
                _finding(
                    "VIP-ADMIN-PORT",
                    FindingCategory.MANAGEMENT_EXPOSURE,
                    Severity.HIGH,
                    "VIP publishes a management port",
                    "These VIPs forward administrative or remote-desktop ports: "
                    + ", ".join(risky)
                    + ".",
                    "Remove management port forwards or restrict them to trusted sources.",
                    {"vips": risky},
                )
            )
        return rows

    def _system(self, parser: FortiGateParser, findings: list[Finding], record: Callable[..., None]) -> dict[str, Any]:
        glob = _settings(parser, "system global")
        auto = _settings(parser, "system autoupdate schedule")
        proto = _text(glob.get("ssl-min-proto-version") or glob.get("ssl-min-proto-ver")).lower()
        usb = _on(glob.get("usb-auto-install"), "disable")
        redirect = _on(glob.get("admin-https-redirect"), "disable")
        update = _on(auto.get("status"), "enable") if auto else False
        record(
            "admin-https-redirect",
            "system",
            "HTTP administration redirects to HTTPS",
            redirect or not any(
                "http" in [_text(item).lower() for item in _tokens(iface.get("allowaccess"))]
                for iface in parser.get_system_interfaces()
            ),
            "medium",
            "admin-https-redirect is " + ("enabled" if redirect else "disabled"),
            1,
        )
        record(
            "usb-auto-install",
            "system",
            "USB auto-install disabled",
            not usb,
            "high",
            "usb-auto-install is " + ("enabled" if usb else "disabled"),
            2,
        )
        if usb:
            findings.append(
                _finding(
                    "USB-AUTO-INSTALL",
                    FindingCategory.CONTROL_PLANE,
                    Severity.HIGH,
                    "USB auto-install enabled",
                    "A USB drive can change firmware or configuration at boot.",
                    "Disable system global usb-auto-install.",
                )
            )
        record(
            "fortiguard-updates",
            "system",
            "FortiGuard scheduled updates enabled",
            update or not auto,
            "medium",
            "Autoupdate schedule is " + ("enabled" if update else "disabled or unset"),
            1,
        )
        if auto and not update:
            findings.append(
                _finding(
                    "FORTIGUARD-UPDATE-OFF",
                    FindingCategory.CONTROL_PLANE,
                    Severity.MEDIUM,
                    "FortiGuard scheduled updates disabled",
                    "Signature and engine updates are not scheduled.",
                    "Enable system autoupdate schedule.",
                )
            )
        record(
            "mgmt-tls",
            "system",
            "Management TLS 1.2 or higher",
            proto not in WEAK_TLS,
            "high",
            "Management minimum protocol is " + (proto or "unset"),
            2,
        )
        if proto in WEAK_TLS:
            findings.append(
                _finding(
                    "MGMT-WEAK-TLS",
                    FindingCategory.CONTROL_PLANE,
                    Severity.HIGH,
                    "Management plane allows weak TLS",
                    f"ssl-min-proto-version is {proto}.",
                    "Set system global ssl-min-proto-version to tls1-2 or higher.",
                )
            )
        return {
            "ssl_min_proto": proto,
            "usb_auto_install": usb,
            "admin_https_redirect": redirect,
            "autoupdate": update,
            "strong_crypto": _on(glob.get("strong-crypto")),
        }


def analyze_hardening(
    parser: FortiGateParser, device: Device
) -> tuple[list[Finding], dict[str, Any]]:
    return HardeningAnalyzer().analyze(parser, device)
