"""CIS Benchmark Compliance Analyzer."""

from __future__ import annotations

import logging
from typing import Any

from forticheck.models.findings import Finding, FindingCategory, Severity
from forticheck.parsers.fortigate import FortiGateParser

logger = logging.getLogger(__name__)


class CisAnalyzer:
    """Check configuration against CIS Benchmarks for FortiGate."""

    def analyze(self, parser: FortiGateParser) -> tuple[list[Finding], float]:
        """Run CIS compliance checks.

        Returns:
            List of findings and a CIS compliance score (0-100).
        """
        findings: list[Finding] = []
        total_checks = 0
        passed_checks = 0
        total_weight = 0
        passed_weight = 0

        # Helper to record result (weight: 1=low, 2=medium, 3=high importance for score)
        def check(
            condition: bool,
            title: str,
            description: str,
            severity: Severity = Severity.MEDIUM,
            remediation: str = "Apply the recommended configuration per CIS FortiGate benchmark. Review vendor documentation for exact CLI commands.",
            weight: int = 1,
        ) -> None:
            nonlocal total_checks, passed_checks, total_weight, passed_weight
            total_checks += 1
            total_weight += weight
            if condition:
                passed_checks += 1
                passed_weight += weight
            else:
                findings.append(Finding(
                    id=f"CIS-{total_checks:02d}",
                    category=FindingCategory.CIS_BENCHMARK,
                    severity=severity,
                    title=f"CIS: {title}",
                    description=description,
                    remediation=remediation,
                    risk_score=50.0 if severity == Severity.MEDIUM else 80.0,
                ))

        # 1. System Global Settings
        sys_global = parser.get_section("system global") or {}

        # 1.1 Hostname
        hostname = sys_global.get("hostname", "")
        check(
            bool(hostname and hostname != "FortiGate"),
            "System Hostname Set",
            (
                f"Hostname is currently '{hostname}'. CIS recommends setting a unique, "
                "descriptive hostname for device identification in log aggregation and "
                "management systems. Default 'FortiGate' facilitates reconnaissance."
            ),
            Severity.LOW,
            "Execute: config system global -> set hostname <unique-name>",
        )

        # 1.2 Admin Timeout
        idle_timeout = sys_global.get("admintimeout")
        try:
            timeout_val = int(idle_timeout) if idle_timeout is not None else 5
        except (TypeError, ValueError):
            timeout_val = 999
        check(
            timeout_val <= 10,
            "Admin Idle Timeout",
            (
                f"Admin idle timeout is {timeout_val} minutes. CIS benchmark requires "
                "10 minutes or less to prevent unauthorized session persistence when "
                "administrators leave workstations unattended."
            ),
            Severity.MEDIUM,
            "Execute: config system global -> set admintimeout 10",
            weight=2,
        )

        # 1.3 Admin HTTP Port
        admin_port = sys_global.get("admin-port", "80")
        check(
            admin_port != "80",
            "Change Default Admin HTTP Port",
            (
                f"Administrative HTTP service uses default port {admin_port}. "
                "Using non-standard ports reduces exposure to automated attacks "
                "and port scanners. Consider HTTPS on a custom port or disable HTTP."
            ),
            Severity.LOW,
            "Execute: config system global -> set admin-port <custom-port> or disable HTTP in interface allowaccess",
        )

        # 1.4 Timezone
        timezone = sys_global.get("timezone")
        check(
            timezone is not None,
            "System Timezone Configured",
            (
                "System timezone is not explicitly configured. Accurate timestamps "
                "are critical for log correlation, forensics, and compliance audits."
            ),
            Severity.LOW,
            "Execute: config system global -> set timezone <tz-id> (e.g. 75 for UTC)",
        )

        # 2. DNS
        sys_dns = parser.get_section("system dns") or {}
        primary = sys_dns.get("primary")
        check(
            bool(primary and primary != "0.0.0.0"),
            "DNS Configuration",
            (
                "Primary DNS server is not configured or uses invalid address. "
                "DNS resolution is required for FortiGuard updates, FQDN objects, "
                "and certificate validation. Configure internal DNS forwarder."
            ),
            Severity.HIGH,
            "Execute: config system dns -> set primary <dns-ip>",
            weight=3,
        )

        # 3. NTP
        sys_ntp = parser.get_section("system ntp") or {}
        ntpsync = sys_ntp.get("ntpsync")
        check(
            ntpsync == "enable",
            "NTP Synchronization",
            (
                "NTP synchronization is disabled. Clock drift impacts certificate "
                "validation, log timestamps, and security event correlation. Enable "
                "NTP and use authenticated time sources."
            ),
            Severity.MEDIUM,
            "Execute: config system ntp -> set ntpsync enable, add NTP servers",
            weight=2,
        )

        # 4. Banners
        pre_banner = sys_global.get("pre-login-banner", "disable")
        check(
            pre_banner == "enable",
            "Pre-Login Banner",
            (
                "Pre-login warning banner is disabled. Legal banners inform users "
                "of monitoring and acceptable use. Required for compliance with "
                "regulatory frameworks (e.g., PCI-DSS, ISO 27001)."
            ),
            Severity.LOW,
            "Execute: config system global -> set pre-login-banner enable",
        )

        # 5. Interface Access (Telnet/HTTP)
        interfaces = parser.get_system_interfaces()
        insecure_ifaces = []
        for iface in interfaces:
            allow = iface.get("allowaccess", "")
            if isinstance(allow, list):
                allow = " ".join(allow)
            allow = str(allow).lower()

            if "telnet" in allow or "http" in allow:
                insecure_ifaces.append(iface.get("__name__", iface.get("name", "unknown")))

        check(
            len(insecure_ifaces) == 0,
            "Disable Insecure Admin Access",
            (
                f"Telnet or unencrypted HTTP admin access is enabled on: "
                f"{', '.join(insecure_ifaces)}. These protocols transmit credentials "
                "in plaintext. Use SSH for CLI and HTTPS for web management only."
            ),
            Severity.HIGH,
            "For each interface: config system interface -> edit <name> -> set allowaccess ssh https (remove telnet http)",
            weight=3,
        )

        # 6. Administrative HTTPS
        https_ifaces = []
        http_only = []
        for iface in interfaces:
            allow = iface.get("allowaccess", "")
            if isinstance(allow, list):
                allow = " ".join(allow)
            allow = str(allow).lower()
            name = iface.get("__name__", iface.get("name", "unknown"))
            if "https" in allow:
                https_ifaces.append(name)
            if "http" in allow and "https" not in allow:
                http_only.append(name)
        check(
            bool(https_ifaces) and not http_only,
            "Administrative HTTPS Enabled",
            (
                "HTTPS administrative access is missing or HTTP is enabled without HTTPS on: "
                f"{', '.join(http_only or ['no HTTPS interface'])}. "
                "Management sessions must use HTTPS."
            ),
            Severity.HIGH,
            "Enable HTTPS on management interfaces and remove HTTP from allowaccess.",
            weight=3,
        )

        admin_sport = sys_global.get("admin-sport", "443")
        check(
            str(admin_sport) != "80",
            "Administrative HTTPS Port",
            (
                f"Administrative HTTPS uses port {admin_sport}. "
                "Keep HTTPS on a dedicated management port and disable HTTP administration."
            ),
            Severity.MEDIUM,
            "Execute: config system global -> set admin-sport <port>",
            weight=2,
        )

        strong_crypto = str(sys_global.get("strong-crypto", "disable")).lower()
        check(
            strong_crypto == "enable",
            "Strong Cryptography",
            "Strong cryptography is not enabled. Weak ciphers remain available for management and VPN.",
            Severity.HIGH,
            "Execute: config system global -> set strong-crypto enable",
            weight=3,
        )

        lockout = sys_global.get("admin-lockout-threshold")
        try:
            lockout_val = int(lockout) if lockout is not None else 0
        except (TypeError, ValueError):
            lockout_val = 0
        check(
            1 <= lockout_val <= 5,
            "Administrator Lockout Threshold",
            (
                f"Administrator lockout threshold is {lockout if lockout is not None else 'unset'}. "
                "CIS recommends locking accounts after a small number of failed logins."
            ),
            Severity.MEDIUM,
            "Execute: config system global -> set admin-lockout-threshold 3",
            weight=2,
        )

        # 7. SNMP
        snmp_sys = parser.get_section("system snmp sysinfo") or {}
        snmp_communities = parser.get_section("system snmp community") or []
        if isinstance(snmp_communities, dict):
            snmp_communities = [snmp_communities]
        weak_snmp = []
        for community in snmp_communities if isinstance(snmp_communities, list) else []:
            name = str(community.get("name") or community.get("__name__") or "")
            status = str(community.get("status", "enable")).lower()
            if status != "disable" and name.lower() in {"public", "private", ""}:
                weak_snmp.append(name or "unnamed")
        snmp_enabled = str(snmp_sys.get("status", "disable")).lower() == "enable"
        check(
            not snmp_enabled or not weak_snmp,
            "SNMP Default Communities",
            (
                "SNMP is enabled with a default or empty community: "
                + (", ".join(weak_snmp) if weak_snmp else "none")
                + ". Use SNMPv3 or disable SNMP."
            ),
            Severity.HIGH,
            "Disable default SNMP communities or migrate to SNMPv3.",
            weight=3,
        )

        # 8. Remote logging
        syslog = parser.get_section("log syslogd setting") or {}
        faz = parser.get_section("log fortianalyzer setting") or {}
        cloud = parser.get_section("log fortiguard setting") or {}
        remote_logging = any(
            str(item.get("status", "disable")).lower() == "enable"
            for item in (syslog, faz, cloud)
            if isinstance(item, dict)
        )
        check(
            remote_logging,
            "Remote Logging Enabled",
            "Remote syslog, FortiAnalyzer and FortiCloud logging are disabled. Local logs alone are insufficient for investigation and retention.",
            Severity.HIGH,
            "Enable log syslogd setting, log fortianalyzer setting, or log fortiguard setting.",
            weight=3,
        )

        admins = parser.get_system_admin()
        open_admins = []
        for admin in admins:
            hosts = [
                str(admin.get(f"trusthost{index}") or "")
                for index in range(1, 11)
            ]
            if not any(host and not host.startswith("0.0.0.0") for host in hosts):
                open_admins.append(str(admin.get("__name__") or "unnamed"))
        check(
            not open_admins,
            "Administrator Trusted Hosts",
            "Administrators without trusted hosts can sign in from any source: "
            + (", ".join(open_admins) if open_admins else "none")
            + ".",
            Severity.HIGH,
            "Set trusthost1-10 on every administrator account.",
            weight=3,
        )

        post_banner = str(sys_global.get("post-login-banner", "disable")).lower()
        check(
            post_banner == "enable",
            "Post-Login Banner",
            "Post-login banner is disabled. Authenticated sessions should show an acceptable-use notice.",
            Severity.LOW,
            "Execute: config system global -> set post-login-banner enable",
        )

        # 9. Password policy
        password_policy = parser.get_section("system password-policy") or {}
        policy_status = str(password_policy.get("status", "disable")).lower()
        try:
            min_length = int(password_policy.get("min-length") or 0)
        except (TypeError, ValueError):
            min_length = 0
        check(
            policy_status == "enable" and min_length >= 8,
            "Administrator Password Policy",
            (
                "The administrator password policy is disabled or shorter than 8 characters. "
                "Require a minimum length and complexity for local administrators."
            ),
            Severity.MEDIUM,
            "Execute: config system password-policy -> set status enable, set min-length 8",
            weight=2,
        )

        # 10. Default administrator
        admins = parser.get_system_admin()
        default_admin = [
            admin.get("__name__", "")
            for admin in admins
            if str(admin.get("__name__", "")).lower() == "admin"
            and str(admin.get("status", "enable")).lower() != "disable"
        ]
        check(
            not default_admin,
            "Default Administrator Account",
            "The default admin account is present and enabled. Rename or disable it and use named administrators.",
            Severity.MEDIUM,
            "Create a named administrator and disable the default admin account.",
            weight=2,
        )

        # Weighted score: high-importance checks count more
        score = (passed_weight / total_weight * 100.0) if total_weight > 0 else 0.0
        logger.info(
            "CIS Analysis: %d/%d passed (weighted score: %.1f)",
            passed_checks, total_checks, score,
        )

        return findings, score
