"""Remaining static FortiGate checks that sit beside policy and control-plane analysis."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from forticheck.analysis.platform import analyze_platform
from forticheck.models.canonical import Device, VPNType
from forticheck.models.findings import Finding, FindingCategory, Severity
from forticheck.parsers.fortigate import FortiGateParser

DANGEROUS_AUTOMATION = (
    "utm-status disable",
    "set status disable",
    "config system admin",
    "unset ips-sensor",
    "unset av-profile",
    "set action accept",
)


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


def _pem_expiry(blob: str) -> str | None:
    text = blob.replace("\\n", "\n")
    if "-----BEGIN CERTIFICATE-----" not in text:
        return None
    try:
        from cryptography import x509

        cert = x509.load_pem_x509_certificate(text.encode("utf-8"))
        return cert.not_valid_after_utc.date().isoformat()
    except (ValueError, TypeError):
        return None


class CoverageAnalyzer:
    """Inspect identity, UTM content, authentication servers and remaining FortiOS tables."""

    def analyze(
        self, parser: FortiGateParser, device: Device
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        identity = self._identity(parser, device, findings)
        utm = self._utm(parser, device, findings)
        profiles = self._profile_content(parser, findings)
        auth = self._auth_servers(parser, findings)
        api_users = self._api_users(parser, findings)
        ssl_vpn = self._ssl_vpn(parser, device, findings)
        ha = self._ha(parser, device, findings)
        automation = self._automation(parser, findings)
        proxy = self._proxy(parser, findings)
        wireless = self._wireless(parser, findings)
        certificates = self._certificates(parser, findings)
        system = self._system(parser, findings)
        routes = self._routes(parser, device)
        platform_findings, platform = analyze_platform(parser, device)
        findings.extend(platform_findings)
        checks = [
            identity["ok"],
            utm["ok"],
            profiles["ok"],
            auth["ok"],
            api_users["ok"],
            ssl_vpn["ok"],
            ha["ok"],
            automation["ok"],
            proxy["ok"],
            wireless["ok"],
            certificates["ok"],
            system["ok"],
            *platform.get("checks", []),
        ]
        score = round(sum(1 for item in checks if item) / len(checks) * 100.0, 1)
        inventory = {
            "score": score,
            "identity": identity,
            "utm": utm,
            "profiles": profiles,
            "auth_servers": auth,
            "api_users": api_users,
            "ssl_vpn": ssl_vpn,
            "ha": ha,
            "automation": automation,
            "proxy": proxy,
            "wireless": wireless,
            "certificates": certificates,
            "system": system,
            "routes": routes,
            "platform": platform,
            "failed": sum(1 for item in checks if not item),
            "passed": sum(1 for item in checks if item),
        }
        return findings, inventory

    def _identity(self, parser: FortiGateParser, device: Device, findings: list[Finding]) -> dict[str, Any]:
        identity_policies = []
        unrestricted = []
        for policy in device.all_policies:
            if not policy.enabled or policy.action.value != "accept":
                continue
            if policy.identity_bound or policy.internet_service or policy.internet_service_src:
                identity_policies.append(
                    {
                        "id": policy.id,
                        "users": policy.users,
                        "groups": policy.groups,
                        "fsso_groups": policy.fsso_groups,
                        "internet_service": policy.internet_service_names,
                    }
                )
            if policy.identity_bound and policy.is_any_destination and policy.is_any_service:
                unrestricted.append(policy.id)
        if unrestricted:
            findings.append(
                _finding(
                    "IDENTITY-WIDE",
                    FindingCategory.IDENTITY_GAP,
                    Severity.HIGH,
                    "Identity policies allow any destination and service",
                    "These identity-aware policies still allow any destination on all services: "
                    + ", ".join(unrestricted)
                    + ".",
                    "Limit destination and service scope on identity policies.",
                    {"policies": unrestricted},
                    unrestricted,
                )
            )
        groups = [
            {
                "name": group.name,
                "type": group.group_type,
                "members": group.members,
                "portal": group.sslvpn_portal,
            }
            for group in device.all_user_groups
        ]
        return {
            "ok": not unrestricted,
            "policies": identity_policies,
            "groups": groups,
            "local_users": [
                {"name": user.name, "mfa": user.two_factor, "status": user.status}
                for user in device.all_users
                if user.role.value != "admin"
            ],
        }

    def _utm(self, parser: FortiGateParser, device: Device, findings: list[Finding]) -> dict[str, Any]:
        bypass = []
        dns_gap = []
        for policy in device.all_policies:
            if not policy.enabled or policy.action.value != "accept":
                continue
            if not policy.utm_enabled:
                bypass.append(policy.id)
            services = {item.lower() for item in policy.services}
            if ({"dns", "domain"} & services) and not policy.security_profiles.dns_filter:
                dns_gap.append(policy.id)
        if bypass:
            findings.append(
                _finding(
                    "UTM-DISABLED",
                    FindingCategory.UTM_BYPASS,
                    Severity.HIGH,
                    "Accept policies with UTM disabled",
                    "Inspection is off on these accept policies, so attached profile names are ignored: "
                    + ", ".join(bypass[:40])
                    + ".",
                    "Enable utm-status and keep the intended security profiles.",
                    {"policies": bypass[:40]},
                    bypass[:40],
                )
            )
        if dns_gap:
            findings.append(
                _finding(
                    "DNS-FILTER-GAP",
                    FindingCategory.PROFILE_WEAKNESS,
                    Severity.MEDIUM,
                    "DNS policies without DNS filtering",
                    "These policies allow DNS without a dnsfilter profile: "
                    + ", ".join(dns_gap[:40])
                    + ".",
                    "Attach a DNS filter profile to DNS allow policies.",
                    {"policies": dns_gap[:40]},
                    dns_gap[:40],
                )
            )
        return {"ok": not bypass, "utm_disabled": bypass, "dns_filter_gaps": dns_gap}

    def _profile_content(self, parser: FortiGateParser, findings: list[Finding]) -> dict[str, Any]:
        weak_av = []
        for profile in _rows(parser, "antivirus profile"):
            actions = []
            for value in profile.values():
                if isinstance(value, dict):
                    actions.append(_text(value.get("av-scan") or value.get("options")).lower())
                    actions.append(_text(value.get("quarantine")).lower())
            blob = " ".join(actions)
            if blob and "block" not in blob and "quarantine" not in blob:
                weak_av.append(_name(profile))
        weak_ips = []
        for sensor in _rows(parser, "ips sensor"):
            entries = sensor["entries"] if isinstance(sensor.get("entries"), list) else []
            actions = [_text(entry.get("action")).lower() for entry in entries if isinstance(entry, dict)]
            default = _text(sensor.get("block-malicious-url") or sensor.get("scan-botnet-connections")).lower()
            if entries and actions and all(action in {"", "pass", "default"} for action in actions) or not entries and default in {"", "disable"}:
                weak_ips.append(_name(sensor))
        weak_web = []
        for profile in _rows(parser, "webfilter profile"):
            ftgd = profile.get("ftgd-wf") if isinstance(profile.get("ftgd-wf"), dict) else {}
            options = _text(profile.get("options")).lower()
            if not ftgd and "block" not in options and not profile.get("web"):
                weak_web.append(_name(profile))
        weak_dns = []
        for profile in _rows(parser, "dnsfilter profile"):
            if not _on(profile.get("block-botnet"), "disable") and not profile.get("ftgd-dns") and not profile.get(
                "domain-filter"
            ):
                weak_dns.append(_name(profile))
        if weak_av:
            findings.append(
                _finding(
                    "AV-NOT-BLOCKING",
                    FindingCategory.PROFILE_WEAKNESS,
                    Severity.HIGH,
                    "Antivirus profiles do not block malware",
                    "These antivirus profiles never block or quarantine: " + ", ".join(weak_av) + ".",
                    "Set protocol actions to block.",
                    {"profiles": weak_av},
                )
            )
        if weak_ips:
            findings.append(
                _finding(
                    "IPS-NOT-BLOCKING",
                    FindingCategory.PROFILE_WEAKNESS,
                    Severity.HIGH,
                    "IPS sensors do not block attacks",
                    "These IPS sensors pass detections or have no blocking entries: "
                    + ", ".join(weak_ips)
                    + ".",
                    "Set IPS actions to block and enable botnet scanning.",
                    {"profiles": weak_ips},
                )
            )
        if weak_web:
            findings.append(
                _finding(
                    "WEBFILTER-OPEN",
                    FindingCategory.PROFILE_WEAKNESS,
                    Severity.MEDIUM,
                    "Web filter profiles do not enforce categories",
                    "These web filter profiles have no FortiGuard or local blocking: "
                    + ", ".join(weak_web)
                    + ".",
                    "Enable FortiGuard category filtering or a URL filter.",
                    {"profiles": weak_web},
                )
            )
        if weak_dns:
            findings.append(
                _finding(
                    "DNSFILTER-OPEN",
                    FindingCategory.PROFILE_WEAKNESS,
                    Severity.MEDIUM,
                    "DNS filter profiles do not block botnet or categories",
                    "These DNS filters have no botnet, FortiGuard or domain blocks: "
                    + ", ".join(weak_dns)
                    + ".",
                    "Enable botnet blocking and FortiGuard DNS filtering.",
                    {"profiles": weak_dns},
                )
            )
        weak = weak_av + weak_ips + weak_web + weak_dns
        return {
            "ok": not weak,
            "antivirus": [_name(row) for row in _rows(parser, "antivirus profile")],
            "ips": [_name(row) for row in _rows(parser, "ips sensor")],
            "webfilter": [_name(row) for row in _rows(parser, "webfilter profile")],
            "dnsfilter": [_name(row) for row in _rows(parser, "dnsfilter profile")],
            "weak": weak,
        }

    def _auth_servers(self, parser: FortiGateParser, findings: list[Finding]) -> dict[str, Any]:
        ldap = []
        clear_ldap = []
        for server in parser.get_user_ldap():
            secure = _text(server.get("secure")).lower()
            row = {
                "name": _name(server),
                "server": _text(server.get("server")),
                "secure": secure or "disable",
                "port": _text(server.get("port") or "389"),
            }
            ldap.append(row)
            if secure not in {"ldaps", "starttls"}:
                clear_ldap.append(row["name"])
        radius = []
        for server in parser.get_user_radius():
            radius.append(
                {
                    "name": _name(server),
                    "server": _text(server.get("server")),
                    "auth_type": _text(server.get("auth-type") or "auto"),
                }
            )
        if clear_ldap:
            findings.append(
                _finding(
                    "LDAP-CLEARTEXT",
                    FindingCategory.AUTH_SERVER_RISK,
                    Severity.HIGH,
                    "LDAP servers without TLS",
                    "These LDAP servers send binds without LDAPS or STARTTLS: "
                    + ", ".join(clear_ldap)
                    + ".",
                    "Set user ldap secure to ldaps or starttls and verify the CA.",
                    {"servers": clear_ldap},
                )
            )
        if radius:
            findings.append(
                _finding(
                    "RADIUS-PRESENT",
                    FindingCategory.AUTH_SERVER_RISK,
                    Severity.LOW,
                    "RADIUS authentication servers configured",
                    "RADIUS is present. Confirm RadSec or an isolated management path, because classic RADIUS is not encrypted.",
                    "Prefer RadSec or restrict RADIUS to a management network.",
                    {"servers": [item["name"] for item in radius]},
                )
            )
        return {"ok": not clear_ldap, "ldap": ldap, "radius": radius}

    def _api_users(self, parser: FortiGateParser, findings: list[Finding]) -> dict[str, Any]:
        rows = []
        missing = []
        for user in _rows(parser, "system api-user"):
            hosts = [
                _text(user.get(f"trusthost{index}"))
                for index in range(1, 11)
                if _text(user.get(f"trusthost{index}"))
                and not _text(user.get(f"trusthost{index}")).startswith("0.0.0.0")
            ]
            row: dict[str, Any] = {
                "name": _name(user),
                "profile": _text(user.get("accprofile")),
                "trusted_hosts": hosts,
                "cors": _on(user.get("cors-allow-origin"), "disable")
                or bool(user.get("cors-allow-origin")),
            }
            rows.append(row)
            if not hosts:
                missing.append(row["name"])
        privileged = [
            row["name"]
            for row in rows
            if row["profile"].lower() in {"super_admin", "super-admin", "prof_admin"}
        ]
        if missing:
            findings.append(
                _finding(
                    "API-NO-TRUSTHOST",
                    FindingCategory.CONTROL_PLANE,
                    Severity.HIGH,
                    "API users without trusted hosts",
                    "These API users can be used from any source: " + ", ".join(missing) + ".",
                    "Set trusthost1-10 on every API user.",
                    {"users": missing},
                )
            )
        if privileged:
            findings.append(
                _finding(
                    "API-SUPER-ADMIN",
                    FindingCategory.CONTROL_PLANE,
                    Severity.HIGH,
                    "API users have super administrator profiles",
                    "These API users hold a full administrative profile: "
                    + ", ".join(privileged)
                    + ".",
                    "Assign a least-privilege API profile and restrict trusted hosts.",
                    {"users": privileged},
                )
            )
        return {"ok": not missing and not privileged, "users": rows}

    def _ssl_vpn(self, parser: FortiGateParser, device: Device, findings: list[Finding]) -> dict[str, Any]:
        settings = parser.get_vpn_ssl_settings() or {}
        enabled = bool(settings) and _on(settings.get("status"), "enable")
        force_mfa = _on(settings.get("force-two-factor"), "disable")
        portals = []
        split = []
        no_hostcheck = []
        for portal in _rows(parser, "vpn ssl web portal"):
            split_on = _on(portal.get("split-tunneling"), "disable")
            host_check = _on(portal.get("host-check"), "disable")
            row: dict[str, Any] = {
                "name": _name(portal),
                "tunnel_mode": _on(portal.get("tunnel-mode"), "enable"),
                "web_mode": _on(portal.get("web-mode"), "disable"),
                "split_tunnel": split_on,
                "host_check": host_check,
            }
            portals.append(row)
            if split_on:
                split.append(row["name"])
            if row["tunnel_mode"] and not host_check:
                no_hostcheck.append(row["name"])
        if enabled and not force_mfa:
            findings.append(
                _finding(
                    "SSLVPN-NO-MFA",
                    FindingCategory.SSL_VPN_RISK,
                    Severity.HIGH,
                    "SSL-VPN does not force two-factor authentication",
                    "vpn ssl settings does not enable force-two-factor.",
                    "Enable force-two-factor and require MFA on SSL-VPN groups.",
                )
            )
        if split:
            findings.append(
                _finding(
                    "SSLVPN-SPLIT",
                    FindingCategory.VPN_SPLIT_TUNNEL,
                    Severity.HIGH,
                    "SSL-VPN split tunneling enabled",
                    "These portals send only selected routes through the firewall: "
                    + ", ".join(split)
                    + ".",
                    "Disable split tunneling unless a documented exception exists.",
                    {"portals": split},
                )
            )
        ssl_tunnels = [tunnel.name for tunnel in device.all_vpn_tunnels if tunnel.type == VPNType.SSL_VPN]
        return {
            "ok": (not enabled) or (force_mfa and not split),
            "enabled": enabled,
            "force_two_factor": force_mfa,
            "portals": portals,
            "split": split,
            "host_check_missing": no_hostcheck,
            "tunnels": ssl_tunnels,
        }

    def _ha(self, parser: FortiGateParser, device: Device, findings: list[Finding]) -> dict[str, Any]:
        settings = _settings(parser, "system ha")
        mode = device.ha_mode.value
        clustered = mode != "standalone"
        encryption = _on(settings.get("encryption"), "disable")
        session = _on(settings.get("session-pickup"), "disable")
        password = bool(settings.get("password"))
        monitor = _tokens(settings.get("monitor"))
        if clustered and not encryption:
            findings.append(
                _finding(
                    "HA-NO-ENCRYPTION",
                    FindingCategory.HA_WEAKNESS,
                    Severity.HIGH,
                    "HA heartbeat encryption disabled",
                    "Cluster heartbeat traffic is not encrypted.",
                    "Enable system ha encryption and set a password.",
                )
            )
        if clustered and not password:
            findings.append(
                _finding(
                    "HA-NO-PASSWORD",
                    FindingCategory.HA_WEAKNESS,
                    Severity.HIGH,
                    "HA cluster has no password",
                    "The HA cluster password is empty.",
                    "Set system ha password.",
                )
            )
        if clustered and not session:
            findings.append(
                _finding(
                    "HA-NO-SESSION-PICKUP",
                    FindingCategory.HA_WEAKNESS,
                    Severity.MEDIUM,
                    "HA session pickup disabled",
                    "Failover will drop existing sessions.",
                    "Enable system ha session-pickup.",
                )
            )
        return {
            "ok": (not clustered) or (encryption and password and session),
            "mode": mode,
            "encryption": encryption,
            "session_pickup": session,
            "password": password,
            "monitor": monitor,
            "hbdev": _tokens(settings.get("hbdev")),
        }

    def _automation(self, parser: FortiGateParser, findings: list[Finding]) -> dict[str, Any]:
        stitches = []
        risky = []
        actions = {_name(row): row for row in _rows(parser, "system automation-action")}
        for stitch in _rows(parser, "system automation-stitch"):
            action_names = _tokens(stitch.get("action") or stitch.get("actions"))
            scripts = []
            for name in action_names:
                action = actions.get(name) or {}
                scripts.append(_text(action.get("script") or action.get("uri") or action.get("email-to")))
            blob = " ".join(scripts).lower()
            row: dict[str, Any] = {
                "name": _name(stitch),
                "status": _text(stitch.get("status") or "enable"),
                "trigger": _text(stitch.get("trigger")),
                "actions": action_names,
            }
            stitches.append(row)
            if any(token in blob for token in DANGEROUS_AUTOMATION):
                risky.append(row["name"])
        if risky:
            findings.append(
                _finding(
                    "AUTOMATION-RISKY",
                    FindingCategory.AUTOMATION_RISK,
                    Severity.HIGH,
                    "Automation stitches can weaken security controls",
                    "These stitches run actions that change administrators, accept traffic or disable inspection: "
                    + ", ".join(risky)
                    + ".",
                    "Review automation CLI scripts and restrict who can trigger them.",
                    {"stitches": risky},
                )
            )
        return {"ok": not risky, "stitches": stitches, "risky": risky}

    def _proxy(self, parser: FortiGateParser, findings: list[Finding]) -> dict[str, Any]:
        explicit = _settings(parser, "web-proxy explicit")
        policies = []
        wide = []
        for policy in _rows(parser, "firewall proxy-policy"):
            src = _tokens(policy.get("srcaddr") or ["all"])
            dst = _tokens(policy.get("dstaddr") or ["all"])
            service = _tokens(policy.get("service") or ["ALL"])
            row: dict[str, Any] = {
                "id": _name(policy),
                "srcaddr": src,
                "dstaddr": dst,
                "service": service,
                "action": _text(policy.get("action") or "deny"),
                "profile": _text(
                    policy.get("webfilter-profile")
                    or policy.get("application-list")
                    or policy.get("ssl-ssh-profile")
                ),
            }
            policies.append(row)
            if row["action"] == "accept" and "all" in [item.lower() for item in src] and (
                "all" in [item.lower() for item in dst] or "ALL" in service
            ):
                wide.append(row["id"])
        if wide:
            findings.append(
                _finding(
                    "PROXY-WIDE",
                    FindingCategory.PROXY_EXPOSURE,
                    Severity.HIGH,
                    "Wide explicit-proxy policies",
                    "These proxy policies accept broad source or destination scope: "
                    + ", ".join(wide)
                    + ".",
                    "Limit proxy-policy sources, destinations and attach inspection profiles.",
                    {"policies": wide},
                    wide,
                )
            )
        return {
            "ok": not wide,
            "explicit": _on(explicit.get("status"), "disable"),
            "policies": policies,
        }

    def _wireless(self, parser: FortiGateParser, findings: list[Finding]) -> dict[str, Any]:
        ssids = []
        open_ssids = []
        for vap in _rows(parser, "wireless-controller vap"):
            security = _text(vap.get("security") or "wpa2-only-personal").lower()
            row: dict[str, Any] = {
                "name": _name(vap),
                "ssid": _text(vap.get("ssid") or _name(vap)),
                "security": security,
                "local_bridge": _on(vap.get("local-bridging"), "disable"),
            }
            ssids.append(row)
            if security in {"open", "captive-portal", "wpa-personal"} or row["local_bridge"]:
                open_ssids.append(row["ssid"])
        if open_ssids:
            findings.append(
                _finding(
                    "WIFI-OPEN",
                    FindingCategory.WIRELESS_RISK,
                    Severity.HIGH,
                    "Wireless SSIDs use weak or open security",
                    "These SSIDs are open, captive-only, WPA, or locally bridged: "
                    + ", ".join(open_ssids)
                    + ".",
                    "Require WPA2 or WPA3 enterprise and tunnel traffic to the firewall.",
                    {"ssids": open_ssids},
                )
            )
        return {"ok": not open_ssids, "ssids": ssids}

    def _certificates(self, parser: FortiGateParser, findings: list[Finding]) -> dict[str, Any]:
        today = datetime.now(UTC).date()
        rows = []
        expired = []
        renew = []
        for section in ("vpn certificate local", "certificate local"):
            for cert in _rows(parser, section):
                pem = _text(cert.get("certificate") or cert.get("cert"))
                expires = _pem_expiry(pem) if pem else None
                status = "unknown"
                days = None
                if expires:
                    expiry = datetime.fromisoformat(expires).date()
                    days = (expiry - today).days
                    if days < 0:
                        status = "expired"
                        expired.append(_name(cert))
                    elif days <= 30:
                        status = "renew"
                        renew.append(_name(cert))
                    else:
                        status = "current"
                rows.append({"name": _name(cert), "expires": expires, "days": days, "status": status})
        if expired:
            findings.append(
                _finding(
                    "CERT-EXPIRED",
                    FindingCategory.CERTIFICATE_RISK,
                    Severity.HIGH,
                    "Expired certificates in the backup",
                    "These certificates are already expired: " + ", ".join(expired) + ".",
                    "Replace expired local certificates.",
                    {"certificates": expired},
                )
            )
        if renew:
            findings.append(
                _finding(
                    "CERT-RENEW",
                    FindingCategory.CERTIFICATE_RISK,
                    Severity.MEDIUM,
                    "Certificates expire within 30 days",
                    "These certificates expire soon: " + ", ".join(renew) + ".",
                    "Renew certificates before they expire.",
                    {"certificates": renew},
                )
            )
        return {"ok": not expired, "certificates": rows, "expired": expired, "renew": renew}

    def _system(self, parser: FortiGateParser, findings: list[Finding]) -> dict[str, Any]:
        glob = _settings(parser, "system global")
        password = _settings(parser, "system password-policy")

        def count(field: str) -> int:
            try:
                return max(0, int(password.get(field) or 0))
            except (TypeError, ValueError):
                return 0

        password_enabled = bool(password) and _text(password.get("status", "disable")).lower() not in {
            "disable",
            "disabled",
        }
        min_length = count("min-length")
        upper = count("min-upper-case-letter")
        lower = count("min-lower-case-letter")
        number = count("min-number")
        special = count("min-non-alphanumeric")
        complexity = password_enabled and min(upper, lower, number, special) > 0
        password_expires = password_enabled and _on(password.get("expire-status"), "disable")
        expire = 0
        if password_expires:
            try:
                expire = int(password.get("expire-day") or 0)
            except (TypeError, ValueError):
                expire = 0
        private = _on(glob.get("private-data-encryption"), "disable")
        if password and not complexity:
            findings.append(
                _finding(
                    "PASSWORD-COMPLEXITY",
                    FindingCategory.CONTROL_PLANE,
                    Severity.MEDIUM,
                    "Password policy lacks complexity rules",
                    "The password policy does not require upper case, lower case, numbers and special characters.",
                    "Enable character-class requirements on system password-policy.",
                )
            )
        if glob and not private:
            findings.append(
                _finding(
                    "PRIVATE-DATA-ENCRYPTION",
                    FindingCategory.CONTROL_PLANE,
                    Severity.MEDIUM,
                    "Private data encryption disabled",
                    "Secrets in the configuration are not protected with private-data-encryption.",
                    "Enable system global private-data-encryption.",
                )
            )
        ssh_v1 = _on(glob.get("admin-ssh-v1"), "disable")
        if ssh_v1:
            findings.append(
                _finding(
                    "SSH-V1",
                    FindingCategory.CONTROL_PLANE,
                    Severity.HIGH,
                    "SSH protocol version 1 enabled",
                    "Administrative SSH still allows protocol version 1.",
                    "Disable system global admin-ssh-v1.",
                )
            )
        return {
            "ok": (not password or complexity) and (not glob or private) and not ssh_v1,
            "private_data_encryption": private,
            "password_complexity": complexity,
            "password_expire_days": expire,
            "password_policy": {
                "configured": bool(password),
                "enabled": password_enabled,
                "min_length": min_length,
                "min_upper": upper,
                "min_lower": lower,
                "min_number": number,
                "min_non_alphanumeric": special,
                "complexity": complexity,
                "expire_enabled": password_expires,
                "expire_days": expire,
            },
            "admin_ssh_v1": ssh_v1,
            "inspection_mode": _text(_settings(parser, "system settings").get("inspection-mode")),
        }

    def _routes(self, parser: FortiGateParser, device: Device) -> dict[str, Any]:
        policy_routes = [
            {
                "id": _name(row),
                "input": _text(row.get("input-device")),
                "gateway": _text(row.get("gateway")),
                "output": _text(row.get("output-device")),
            }
            for row in _rows(parser, "router policy", "router policy6")
        ]
        static = [
            {
                "id": route.id,
                "destination": route.destination,
                "gateway": route.gateway or "",
                "interface": route.interface,
            }
            for route in device.all_routes
        ]
        defaults = [row for row in static if row["destination"] in {"0.0.0.0/0", "::/0"}]
        return {
            "static": static,
            "policy": policy_routes,
            "default_routes": defaults,
        }


def analyze_coverage(
    parser: FortiGateParser, device: Device
) -> tuple[list[Finding], dict[str, Any]]:
    return CoverageAnalyzer().analyze(parser, device)
