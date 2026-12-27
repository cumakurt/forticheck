"""Static checks for remaining FortiOS tables that a backup can still prove."""

from __future__ import annotations

from typing import Any

from forticheck.models.canonical import Device
from forticheck.models.findings import Finding, FindingCategory, Severity
from forticheck.parsers.fortigate import FortiGateParser

WEAK_APP = {"", "pass", "monitor", "default", "allow"}
WEAK_DLP = {"", "log-only", "log", "allow", "monitor"}
WAN_SERVICES = {"dns", "dhcp", "ntp"}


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


def _nested(row: dict[str, Any], *keys: str) -> list[dict[str, Any]]:
    for key in keys:
        value = row.get(key)
        if isinstance(value, list):
            return [item for item in value if isinstance(item, dict)]
        if isinstance(value, dict) and value.get("__name__"):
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


def _wan(row: dict[str, Any]) -> bool:
    name = _name(row).lower()
    role = _text(row.get("role")).lower()
    return role == "wan" or name.startswith("wan")


class PlatformAnalyzer:
    """Inspect identity extras, remaining UTM profiles, routing, fabric and edge services."""

    def analyze(
        self, parser: FortiGateParser, device: Device
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        identity = self._identity(parser, findings)
        profiles = self._profiles(parser, findings)
        planes = self._planes(parser, findings)
        routing = self._routing(parser, findings)
        fabric = self._fabric(parser, findings)
        services = self._services(parser, findings)
        tunnels = self._tunnels(parser, findings)
        areas = {
            "identity": identity,
            "profiles": profiles,
            "planes": planes,
            "routing": routing,
            "fabric": fabric,
            "services": services,
            "tunnels": tunnels,
        }
        checks = [item["ok"] for item in areas.values()]
        inventory = {
            **areas,
            "checks": checks,
            "passed": sum(1 for item in checks if item),
            "failed": sum(1 for item in checks if not item),
            "score": round(sum(1 for item in checks if item) / len(checks) * 100.0, 1),
        }
        return findings, inventory

    def _identity(self, parser: FortiGateParser, findings: list[Finding]) -> dict[str, Any]:
        tacacs = []
        clear_tacacs = []
        for server in _rows(parser, "user tacacs+", "user tacacs"):
            transport = _text(server.get("transport-protocol") or server.get("interface-select-method")).lower()
            row: dict[str, Any] = {
                "name": _name(server),
                "server": _text(server.get("server")),
                "transport": transport or "tcp",
            }
            tacacs.append(row)
            if transport not in {"tls", "ssl"}:
                clear_tacacs.append(row["name"])
        fsso = []
        weak_fsso = []
        for collector in _rows(parser, "user fsso", "user fsso-polling"):
            secure = _on(collector.get("ssl") or collector.get("ldaps"), "disable")
            row = {
                "name": _name(collector),
                "server": _text(collector.get("server") or collector.get("ldap-server")),
                "secure": secure,
            }
            fsso.append(row)
            if not secure:
                weak_fsso.append(row["name"])
        saml = []
        weak_saml = []
        for provider in _rows(parser, "user saml"):
            cert = _text(provider.get("idp-cert") or provider.get("cert"))
            row = {"name": _name(provider), "idp": _text(provider.get("idp-entity-id")), "cert": bool(cert)}
            saml.append(row)
            if not cert:
                weak_saml.append(row["name"])
        if clear_tacacs:
            findings.append(
                _finding(
                    "TACACS-CLEARTEXT",
                    FindingCategory.AUTH_SERVER_RISK,
                    Severity.HIGH,
                    "TACACS+ servers without TLS",
                    "These TACACS+ servers use the classic obfuscated TCP channel: "
                    + ", ".join(clear_tacacs)
                    + ".",
                    "Enable TACACS+ over TLS or isolate the authentication path.",
                    {"servers": clear_tacacs},
                )
            )
        if weak_fsso:
            findings.append(
                _finding(
                    "FSSO-CLEARTEXT",
                    FindingCategory.AUTH_SERVER_RISK,
                    Severity.HIGH,
                    "FSSO collectors without TLS",
                    "These FSSO collectors poll identity without SSL: " + ", ".join(weak_fsso) + ".",
                    "Enable SSL on user fsso collectors and verify the directory certificate.",
                    {"collectors": weak_fsso},
                )
            )
        if weak_saml:
            findings.append(
                _finding(
                    "SAML-NO-CERT",
                    FindingCategory.IDENTITY_GAP,
                    Severity.HIGH,
                    "SAML providers without an IdP certificate",
                    "These SAML providers have no identity-provider certificate: "
                    + ", ".join(weak_saml)
                    + ".",
                    "Install the IdP certificate on every user saml entry.",
                    {"providers": weak_saml},
                )
            )
        return {
            "ok": not (clear_tacacs or weak_fsso or weak_saml),
            "tacacs": tacacs,
            "fsso": fsso,
            "saml": saml,
        }

    def _profiles(self, parser: FortiGateParser, findings: list[Finding]) -> dict[str, Any]:
        weak_app = []
        for profile in _rows(parser, "application list"):
            entries = _nested(profile, "entries")
            actions = [_text(entry.get("action")).lower() for entry in entries]
            unknown = _text(profile.get("unknown-application-action") or "pass").lower()
            if entries and actions and all(action in WEAK_APP for action in actions) or not entries and unknown in WEAK_APP:
                weak_app.append(_name(profile))
        weak_dlp = []
        for sensor in _rows(parser, "dlp sensor", "dlp profile"):
            filters = _nested(sensor, "filter", "rule")
            actions = [_text(item.get("action")).lower() for item in filters]
            if not filters or (actions and all(action in WEAK_DLP for action in actions)):
                weak_dlp.append(_name(sensor))
        weak_mail = []
        for profile in _rows(parser, "emailfilter profile", "spamfilter profile"):
            if not any(profile.get(key) for key in ("spam-filtering", "banned-word", "ip-trust", "options")):
                weak_mail.append(_name(profile))
        weak_file = []
        for profile in _rows(parser, "file-filter profile"):
            rules = _nested(profile, "rules")
            actions = [_text(item.get("action")).lower() for item in rules]
            if not rules or (actions and all(action != "block" for action in actions)):
                weak_file.append(_name(profile))
        weak_waf = []
        for profile in _rows(parser, "waf profile"):
            signature = profile.get("signature") if isinstance(profile.get("signature"), dict) else {}
            if not signature or _text(signature.get("status") or "disable").lower() == "disable":
                weak_waf.append(_name(profile))
        exemptions = []
        for profile in _rows(parser, "firewall ssl-ssh-profile"):
            skipped = _nested(profile, "ssl-exempt")
            if skipped:
                exemptions.append(_name(profile))
        if weak_app:
            findings.append(
                _finding(
                    "APPCTRL-NOT-BLOCKING",
                    FindingCategory.PROFILE_WEAKNESS,
                    Severity.HIGH,
                    "Application control lists do not block applications",
                    "These application lists only pass or monitor detections: " + ", ".join(weak_app) + ".",
                    "Set application actions to block for high-risk categories.",
                    {"profiles": weak_app},
                )
            )
        if weak_dlp:
            findings.append(
                _finding(
                    "DLP-NOT-BLOCKING",
                    FindingCategory.PROFILE_WEAKNESS,
                    Severity.MEDIUM,
                    "DLP sensors do not block sensitive data",
                    "These DLP sensors have no blocking filters: " + ", ".join(weak_dlp) + ".",
                    "Add DLP filters with a block action.",
                    {"profiles": weak_dlp},
                )
            )
        if weak_mail:
            findings.append(
                _finding(
                    "EMAILFILTER-OPEN",
                    FindingCategory.PROFILE_WEAKNESS,
                    Severity.MEDIUM,
                    "Email filter profiles do not inspect mail",
                    "These email filters have no spam, banned-word or trust controls: "
                    + ", ".join(weak_mail)
                    + ".",
                    "Enable spam filtering and banned-word checks.",
                    {"profiles": weak_mail},
                )
            )
        if weak_file:
            findings.append(
                _finding(
                    "FILEFILTER-OPEN",
                    FindingCategory.PROFILE_WEAKNESS,
                    Severity.MEDIUM,
                    "File filter profiles do not block files",
                    "These file filters have no block rules: " + ", ".join(weak_file) + ".",
                    "Add file-filter rules that block high-risk types.",
                    {"profiles": weak_file},
                )
            )
        if weak_waf:
            findings.append(
                _finding(
                    "WAF-OPEN",
                    FindingCategory.PROFILE_WEAKNESS,
                    Severity.MEDIUM,
                    "WAF profiles do not enforce signatures",
                    "These WAF profiles disable signature inspection: " + ", ".join(weak_waf) + ".",
                    "Enable WAF signatures on published applications.",
                    {"profiles": weak_waf},
                )
            )
        if exemptions:
            findings.append(
                _finding(
                    "SSL-EXEMPT",
                    FindingCategory.PROFILE_WEAKNESS,
                    Severity.MEDIUM,
                    "SSL inspection profiles skip selected destinations",
                    "These SSL profiles exempt destinations from decryption: " + ", ".join(exemptions) + ".",
                    "Review ssl-exempt entries and keep only required privacy exceptions.",
                    {"profiles": exemptions},
                )
            )
        weak = weak_app + weak_dlp + weak_mail + weak_file + weak_waf
        return {
            "ok": not weak,
            "application": [_name(row) for row in _rows(parser, "application list")],
            "dlp": [_name(row) for row in _rows(parser, "dlp sensor", "dlp profile")],
            "email": [_name(row) for row in _rows(parser, "emailfilter profile", "spamfilter profile")],
            "file": [_name(row) for row in _rows(parser, "file-filter profile")],
            "waf": [_name(row) for row in _rows(parser, "waf profile")],
            "ssl_exempt": exemptions,
            "weak": weak,
        }

    def _planes(self, parser: FortiGateParser, findings: list[Finding]) -> dict[str, Any]:
        snat = []
        wide_snat = []
        for policy in _rows(parser, "firewall central-snat-map"):
            src = [item.lower() for item in _tokens(policy.get("orig-addr") or ["all"])]
            dst = [item.lower() for item in _tokens(policy.get("dst-addr") or ["all"])]
            row: dict[str, Any] = {"id": _name(policy), "orig_addr": src, "dst_addr": dst}
            snat.append(row)
            if "all" in src and "all" in dst:
                wide_snat.append(row["id"])
        multicast = []
        wide_mcast = []
        for policy in _rows(parser, "firewall multicast-policy", "firewall multicast-policy6"):
            action = _text(policy.get("action") or "deny").lower()
            src = [item.lower() for item in _tokens(policy.get("srcaddr") or ["all"])]
            dst = [item.lower() for item in _tokens(policy.get("dstaddr") or ["all"])]
            row = {"id": _name(policy), "action": action, "srcaddr": src, "dstaddr": dst}
            multicast.append(row)
            if action == "accept" and "all" in src and "all" in dst:
                wide_mcast.append(row["id"])
        sniffers = [_name(row) for row in _rows(parser, "firewall sniffer")]
        proxies = []
        ztna = []
        for proxy in _rows(parser, "firewall access-proxy"):
            auth = _text(proxy.get("client-cert") or proxy.get("auth-portal") or proxy.get("empty-cert-action"))
            row = {"name": _name(proxy), "vip": _text(proxy.get("vip")), "auth": auth or "none"}
            proxies.append(row)
            if not auth or auth.lower() in {"disable", "bypass"}:
                ztna.append(row["name"])
        if wide_snat:
            findings.append(
                _finding(
                    "CENTRAL-SNAT-WIDE",
                    FindingCategory.PROXY_EXPOSURE,
                    Severity.HIGH,
                    "Central SNAT maps any source to any destination",
                    "These central SNAT entries translate unrestricted address pairs: "
                    + ", ".join(wide_snat)
                    + ".",
                    "Limit orig-addr and dst-addr on central SNAT.",
                    {"policies": wide_snat},
                    wide_snat,
                )
            )
        if wide_mcast:
            findings.append(
                _finding(
                    "MULTICAST-WIDE",
                    FindingCategory.PROXY_EXPOSURE,
                    Severity.HIGH,
                    "Multicast policies accept any source and destination",
                    "These multicast policies accept unrestricted groups: " + ", ".join(wide_mcast) + ".",
                    "Limit multicast sources, destinations and enable logging.",
                    {"policies": wide_mcast},
                    wide_mcast,
                )
            )
        if sniffers:
            findings.append(
                _finding(
                    "SNIFFER-PRESENT",
                    FindingCategory.CONTROL_PLANE,
                    Severity.MEDIUM,
                    "Packet sniffer policies are configured",
                    "These sniffer policies capture traffic on the firewall: " + ", ".join(sniffers) + ".",
                    "Remove unused sniffer policies and restrict who can enable capture.",
                    {"policies": sniffers},
                    sniffers,
                )
            )
        if ztna:
            findings.append(
                _finding(
                    "ZTNA-NO-AUTH",
                    FindingCategory.IDENTITY_GAP,
                    Severity.HIGH,
                    "Access proxies without client authentication",
                    "These ZTNA access proxies do not require a client certificate or auth portal: "
                    + ", ".join(ztna)
                    + ".",
                    "Require client certificates or an authentication portal on access-proxy.",
                    {"proxies": ztna},
                )
            )
        return {
            "ok": not (wide_snat or wide_mcast or ztna),
            "central_snat": snat,
            "multicast": multicast,
            "sniffers": sniffers,
            "access_proxy": proxies,
        }

    def _routing(self, parser: FortiGateParser, findings: list[Finding]) -> dict[str, Any]:
        bgp = _settings(parser, "router bgp")
        neighbors = []
        open_bgp = []
        for neighbor in _nested(bgp, "neighbor"):
            password = bool(neighbor.get("password") or neighbor.get("key"))
            row: dict[str, Any] = {
                "name": _name(neighbor),
                "remote_as": _text(neighbor.get("remote-as")),
                "password": password,
            }
            neighbors.append(row)
            if not password:
                open_bgp.append(row["name"])
        ospf = _settings(parser, "router ospf")
        ospf_ifaces = _nested(ospf, "ospf-interface", "interface")
        ospf_auth = any(
            _text(item.get("authentication")).lower() not in {"", "none", "disable"}
            or item.get("md5-key")
            or item.get("authentication-key")
            for item in ospf_ifaces
        )
        ospf_present = bool(ospf.get("router-id") or ospf_ifaces or _nested(ospf, "area", "network"))
        rip = _settings(parser, "router rip")
        rip_present = bool(rip.get("version") or _nested(rip, "network", "interface"))
        if open_bgp:
            findings.append(
                _finding(
                    "BGP-NO-AUTH",
                    FindingCategory.ROUTING_RISK,
                    Severity.HIGH,
                    "BGP neighbors without a password",
                    "These BGP neighbors accept sessions without MD5 or TCP authentication: "
                    + ", ".join(open_bgp)
                    + ".",
                    "Set a neighbor password on every BGP peer.",
                    {"neighbors": open_bgp},
                )
            )
        if ospf_present and not ospf_auth:
            findings.append(
                _finding(
                    "OSPF-NO-AUTH",
                    FindingCategory.ROUTING_RISK,
                    Severity.HIGH,
                    "OSPF has no interface authentication",
                    "OSPF is configured without message-digest or key authentication.",
                    "Enable OSPF authentication on every routed interface.",
                )
            )
        if rip_present:
            findings.append(
                _finding(
                    "RIP-PRESENT",
                    FindingCategory.ROUTING_RISK,
                    Severity.MEDIUM,
                    "RIP routing is enabled",
                    "RIP does not provide modern neighbor authentication for untrusted networks.",
                    "Replace RIP with OSPF or BGP using authentication.",
                )
            )
        return {
            "ok": not open_bgp and not (ospf_present and not ospf_auth) and not rip_present,
            "bgp_neighbors": neighbors,
            "ospf": ospf_present,
            "ospf_auth": ospf_auth,
            "rip": rip_present,
        }

    def _fabric(self, parser: FortiGateParser, findings: list[Finding]) -> dict[str, Any]:
        csf = _settings(parser, "system csf")
        enabled = _on(csf.get("status"), "disable")
        password = bool(csf.get("group-password") or csf.get("password"))
        switches = [
            {"name": _name(row), "sn": _text(row.get("sn") or row.get("switch-id"))}
            for row in _rows(parser, "switch-controller managed-switch")
        ]
        wtps = [
            {
                "name": _name(row),
                "admin": _text(row.get("admin") or "discovered"),
            }
            for row in _rows(parser, "wireless-controller wtp")
        ]
        discovered = [row["name"] for row in wtps if row["admin"] in {"discovered", "enable"}]
        if enabled and not password:
            findings.append(
                _finding(
                    "CSF-NO-PASSWORD",
                    FindingCategory.FABRIC_RISK,
                    Severity.HIGH,
                    "Security Fabric has no group password",
                    "system csf is enabled without a group password.",
                    "Set system csf group-password and review trusted fabric members.",
                )
            )
        if discovered:
            findings.append(
                _finding(
                    "WTP-DISCOVERED",
                    FindingCategory.WIRELESS_RISK,
                    Severity.MEDIUM,
                    "Wireless access points remain discovered",
                    "These access points are not fully authorized: " + ", ".join(discovered) + ".",
                    "Authorize known access points and reject unknown WTP entries.",
                    {"wtps": discovered},
                )
            )
        return {
            "ok": (not enabled or password) and not discovered,
            "csf": enabled,
            "csf_password": password,
            "switches": switches,
            "wtps": wtps,
        }

    def _services(self, parser: FortiGateParser, findings: list[Finding]) -> dict[str, Any]:
        wan = {_name(iface) for iface in parser.get_system_interfaces() if _wan(iface)}
        dns_wan = []
        extra = []
        for iface in parser.get_system_interfaces():
            allow = {item.lower() for item in _tokens(iface.get("allowaccess"))}
            exposed = sorted(allow & WAN_SERVICES)
            if _wan(iface) and exposed:
                dns_wan.append(f"{_name(iface)} ({', '.join(exposed)})")
                extra.extend(exposed)
        dhcp = []
        wan_dhcp = []
        for server in _rows(parser, "system dhcp server"):
            interface_name = _text(server.get("interface"))
            row = {"id": _name(server), "interface": interface_name, "status": _text(server.get("status") or "enable")}
            dhcp.append(row)
            if interface_name in wan and row["status"] != "disable":
                wan_dhcp.append(row["id"])
        ntp = _settings(parser, "system ntp")
        ntp_on = _on(ntp.get("ntpsync"), "disable")
        ntp_auth = _on(ntp.get("authentication"), "disable") or any(
            _on(item.get("authentication"), "disable") for item in _nested(ntp, "ntpserver")
        )
        faz = _settings(parser, "log fortianalyzer setting")
        faz_on = _on(faz.get("status"), "disable")
        faz_enc = _text(faz.get("enc-algorithm") or faz.get("encrypt") or "").lower()
        faz_secure = faz_enc in {"high", "low", "high-medium", "enable"} or _on(faz.get("reliable"), "disable")
        glob = _settings(parser, "system global")
        timeout = 0
        try:
            timeout = int(glob.get("admintimeout") or 5)
        except (TypeError, ValueError):
            timeout = 5
        password = _settings(parser, "system password-policy")
        expire = _on(password.get("expire-status"), "disable") if password else True
        cors = []
        for user in _rows(parser, "system api-user"):
            origin = _text(user.get("cors-allow-origin"))
            if origin in {"*", "all"}:
                cors.append(_name(user))
        wide_profiles = []
        for profile in _rows(parser, "system accprofile"):
            grants = [
                _text(value).lower()
                for key, value in profile.items()
                if key.endswith("grp") and _text(value).lower() == "read-write"
            ]
            if len(grants) >= 8:
                wide_profiles.append(_name(profile))
        if dns_wan:
            findings.append(
                _finding(
                    "WAN-EDGE-SERVICE",
                    FindingCategory.MANAGEMENT_EXPOSURE,
                    Severity.HIGH,
                    "WAN interfaces expose DNS, DHCP or NTP",
                    "These WAN interfaces answer infrastructure services: " + ", ".join(dns_wan) + ".",
                    "Remove dns, dhcp and ntp from WAN allowaccess.",
                    {"interfaces": dns_wan},
                )
            )
        if wan_dhcp:
            findings.append(
                _finding(
                    "DHCP-WAN",
                    FindingCategory.MANAGEMENT_EXPOSURE,
                    Severity.HIGH,
                    "DHCP servers bound to WAN interfaces",
                    "These DHCP servers listen on WAN: " + ", ".join(wan_dhcp) + ".",
                    "Bind DHCP servers to internal interfaces only.",
                    {"servers": wan_dhcp},
                )
            )
        if ntp_on and not ntp_auth:
            findings.append(
                _finding(
                    "NTP-NO-AUTH",
                    FindingCategory.CONTROL_PLANE,
                    Severity.MEDIUM,
                    "NTP synchronization without authentication",
                    "The firewall syncs time without NTP authentication.",
                    "Enable NTP authentication on system ntp.",
                )
            )
        if faz_on and not faz_secure:
            findings.append(
                _finding(
                    "FAZ-NO-ENCRYPT",
                    FindingCategory.LOGGING_GAP,
                    Severity.HIGH,
                    "FortiAnalyzer logging is not encrypted",
                    "FortiAnalyzer is enabled without a high encryption algorithm.",
                    "Set log fortianalyzer setting enc-algorithm high.",
                )
            )
        if timeout > 15:
            findings.append(
                _finding(
                    "ADMIN-TIMEOUT",
                    FindingCategory.CONTROL_PLANE,
                    Severity.MEDIUM,
                    "Administrator idle timeout is too long",
                    f"admintimeout is {timeout} minutes.",
                    "Set system global admintimeout to 15 minutes or less.",
                )
            )
        if password and not expire:
            findings.append(
                _finding(
                    "PASSWORD-NO-EXPIRE",
                    FindingCategory.CONTROL_PLANE,
                    Severity.LOW,
                    "Password policy does not expire passwords",
                    "system password-policy does not enable expire-status.",
                    "Enable password expiry for administrator and local accounts.",
                )
            )
        if cors:
            findings.append(
                _finding(
                    "API-CORS-ANY",
                    FindingCategory.CONTROL_PLANE,
                    Severity.HIGH,
                    "API users allow any CORS origin",
                    "These API users accept browser calls from any origin: " + ", ".join(cors) + ".",
                    "Restrict cors-allow-origin to the management application.",
                    {"users": cors},
                )
            )
        if wide_profiles:
            findings.append(
                _finding(
                    "ACCPROFILE-WIDE",
                    FindingCategory.CONTROL_PLANE,
                    Severity.MEDIUM,
                    "Custom admin profiles grant broad write access",
                    "These access profiles enable read-write on many control groups: "
                    + ", ".join(wide_profiles)
                    + ".",
                    "Split administrative duties across narrower accprofile entries.",
                    {"profiles": wide_profiles},
                )
            )
        failed = bool(
            dns_wan
            or wan_dhcp
            or (ntp_on and not ntp_auth)
            or (faz_on and not faz_secure)
            or timeout > 15
            or cors
        )
        return {
            "ok": not failed,
            "wan_services": dns_wan,
            "dhcp": dhcp,
            "ntp": {"enabled": ntp_on, "authentication": ntp_auth},
            "fortianalyzer": {"enabled": faz_on, "encrypted": faz_secure},
            "admintimeout": timeout,
            "password_expire": expire,
            "cors": cors,
            "accprofiles": wide_profiles,
        }

    def _tunnels(self, parser: FortiGateParser, findings: list[Finding]) -> dict[str, Any]:
        ikev1 = []
        for phase1 in _rows(parser, "vpn ipsec phase1-interface", "vpn ipsec phase1"):
            version = _text(phase1.get("ike-version") or "").strip()
            if version == "1":
                ikev1.append(_name(phase1))
        gre = [
            {
                "name": _name(row),
                "remote": _text(row.get("remote-gw")),
                "local": _text(row.get("local-gw")),
            }
            for row in _rows(parser, "system gre-tunnel")
        ]
        vxlan = [_name(row) for row in _rows(parser, "system vxlan")]
        if ikev1:
            findings.append(
                _finding(
                    "VPN-IKEV1",
                    FindingCategory.VPN_WEAK_CRYPTO,
                    Severity.HIGH,
                    "IPsec tunnels still use IKEv1",
                    "These phase-1 tunnels set ike-version 1: " + ", ".join(ikev1) + ".",
                    "Move the tunnels to IKEv2.",
                    {"tunnels": ikev1},
                )
            )
        if gre:
            findings.append(
                _finding(
                    "GRE-CLEARTEXT",
                    FindingCategory.TUNNEL_RISK,
                    Severity.HIGH,
                    "GRE tunnels carry traffic without encryption",
                    "These GRE tunnels are not protected by IPsec: "
                    + ", ".join(item["name"] for item in gre)
                    + ".",
                    "Replace GRE with IPsec or protect GRE inside an encrypted tunnel.",
                    {"tunnels": [item["name"] for item in gre]},
                )
            )
        if vxlan:
            findings.append(
                _finding(
                    "VXLAN-PRESENT",
                    FindingCategory.TUNNEL_RISK,
                    Severity.MEDIUM,
                    "VXLAN overlays are configured",
                    "These VXLAN interfaces extend layer-2 segments: " + ", ".join(vxlan) + ".",
                    "Restrict VXLAN peers and encrypt the underlay.",
                    {"tunnels": vxlan},
                )
            )
        return {
            "ok": not ikev1 and not gre,
            "ikev1": ikev1,
            "gre": gre,
            "vxlan": vxlan,
        }


def analyze_platform(
    parser: FortiGateParser, device: Device
) -> tuple[list[Finding], dict[str, Any]]:
    return PlatformAnalyzer().analyze(parser, device)
