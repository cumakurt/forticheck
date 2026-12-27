"""Identity, UTM, zone membership and remaining static coverage checks."""

from pathlib import Path

from forticheck.analysis.coverage import analyze_coverage
from forticheck.models.canonical import HAMode
from forticheck.normalizer.builder import CanonicalModelBuilder
from forticheck.parsers.fortigate import FortiGateParser
from forticheck.runner import analyze_backup

SAMPLE = Path(__file__).parent / "samples" / "coverage.conf"
CORP = Path(__file__).parent / "samples" / "sample_fortigate.conf"


def _build(path: Path):
    parser = FortiGateParser()
    parser.parse_file(path)
    parser.apply_vdom()
    device, _resolver = CanonicalModelBuilder().build(parser)
    return parser, device


def test_nested_zone_members_and_identity_policies() -> None:
    _parser, device = _build(CORP)
    wan = next(zone for zone in device.all_zones if zone.name == "WAN")
    assert wan.interfaces == ["wan1", "wan2"]
    _parser, device = _build(SAMPLE)
    policy = next(item for item in device.all_policies if item.id == "1")
    assert policy.groups == ["SSLVPN"]
    assert policy.is_any_source is False
    assert policy.utm_enabled is False
    assert device.ha_mode == HAMode.ACTIVE_PASSIVE
    assert any(tunnel.split_tunnelling for tunnel in device.all_vpn_tunnels)


def test_coverage_flags_remaining_static_gaps() -> None:
    parser, device = _build(SAMPLE)
    findings, inventory = analyze_coverage(parser, device)
    ids = {finding.id for finding in findings}
    assert inventory["score"] < 50
    assert "UTM-DISABLED" in ids
    assert "LDAP-CLEARTEXT" in ids
    assert "API-NO-TRUSTHOST" in ids
    assert "SSLVPN-SPLIT" in ids
    assert "SSLVPN-NO-MFA" in ids
    assert "HA-NO-ENCRYPTION" in ids
    assert "AV-NOT-BLOCKING" in ids
    assert "IPS-NOT-BLOCKING" in ids
    assert "AUTOMATION-RISKY" in ids
    assert "PROXY-WIDE" in ids
    assert "WIFI-OPEN" in ids
    assert "PRIVATE-DATA-ENCRYPTION" in ids
    assert "TACACS-CLEARTEXT" in ids
    assert "FSSO-CLEARTEXT" in ids
    assert "SAML-NO-CERT" in ids
    assert "APPCTRL-NOT-BLOCKING" in ids
    assert "DLP-NOT-BLOCKING" in ids
    assert "BGP-NO-AUTH" in ids
    assert "OSPF-NO-AUTH" in ids
    assert "WAN-EDGE-SERVICE" in ids
    assert "DHCP-WAN" in ids
    assert "CSF-NO-PASSWORD" in ids
    assert "VPN-IKEV1" in ids
    assert "GRE-CLEARTEXT" in ids
    assert "FAZ-NO-ENCRYPT" in ids
    assert inventory["platform"]["routing"]["bgp_neighbors"]
    assert inventory["routes"]["default_routes"]


def test_analyze_backup_includes_coverage_inventory() -> None:
    result = analyze_backup(SAMPLE.read_bytes())
    assert result.coverage_score == result.coverage["score"]
    assert result.coverage["identity"]["policies"]
    assert any(finding.id == "USER-NO-MFA-vpn.user" for finding in result.findings)
    assert result.analysis_scope["inputs"]["vdom"] == "root"
