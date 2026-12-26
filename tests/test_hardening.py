"""Control-plane hardening checks from FortiGate backups."""

from pathlib import Path

from forticheck.analysis.hardening import analyze_hardening
from forticheck.models.findings import FindingCategory
from forticheck.normalizer.builder import CanonicalModelBuilder
from forticheck.parsers.fortigate import FortiGateParser
from forticheck.runner import analyze_backup

SAMPLE = Path(__file__).parent / "samples" / "hardening.conf"


def _analyze(path: Path = SAMPLE):
    parser = FortiGateParser()
    parser.parse_file(path)
    parser.apply_vdom()
    device, _resolver = CanonicalModelBuilder().build(parser)
    return analyze_hardening(parser, device)


def test_hardening_flags_exposed_control_plane() -> None:
    findings, inventory = _analyze()
    ids = {finding.id for finding in findings}
    assert inventory["score"] < 70
    assert inventory["failed"] >= 6
    assert "MGMT-WAN-EXPOSURE" in ids
    assert "ADMIN-NO-TRUSTHOST" in ids
    assert "SNMP-NO-HOSTS" in ids
    assert "SSLVPN-WEAK-TLS" in ids
    assert "DOS-POLICY-MISSING" in ids
    assert "LOCAL-IN-MISSING" in ids
    assert "VPN-WEAK-DH" in ids
    assert "VPN-AGGRESSIVE" in ids
    assert "VIP-ADMIN-PORT" in ids
    assert "USB-AUTO-INSTALL" in ids
    assert "MGMT-WEAK-TLS" in ids
    assert any(finding.category == FindingCategory.MANAGEMENT_EXPOSURE for finding in findings)
    assert any(row["wan"] and "https" in row["allowaccess"] for row in inventory["interfaces"])


def test_analyze_backup_includes_hardening_inventory() -> None:
    result = analyze_backup(SAMPLE.read_bytes())
    assert result.hardening_score == result.hardening["score"]
    assert result.hardening["controls"]
    assert result.hardening["ssl_vpn"]["enabled"] is True
    assert any(finding.id == "MGMT-WAN-EXPOSURE" for finding in result.findings)
