"""Firmware-version CVE matching and MITRE link metadata."""

from pathlib import Path

from forticheck.analysis.mitre import annotate_findings, tactic_url, technique_url
from forticheck.analysis.vulnerability import (
    analyze_firmware,
    format_range,
    parse_version,
)
from forticheck.models.findings import Finding, FindingCategory, Severity
from forticheck.parsers.fortigate import FortiGateParser
from forticheck.runner import analyze_backup

SAMPLE = Path(__file__).parent / "samples" / "sample_fortigate.conf"


def test_version_parsing_and_range_formatting() -> None:
    assert parse_version("7.2.5") == (7, 2, 5)
    assert parse_version("5.04") == (5, 4, 0)
    assert parse_version("2.8_mr10") == (2, 8, 10)
    assert parse_version("") is None
    assert format_range({"start": "7.2.0", "end": "7.2.13", "end_exclusive": False}) == (
        ">= 7.2.0, <= 7.2.13"
    )
    assert format_range({"start": "7.2.0", "end": "7.2.2", "end_exclusive": True}) == (
        ">= 7.2.0, < 7.2.2"
    )
    assert format_range({"start": "7.2.0", "end": "7.3.0", "end_exclusive": True}) == (
        ">= 7.2.0, < 7.3.0"
    )


def test_header_extracts_build_model_and_version() -> None:
    parser = FortiGateParser()
    parser.parse_string("#config-version=FGT60F-7.2.5-FW-build1517-230830\n")
    assert parser.firmware_version == "7.2.5"
    assert parser.serial_number == "FGT60F"
    assert parser.build_number == "1517"


def test_known_cves_match_only_affected_versions() -> None:
    findings, audit = analyze_firmware("7.2.5", model="FGT60F", build="1517")
    assert audit["status"] == "affected"
    assert audit["version"] == "7.2.5"
    assert audit["model"] == "FGT60F" and audit["build"] == "1517"
    assert audit["total"] == len(audit["matches"])
    cves = {item["cve"] for item in audit["matches"]}
    assert "CVE-2024-21762" in cves
    assert "CVE-2022-40684" not in cves  # fixed before 7.2.5
    assert any(item["kev"] for item in audit["matches"])
    assert len(findings) == audit["total"]
    finding = next(item for item in findings if item.id == "CVE-2024-21762")
    assert finding.category == FindingCategory.FIRMWARE_VULNERABILITY
    assert finding.severity == Severity.CRITICAL
    assert finding.risk_score == 98.0
    assert "CVE-2024-21762" in finding.title
    assert finding.details["cve"] == "CVE-2024-21762"
    assert finding.details["kev"] is True
    assert finding.details["affected_ranges"]
    assert finding.details["vendor_advisory"].startswith("https://")
    assert finding.mitre  # filled by annotate_findings in the full pipeline


def test_old_and_unaffected_versions() -> None:
    _, old = analyze_firmware("7.2.1")
    old_cves = {item["cve"] for item in old["matches"]}
    assert "CVE-2022-40684" in old_cves
    assert old["kev"] > 0
    _, clean = analyze_firmware("8.0.4")
    assert clean["status"] == "not_affected" and clean["total"] == 0
    findings, unknown = analyze_firmware("")
    assert unknown["status"] == "unknown_version"
    assert unknown["total"] == 0 and findings == []


def test_analysis_pipeline_reports_firmware_vulnerabilities_and_mitre_tactics() -> None:
    result = analyze_backup(SAMPLE.read_bytes())
    audit = result.vulnerability_audit
    assert audit["version"] == "7.2.5"
    assert audit["total"] > 0
    firmware_findings = [
        finding
        for finding in result.findings
        if finding.category == FindingCategory.FIRMWARE_VULNERABILITY
    ]
    assert len(firmware_findings) == audit["total"]
    assert all(finding.mitre for finding in firmware_findings)
    assert any(finding.mitre_tactics for finding in firmware_findings)
    finding = firmware_findings[0]
    assert "TA" in " ".join(finding.mitre_tactics)
    assert technique_url("T1562.004").endswith("/techniques/T1562/004/")
    assert tactic_url("TA0005").endswith("/tactics/TA0005/")


def test_password_policy_inventory_and_advanced_finding_policy_links() -> None:
    coverage = Path(__file__).parent / "samples" / "coverage.conf"
    policy = analyze_backup(coverage.read_bytes()).coverage["system"]["password_policy"]
    assert policy["configured"] is True and policy["enabled"] is True
    assert policy["min_length"] == 8
    assert policy["complexity"] is False
    result = analyze_backup(SAMPLE.read_bytes())
    linked = [
        finding
        for finding in result.findings
        if finding.category.value
        in {"transitive_access", "trust_boundary_mismatch", "implicit_trust", "blast_radius"}
    ]
    assert linked
    assert any(finding.affected_policies for finding in linked)
    matched = next(
        finding
        for finding in linked
        if finding.category.value in {"transitive_access", "trust_boundary_mismatch"}
        and finding.affected_policies
    )
    assert matched.details["path_policies"]
    assert all(item["policy_id"] for item in matched.details["path_policies"])


def test_mitre_annotation_populates_techniques_and_tactics() -> None:
    finding = Finding(
        id="T-1",
        category=FindingCategory.ANY_ANY_ANY,
        severity=Severity.HIGH,
        title="Any-any rule",
        description="RDP exposed",
    )
    annotate_findings([finding])
    assert "T1190" in finding.mitre
    assert "TA0001" in finding.mitre_tactics
    assert "T1021.001" in finding.mitre
