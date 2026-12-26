"""Tests for report context preparation."""

import json
import shutil
import subprocess
from datetime import date
from pathlib import Path

from forticheck.analysis.user_vpn import UserVpnAnalyzer
from forticheck.models.canonical import VDOM, Device, VPNTunnel
from forticheck.models.findings import AnalysisResult, Finding, FindingCategory, Severity
from forticheck.management.controls import Register
from forticheck.management.report import Options
from forticheck.reporting.engine import ReportEngine
from forticheck.runner import assess_backup, write_reports


def test_vpn_report_data_includes_computed_security_flags() -> None:
    tunnel = VPNTunnel(
        id="legacy",
        name="legacy",
        remote_gateway="203.0.113.5",
        phase1_encryption=["des"],
        phase1_hash=["md5"],
        phase2_pfs="disable",
    )
    device = Device(hostname="fw", vdoms=[VDOM(name="root", vpn_tunnels=[tunnel])])
    stats = UserVpnAnalyzer().get_stats(device)
    result = AnalysisResult(
        device_hostname=device.hostname,
        vpn_tunnels=stats["tunnels"],
    )

    context = ReportEngine()._build_context(result)
    report_tunnel = context["vpn_tunnels"][0]
    assert report_tunnel["has_weak_crypto"] is True
    assert report_tunnel["has_pfs"] is False
    assert report_tunnel["is_dialup"] is False


def test_filtered_export_keeps_assessment_context(tmp_path: Path) -> None:
    findings = [
        Finding(
            id="one",
            title="first",
            description="",
            severity=Severity.HIGH,
            category=FindingCategory.CIS_BENCHMARK,
        ),
        Finding(
            id="two",
            title="second",
            description="",
            severity=Severity.LOW,
            category=FindingCategory.MISSING_LOG,
        ),
    ]
    result = AnalysisResult(findings=findings, cis_score=80)
    engine = ReportEngine(Severity.CRITICAL)
    html = tmp_path / "report.html"
    engine.generate_html(result, str(html))
    page = html.read_text()
    assert "Elevated Risk" in page
    assert "Exported 0 of 2" in page
    assert "All CIS Benchmark Checks Passed" not in page
    assert "1 CIS finding(s) excluded" in page
    assert "No findings meet the export threshold" in page
    assert 'id="findings"' in page
    assert 'id="action-items"' not in page
    assert result.findings == findings


def test_report_category_counts_and_escaping(tmp_path: Path) -> None:
    findings = [
        Finding(
            id=str(i),
            title="<example>",
            description="İstanbul",
            severity=level,
            category=FindingCategory.MISSING_LOG,
            risk_score=i,
        )
        for i, level in enumerate([Severity.HIGH, Severity.LOW, Severity.CRITICAL])
    ]
    result = AnalysisResult(findings=findings)
    engine = ReportEngine(Severity.HIGH)
    html, export = tmp_path / "report.html", tmp_path / "report.json"
    engine.generate_html(result, str(html))
    engine.generate_json(result, str(export))
    page = html.read_text()
    assert "<example>" not in page
    assert "&lt;example&gt;" in page
    assert page.count('class="finding-row finding-item"') == 2
    assert 'data-key="missing_log"' in page
    data = json.loads(export.read_text())
    assert [row["id"] for row in data["findings"]] == ["0", "2"]
    summary = data["finding_summary"]
    assert summary["minimum_severity"] == "high"
    assert summary["unfiltered_counts"]["low"] == 1
    (category,) = summary["categories"]
    assert category["count"] == 2
    assert category["severities"] == summary["severity_counts"]
    assert category["severities"]["low"] == 0
    assert category["severities"]["critical"] == 1


def test_summary_stable_order_and_empty_report(tmp_path: Path) -> None:
    engine = ReportEngine()
    html = tmp_path / "empty.html"
    engine.generate_html(AnalysisResult(), str(html))
    page = html.read_text()
    assert "No findings reported" in page
    assert "All CIS Benchmark Checks Passed" not in page
    result = AnalysisResult(
        findings=[
            Finding(id=str(i), title=str(i), description="", category=category, risk_score=5)
            for i, category in enumerate([FindingCategory.STALE_RULE, FindingCategory.MISSING_LOG])
        ]
    )
    context = engine._build_context(result)
    assert [row["key"] for row in context["category_stats"]] == ["missing_log", "stale_rule"]
    assert "action_items" not in context


def test_large_zone_matrix_omits_empty_pairs(tmp_path: Path) -> None:
    matrix: dict[str, dict[str, list[str]]] = {str(i): {} for i in range(20)}
    engine = ReportEngine()
    path = tmp_path / "zones.html"
    result = AnalysisResult(zone_exposure_matrix=matrix)
    engine.generate_html(result, str(path))
    assert 'class="heatmap-table"' in path.read_text()

    result.zone_exposure_matrix["20"] = {"0": [], "1": ["a", "b"]}
    engine.generate_html(result, str(path))
    page = path.read_text()
    assert 'class="heatmap-table"' not in page
    assert "<td>20</td><td>1</td><td>2</td><td>a, b</td>" in page
    assert "<td>20</td><td>0</td>" not in page
    result.zone_exposure_matrix["20"].clear()
    engine.generate_html(result, str(path))
    assert "No services recorded." in path.read_text()


def test_standalone_charts_match_export(tmp_path: Path) -> None:
    result = AnalysisResult(
        device_risk_score=50,
        findings=[
            Finding(
                id=str(i),
                title="Item",
                description="",
                severity=level,
                category=FindingCategory.CIS_BENCHMARK,
            )
            for i, level in enumerate([Severity.HIGH, Severity.LOW])
        ],
    )
    path = tmp_path / "report.html"
    ReportEngine(Severity.HIGH).generate_html(result, str(path))
    html = path.read_text()
    assert "color-scheme: light" in html
    assert 'transform="rotate(90.0 120 115)"' in html
    assert 'data-level="high"' in html and 'data-level="low"' not in html
    assert 'stroke-dasharray="100.0 100"' in html
    assert "CIS Benchmark" in html
    assert "<script src=" not in html and 'rel="stylesheet"' not in html

    ReportEngine(Severity.CRITICAL).generate_html(result, str(path))
    assert "stroke-dasharray" not in path.read_text()


def test_pdf_report_matches_html_sections(tmp_path: Path) -> None:
    sample = Path(__file__).parent / "samples" / "sample_fortigate.conf"
    assessment = assess_backup(
        sample.read_bytes(), Register(), Options(), date(2026, 12, 26), standalone=False
    )
    html_path, pdf_path = tmp_path / "report.html", tmp_path / "report.pdf"
    write_reports(assessment, {"html": html_path, "pdf": pdf_path})
    html = html_path.read_text(encoding="utf-8")
    pdf = pdf_path.read_bytes()
    assert pdf.startswith(b"%PDF")
    if not shutil.which("pdftotext"):
        return
    text = subprocess.check_output(["pdftotext", str(pdf_path), "-"], text=True)
    for heading in (
        "Security overview",
        "Findings by category",
        "Assessment metrics",
        "Attack path analysis",
        "Zone-to-zone exposure matrix",
        "Security zones",
        "CIS Benchmark",
        "Control plane hardening",
        "Identity and platform coverage",
        "Security findings",
        "Management",
    ):
        assert heading in html
        assert heading in text
    titles = [finding.title for finding in assessment.result.findings]
    compact = " ".join(text.split())
    assert titles
    assert all(title in html and " ".join(title.split()) in compact for title in titles)
    assert "Technical Details" in html
    assert "Technical Details" in text
    assert assessment.result.device_hostname in text
    assert f"{assessment.result.device_risk_score:.1f}" in text
