"""Tests for target analysis, accepted risks, and related rule-police features."""

from pathlib import Path

from click.testing import CliRunner

from forticheck.analysis.accepted_risks import load_exceptions, split_accepted
from forticheck.analysis.targets import load_targets
from forticheck.cli import main
from forticheck.models.findings import Finding, FindingCategory, Severity
from forticheck.runner import analyze_backup

ROOT = Path(__file__).parent
SAMPLE = (ROOT / "samples" / "sample_fortigate.conf").read_bytes()


def test_load_targets_skips_comments_and_rejects_invalid(tmp_path: Path) -> None:
    path = tmp_path / "targets.txt"
    path.write_text("# hosts\n10.1.1.10\n10.20.1.0/24\n", encoding="utf-8")
    assert load_targets(path) == ["10.1.1.10", "10.20.1.0/24"]
    try:
        load_targets(text="not-an-ip")
    except ValueError as exc:
        assert "Invalid target" in str(exc)
    else:
        raise AssertionError("invalid target was accepted")


def test_target_analysis_and_only_target_filter() -> None:
    result = analyze_backup(SAMPLE, targets=["10.1.1.10", "10.20.1.50"])
    assert [item["target"] for item in result.target_analyses] == ["10.1.1.10", "10.20.1.50"]
    web = result.target_analyses[0]
    assert any(entry["policy_id"] == "1" for entry in web["inbound"])
    assert web["internet_accessible"] is True
    filtered = analyze_backup(SAMPLE, targets=["10.1.1.10"], only_target=True)
    assert filtered.total_policies < result.total_policies
    assert filtered.analysis_scope["only_target"] is True
    matched_ids = {
        entry["policy_id"]
        for item in filtered.target_analyses
        for entry in item["inbound"] + item["outbound"]
    }
    assert "1" in matched_ids


def test_accepted_risks_remove_matching_findings(tmp_path: Path) -> None:
    path = tmp_path / "exceptions.yaml"
    path.write_text(
        "accepted_risks:\n"
        "  - category_pattern: missing_log\n"
        "    justification: retained\n"
        "    approved_by: auditor\n",
        encoding="utf-8",
    )
    baseline = analyze_backup(SAMPLE)
    filtered = analyze_backup(SAMPLE, exceptions=path)
    assert filtered.accepted_findings
    assert all(item["category"] == "missing_log" for item in filtered.accepted_findings)
    assert not any(finding.category == FindingCategory.MISSING_LOG for finding in filtered.findings)
    remaining, accepted = split_accepted(
        [
            Finding(
                id="NO-LOG-9",
                category=FindingCategory.MISSING_LOG,
                severity=Severity.LOW,
                title="No Logging: Policy 9",
                description="Policy 9 does not log traffic.",
                affected_policies=["9"],
            )
        ],
        load_exceptions(path),
    )
    assert remaining == []
    assert accepted[0]["approved_by"] == "auditor"
    assert baseline.findings


def test_rule_police_outputs_are_present() -> None:
    result = analyze_backup(SAMPLE)
    assert result.internet_services
    assert result.traffic_flows["zone_connectivity"]
    assert result.zone_isolation["matrix"]
    assert result.policy_complexity
    assert result.remediation_script.startswith("# FortiGate remediation script")
    assert any(finding.mitre for finding in result.findings)
    assert any(finding.category == FindingCategory.INSECURE_PROTOCOL for finding in result.findings)
    assert any(finding.category == FindingCategory.ZONE_ISOLATION for finding in result.findings)


def test_cli_targets_exceptions_and_remediation(tmp_path: Path) -> None:
    config = tmp_path / "fw.conf"
    config.write_bytes(SAMPLE)
    targets = tmp_path / "targets.txt"
    targets.write_text("10.1.1.10\n", encoding="utf-8")
    exceptions = tmp_path / "exceptions.yaml"
    exceptions.write_text(
        "accepted_risks:\n  - category_pattern: missing_log\n    justification: lab\n",
        encoding="utf-8",
    )
    output = tmp_path / "report.html"
    run = CliRunner().invoke(
        main,
        [
            "analyze",
            "-c",
            str(config),
            "-o",
            str(output),
            "-f",
            "both",
            "--targets",
            str(targets),
            "--exceptions",
            str(exceptions),
            "--remediation",
            "--no-portal",
        ],
    )
    assert run.exit_code == 0, run.output
    assert output.exists()
    assert (tmp_path / "report.json").exists()
    assert (tmp_path / "report_remediation.conf").exists()
    assert "Target IP Analysis" in run.output


NESTED = b"""config global
config system global
set hostname nested-fw
end
config system interface
edit wan1
set vdom root
set ip 203.0.113.1 255.255.255.0
next
edit branch-wan
set vdom branch
set ip 198.51.100.1 255.255.255.0
next
end
end
config vdom
edit root
config firewall policy
edit 1
set name "Root-1"
set srcintf wan1
set dstintf wan1
set srcaddr all
set dstaddr all
set action accept
set schedule always
set service ALL
next
end
next
edit branch
config firewall policy
edit 7
set name "Branch-7"
set srcintf branch-wan
set dstintf branch-wan
set srcaddr all
set dstaddr all
set action accept
set schedule always
set service ALL
next
end
next
end
"""

IPV6 = b"""config system global
set hostname ipv6-fw
end
config system interface
edit wan1
set ip 203.0.113.1 255.255.255.0
next
edit lan
set ip 10.0.0.1 255.255.255.0
next
end
config firewall address6
edit server6
set ip6 2001:db8:1::10/128
next
end
config firewall policy6
edit 3
set name "Allow-Server6"
set srcintf wan1
set dstintf lan
set srcaddr all
set dstaddr server6
set action accept
set schedule always
set service ALL
set logtraffic disable
next
end
"""


def test_nested_vdom_selection() -> None:
    root = analyze_backup(NESTED)
    assert root.analysis_scope["vdom"] == "root"
    assert root.total_policies == 1
    assert root.device_hostname == "nested-fw"
    branch = analyze_backup(NESTED, vdom="branch")
    assert branch.analysis_scope["vdom"] == "branch"
    assert branch.total_policies == 1
    assert any("Branch-7" in finding.title or "7" in finding.affected_policies for finding in branch.findings)


def test_ipv6_policy_and_target_analysis() -> None:
    result = analyze_backup(IPV6, targets=["2001:db8:1::10"])
    assert result.analysis_scope["ipv6"] is True
    assert result.total_policies == 1
    assert result.target_analyses[0]["target"] == "2001:db8:1::10"
    assert any(entry["policy_id"] == "v6-3" for entry in result.target_analyses[0]["inbound"])


def test_cli_vdom_and_default_exceptions(tmp_path: Path, monkeypatch) -> None:
    config = tmp_path / "nested.conf"
    config.write_bytes(NESTED)
    exceptions = tmp_path / "exceptions.yaml"
    exceptions.write_text(
        "accepted_risks:\n  - category_pattern: missing_log\n    justification: lab\n",
        encoding="utf-8",
    )
    output = tmp_path / "branch.html"
    monkeypatch.chdir(tmp_path)
    run = CliRunner().invoke(
        main,
        [
            "analyze",
            "-c",
            str(config),
            "-o",
            str(output),
            "-f",
            "both",
            "--vdom",
            "branch",
            "--executive-pdf",
            str(tmp_path / "findings.pdf"),
            "--no-portal",
        ],
    )
    assert run.exit_code == 0, run.output
    assert "Loaded accepted risks" in run.output
    payload = __import__("json").loads((tmp_path / "branch.json").read_text())
    html = output.read_text(encoding="utf-8")
    assert payload["analysis_scope"]["vdom"] == "branch"
    assert "Branch-7" in html or "branch" in html.lower()
    pdf = (tmp_path / "findings.pdf").read_bytes()
    assert pdf.startswith(b"%PDF")
