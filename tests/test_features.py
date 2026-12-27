"""Coverage for the analysis and portal features added after the first portal release."""

from datetime import date
from pathlib import Path

from forticheck.analysis.cis import CisAnalyzer
from forticheck.analysis.object_overlap import analyze_object_overlap
from forticheck.analysis.rule_audit import audit_rules
from forticheck.analysis.scan_delta import compare_scans
from forticheck.analysis.zone_activity import classify_zones
from forticheck.diff import diff_devices, policy_device
from forticheck.management.controls import Register
from forticheck.management.inventory import inspect_backup
from forticheck.management.report import Options
from forticheck.normalizer.builder import CanonicalModelBuilder
from forticheck.parsers.fortigate import FortiGateParser
from forticheck.runner import analyze_backup, assess_backup

SAMPLE = Path(__file__).parent / "samples/sample_fortigate.conf"
OVERLAP = b"""
config system global
    set hostname "overlap-fw"
end
config firewall address
    edit "LAN_NET"
        set subnet 10.1.1.0 255.255.255.0
    next
    edit "office"
        set subnet 10.1.1.0 255.255.255.0
    next
end
config firewall policy
    edit 1
        set srcintf "lan"
        set dstintf "wan"
        set srcaddr "LAN_NET"
        set dstaddr "all"
        set service "HTTPS"
        set action accept
        set schedule "always"
    next
    edit 2
        set srcintf "lan"
        set dstintf "wan"
        set srcaddr "office"
        set dstaddr "all"
        set service "HTTPS"
        set action accept
        set schedule "always"
    next
end
"""
NESTED = b"""
config global
    config system global
        set hostname nested
    end
end
config vdom
    edit root
        config firewall policy
            edit 1
                set srcintf lan
                set dstintf wan
                set srcaddr all
                set dstaddr all
                set service ALL
                set action accept
            next
        end
    next
    edit branch
        config firewall policy
            edit 1
                set srcintf lan
                set dstintf wan
                set srcaddr all
                set dstaddr all
                set service HTTPS
                set action accept
            next
        end
    next
end
"""


def test_unused_zones_and_what_if_are_recorded() -> None:
    result = analyze_backup(SAMPLE.read_bytes())
    assert isinstance(result.unused_zones, list)
    assert isinstance(result.active_zones, list)
    assert result.topology.get("nodes")
    assert isinstance(result.what_if, list)
    assert result.ipv6 is not None


def test_object_overlap_detects_shared_subnets() -> None:
    parser = FortiGateParser()
    parser.parse_string(OVERLAP.decode())
    device, resolver = CanonicalModelBuilder().build(parser)
    findings = analyze_object_overlap(device, resolver)
    assert any("LAN_NET" in finding.details.get("objects", []) for finding in findings)
    inventory = inspect_backup(OVERLAP)
    audit = audit_rules(inventory.policies, inventory.rule_fields, inventory.objects)
    assert any("object-overlap" in row["checks"] for row in audit["rules"])


def test_diff_compares_resolved_contents() -> None:
    before = OVERLAP
    after = OVERLAP.replace(b"set subnet 10.1.1.0 255.255.255.0\n    next\n    edit \"office\"", b"set subnet 10.1.1.0 255.255.255.0\n    next\n    edit \"office\"", 1)
    after = OVERLAP.replace(
        b'edit "office"\n        set subnet 10.1.1.0 255.255.255.0',
        b'edit "office"\n        set subnet 10.1.2.0 255.255.255.0',
    )
    parser_before = FortiGateParser()
    parser_before.parse_string(before.decode())
    parser_after = FortiGateParser()
    parser_after.parse_string(after.decode())
    result = diff_devices(policy_device(parser_before), policy_device(parser_after))
    assert result.changed
    assert "resolved_src_cidrs" in result.changed[0].changed_fields


def test_cis_includes_expanded_checks() -> None:
    parser = FortiGateParser()
    parser.parse_string('config system global\n    set hostname "FortiGate"\nend\n')
    findings, score = CisAnalyzer().analyze(parser)
    titles = " ".join(finding.title for finding in findings)
    assert "HTTPS" in titles or "Syslog" in titles or "Password" in titles
    assert 0 <= score <= 100
    assert len(findings) >= 5


def test_all_vdom_summaries() -> None:
    assessment = assess_backup(
        NESTED,
        Register(),
        Options(),
        date(2026, 12, 26),
        vdom="root",
        all_vdoms=True,
    )
    names = {row["vdom"] for row in assessment.result.vdom_summaries}
    assert names == {"root", "branch"}


def test_scan_delta_reports_opened_findings() -> None:
    delta = compare_scans(
        {"device_risk_score": 10, "cis_score": 40, "findings": [{"id": "A"}], "attack_paths": []},
        {"device_risk_score": 20, "cis_score": 50, "findings": [{"id": "A"}, {"id": "B"}], "attack_paths": []},
    )
    assert delta is not None
    assert delta["opened_findings"] == ["B"]
    assert delta["risk_delta"] == 10


def test_classify_zones_marks_unreferenced_inventory() -> None:
    parser = FortiGateParser()
    parser.parse_string(SAMPLE.read_text())
    device, _ = CanonicalModelBuilder().build(parser)
    activity = classify_zones(device)
    assert set(activity["active"]) | set(activity["unused"]) == {zone.name for zone in device.all_zones}
