"""Regression checks for scope, atomicity, large policies and report parity."""

import io
from datetime import date
from pathlib import Path

import pytest
from docx import Document
from openpyxl import load_workbook

from forticheck.analysis.logic import PolicyLogicEngine, PolicyRelation, _intervals
from forticheck.analysis.network_audit import NetworkAudit, _network
from forticheck.analysis.scan_delta import compare_scans
from forticheck.analysis.shadow import RedundancyDetector, ShadowDetector
from forticheck.diff import _policy_snapshot
from forticheck.management.controls import Register
from forticheck.management.report import Options
from forticheck.models.canonical import PolicyRule
from forticheck.parsers.fortigate import FortiGateParser
from forticheck.portal import reports, vault
from forticheck.portal.analysis_export import export_analysis
from forticheck.portal.archive import remove
from forticheck.portal.detail import analysis_detail
from forticheck.portal.store import (
    account,
    backup_database,
    connect,
    dashboard,
    ingest,
    initialize,
    restore_database,
    task_page,
)
from forticheck.portal.workspace import archive_assessment
from forticheck.runner import assess_backup

DAY = date(2026, 1, 1)
RAW = Path("tests/samples/rule_review.conf").read_bytes()


def test_reject_bad_restore_and_keep_recovery_copy(tmp_path):
    path = tmp_path / "portal.sqlite"
    initialize(path)
    with connect(path, write=True) as db:
        account(db, "cli", "admin", "admin", "a fixture password", True)
    older = backup_database(path)
    with connect(path, write=True) as db:
        db.execute("UPDATE theme SET title='Live'")
    for change in ("UPDATE schema_meta SET version=777", "ALTER TABLE tasks DROP COLUMN owner"):
        candidate = tmp_path / "candidate.sqlite"
        candidate.write_bytes(older)
        with connect(candidate, write=True) as db:
            db.execute(change)
        with pytest.raises(ValueError):
            restore_database(path, backup_database(candidate))
        with connect(path) as db:
            assert db.execute("SELECT title FROM theme").fetchone()[0] == "Live"
    recovery = tmp_path / "portal.sqlite.previous"
    assert not recovery.exists()
    restore_database(path, older)
    with connect(recovery) as db:
        assert db.execute("SELECT title FROM theme").fetchone()[0] == "Live"
    with connect(path) as db:
        assert db.execute("SELECT title FROM theme").fetchone()[0] == "FortiCheck"


def test_threshold_is_not_a_new_scan_scope():
    old = {"findings": [{"id": "A"}, {"id": "B"}]}
    new = {"findings": [{"id": "B"}], "finding_summary": {"minimum_severity": "critical"}}
    assert compare_scans(old, new) is None
    assert compare_scans(old, new, after_ids=["A", "B"])["closed_findings"] == []
    assert compare_scans(old, dict(new, analysis_scope={"vdom": "branch"}), after_ids=[]) is None


def test_interval_logic_and_semantics():
    assert _intervals(("1-100", "101-65535")) == ((1, 65535),)
    original = PolicyRule(
        id="1",
        sequence=1,
        source_zones=["in"],
        destination_zones=["out"],
        resolved_src_cidrs=["192.0.2.0/24"],
        resolved_dst_cidrs=["0.0.0.0/0"],
        resolved_services=["1-65535"],
        transport_ports={"tcp": ["1-65535"]},
    )
    narrow = original.model_copy(
        update={"id": "2", "sequence": 2, "transport_ports": {"tcp": ["53"]}}
    )
    assert ShadowDetector().detect([narrow, original])
    udp = narrow.model_copy(update={"transport_ports": {"udp": ["53"]}})
    assert PolicyLogicEngine().compare(udp, original) == PolicyRelation.DISJOINT
    assert not ShadowDetector().detect([original, udp])
    for key, value in (
        ("groups", ["staff"]),
        ("users", ["user"]),
        ("schedule", "weekend"),
        ("inspection_mode", "proxy"),
        ("utm_enabled", False),
        ("log_mode", "all"),
    ):
        modified = original.model_copy(update={key: value})
        assert _policy_snapshot(modified) != _policy_snapshot(original)
        assert not RedundancyDetector().detect([original, narrow.model_copy(update={key: value})])


def test_network_reference_keeps_full_identifier():
    parser = FortiGateParser()
    parser.parse_string("config firewall policy\nedit 18\nset srcintf missing_wan\nnext\nend\n")
    refs = NetworkAudit()._references(parser, [])["missing"]["interfaces"]
    assert refs == ["18:missing_wan"]
    assert str(_network("0.0.0.0 0.0.0.0")) == "0.0.0.0/0"


def test_domain_task_lifetime_and_compact_paging(tmp_path):
    path = tmp_path / "a.sqlite"
    initialize(path)
    base = {
        k: 70 for k in ("governance", "documentation", "reviews", "ownership", "approval", "risk")
    }
    base.update(pending=1, vulnerabilities=2, cve_ids=["A", "B"], findings=100)
    actions = [
        {"id": ref, "check": "owner", "owner": "Ada"}
        for ref in [
            "policy/east/test",
            "policy/west/test",
            "finding/west/type/1",
            "finding/east/type/1",
        ]
    ]
    with connect(path, write=True) as db:
        ingest(db, "admin", "A", base, actions, DAY.isoformat())
        ingest(db, "admin", "A", base, [], DAY.isoformat(), domains={"east"}, finding_scope="east")
        ingest(db, "admin", "B", base, [], DAY.isoformat())
        compact = dashboard(db, compact=True)
        assert compact["tasks"] == []
        assert compact["counts"] == {"open": 2, "absent": 2}
        assert compact["aging"] == dashboard(db)["aging"]
        assert compact["security"]["vulnerabilities"] == 4
        assert compact["security"]["unique_cves"] == 2
        assert compact["security"]["findings"] == 200
        assert "cve_ids" not in compact["history"][0]
        result = task_page(
            db,
            device=None,
            status="open",
            masked=False,
            query="west",
            late=False,
            limit=1,
            offset=1,
        )
        assert (result["total"], result["matched"], len(result["rows"])) == (4, 2, 1)


def test_history_rollback_filter_and_inherited_metrics(monkeypatch, tmp_path):
    path = tmp_path / "portal.sqlite"
    initialize(path)
    history = tmp_path / "history.sqlite"
    baseline = tmp_path / "base.conf"
    baseline.write_bytes(RAW)
    options = Options(history=history, device_key="lab", defer_history=True, baseline=baseline)
    assessment = assess_backup(RAW, Register(), options, DAY)
    assert assessment.pending
    monkeypatch.setattr(
        "forticheck.runner.html_to_pdf", lambda src, dst: dst.write_bytes(b"fixture")
    )

    def fail(*args, **kwargs):
        raise OSError("storage unavailable")

    with monkeypatch.context() as patch:
        patch.setattr(vault, "store_backup", fail)
        with pytest.raises(OSError):
            archive_assessment(path, "admin", assessment, "lab", retain=True)
    with connect(path) as db:
        for table in ("reports", "observations", "tasks", "devices", "report_files"):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0
    with connect(history) as db:
        assert db.execute("SELECT count(*) FROM management_runs").fetchone()[0] == 0
    first = archive_assessment(path, "admin", assessment, "lab", retain=True)
    evidence = {}
    assert vault.load_backup(path, first, evidence) == RAW and evidence == {"baseline": [RAW]}
    filtered = assess_backup(RAW, Register(), options, DAY, min_severity="critical")
    second = archive_assessment(path, "admin", filtered, "lab")
    record = analysis_detail(path, second, False)
    assert "_finding_index" not in record["summary"]
    assert record["delta"]["closed_findings"] == []
    assert record["delta"]["current_findings"] == len(assessment.result.findings)
    managed = assess_backup(RAW, Register(), options, DAY, standalone=True)
    archive_assessment(path, "admin", managed, "lab")
    with connect(path, write=True) as db:
        latest = dashboard(db)["devices"][0]["latest"]
        assert latest["security_report_id"] == second
        assert latest["coverage"] == assessment.management["security"]["coverage"]
        assert latest["policy_coverage"] == managed.management["coverage"]
        assert remove(db, second)
        assert dashboard(db)["devices"][0]["latest"]["security_report_id"] == -1


def test_scheduled_report_delivery_after_commit(monkeypatch, tmp_path):
    path = tmp_path / "a.sqlite"
    initialize(path)
    with connect(path, write=True) as db:
        for fmt in ("html", "pdf", "xlsx"):
            db.execute(
                "INSERT INTO schedules(interval_days,next_run,format,lang,audience) VALUES(7,?,?,'tr','executive')",
                (DAY.isoformat(), fmt),
            )
    sent = []

    def render(data, lang, audience, fmt):
        if fmt == "pdf":
            raise ValueError("pdf")
        return fmt.encode()

    def deliver(**kwargs):
        with connect(path) as observer:
            assert (
                observer.execute(
                    "SELECT count(*) FROM artifacts WHERE schedule=?", (kwargs["schedule"],)
                ).fetchone()[0]
                == 1
            )
        sent.append(kwargs["fmt"])
        return "disabled"

    monkeypatch.setattr(reports, "render", render)
    monkeypatch.setattr(reports.notify, "deliver", deliver)
    with connect(path) as db:
        assert reports.run_due(db, DAY) == 2
        assert reports.run_due(db, DAY) == 0
    assert sent == ["html", "xlsx"]


def test_report_profiles_preserve_numbers_and_include_evidence():
    payload = {
        "finding_summary": {
            "total": 40,
            "unfiltered_counts": {"high": 40},
            "minimum_severity": "high",
        },
        "device_risk_score": 71.26,
        "findings": [
            {
                "id": f"F-{n}",
                "severity": "high",
                "risk_score": n,
                "title": "=Title",
                "description": "Text",
                "remediation": "Fix",
            }
            for n in range(12)
        ],
    }

    def generate(fmt, profile="technical"):
        return export_analysis(payload, "Lab", fmt, "tr", profile)

    book = load_workbook(io.BytesIO(generate("xlsx")))
    assert book["Bulgular"].max_row == 16
    assert book["Bulgular"]["D5"].data_type == "s"
    assert book["Kanıtlar"]["D5"].value == "Text"
    summary = {row[0].value: row[1].value for row in book["Özet"].iter_rows(min_row=5)}
    assert (summary["Risk"], summary["Toplam bulgu"], summary["Görünen bulgular"]) == (71.3, 40, 12)
    doc = Document(io.BytesIO(generate("docx")))
    assert len(doc.tables[2].rows) == 13
    short = generate("html", "executive").decode()
    assert "Yönetici özeti" in short and "F-11" in short and "F-0" not in short


def test_domain_switch_does_not_close_unrelated_findings(tmp_path, monkeypatch):
    from tests.test_management import MULTI

    path = tmp_path / "portal.sqlite"
    initialize(path)
    monkeypatch.setattr(
        "forticheck.runner.html_to_pdf", lambda src, dst: dst.write_bytes(b"fixture")
    )
    for domain in ("root", "branch"):
        report = assess_backup(MULTI, Register(), Options(), DAY, vdom=domain, all_vdoms=True)
        assert {r["vdom"] for r in report.result.vdom_summaries} == {"root", "branch"}
        assert all(
            item["vdom"] == domain
            for item in report.management["actions"]
            if item["id"].startswith("finding/")
        )
        key = archive_assessment(path, "admin", report, "edge")
    detail = analysis_detail(path, key, False)
    assert detail["delta"] is None
    assert detail["tasks"] and all(
        task["ref"].startswith("finding/branch/") for task in detail["tasks"]
    )
    with connect(path) as db:
        assert db.execute("SELECT count(*) FROM tasks WHERE status='absent'").fetchone()[0] == 0
    with pytest.raises(ValueError):
        assess_backup(MULTI, Register(), Options(), DAY, vdom="not-configured")
