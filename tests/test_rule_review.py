"""Regression checks for configured policy fields and operational assessments."""

import json
from datetime import date
from pathlib import Path

from click.testing import CliRunner

from forticheck.analysis.lifecycle import review_evidence
from forticheck.cli import main
from forticheck.management.controls import Register
from forticheck.management.inventory import inspect_backup
from forticheck.management.report import Options, build_management
from forticheck.runner import compare_backups

SAMPLE = Path(__file__).parent / "samples/rule_review.conf"
TODAY = date(2026, 12, 26)


def report(text: str) -> dict:
    inventory = inspect_backup(text.encode())
    assert not inventory.errors
    return build_management(inventory, Register(), Options(), TODAY)


def test_rules_cli_and_report(tmp_path: Path):
    cli = CliRunner()
    selected = cli.invoke(main, ["rules", "-c", str(SAMPLE), "--check", "similar", "-f", "json"])
    assert selected.exit_code == 0, selected.output
    (rule,) = json.loads(selected.output)
    assert rule["id"] == "3"
    assert rule["related"] == [{"kind": "similar", "policy": "1", "field": "service"}]
    html = tmp_path / "review.html"
    result = cli.invoke(
        main, ["analyze", "-c", str(SAMPLE), "--no-portal", "-f", "both", "-o", str(html)]
    )
    assert result.exit_code == 0, result.output
    data = json.loads(html.with_suffix(".json").read_text())["management"]
    assert data["rule_audit"]["rules"][2] == rule
    assert data["rule_audit"]["rules"][1]["related"][0]["kind"] == "action-conflict"
    assert data["rule_audit"]["rules"][3]["checks"] == ["all-selectors", "logging-disabled"]
    assert all(s in html.read_text() for s in ("SD-WAN", "Policy deadlines", "action-conflict"))
    assert "action-conflict 1" in result.output


def test_scope_negation_variants_and_privacy():
    base = """
set srcintf lan
set dstintf wan
set srcaddr all
set dstaddr all
set service HTTP HTTPS
set action accept
"""
    records = [
        base,
        base.replace("HTTP HTTPS", "HTTPS HTTP"),
        base + "set nat enable\n",
        base + "set nat enable\n",
        base + "set groups confidential-group\n",
        base + "set status disable\n",
        base + "set schedule Weekend\n",
        base + "set srcaddr-negate enable\nset dstaddr-negate enable\n",
        "set action accept\n",
    ]
    rules = "".join(f"edit {i}\n{fields}next\n" for i, fields in enumerate(records, 1))
    config = f"""config vdom
edit one
config firewall policy
{rules}end
next
edit two
config firewall policy
edit 1
{base}next
end
next
end"""
    data = report(config)
    rows = data["rule_audit"]["rules"]
    assert rows[1]["related"][0]["kind"] == "duplicate"
    assert rows[2]["related"][0]["differences"] == ["nat"]
    assert "duplicate" in rows[3]["checks"]
    assert not rows[4]["related"] and "confidential-group" not in json.dumps(data)
    assert rows[5]["checks"] == ["disabled"]
    assert not rows[6]["related"]
    assert not rows[7]["wildcards"] and not rows[7]["related"]
    assert rows[8]["checks"] == ["partial-selectors"]
    assert rows[-1]["position"] == 1 and not rows[-1]["related"]


def test_lifecycle_dates_and_policy_diff():
    text = SAMPLE.read_text()
    data = report(text)
    assert [row["status"] for row in data["deadlines"]] == ["expired"] * 3 + ["later"]
    replacement = text.replace("2027-02-01 12:00:00", '"2027-01-25 12:00:00"')
    assert report(replacement)["deadlines"][-1]["status"] == "expiring"
    (change,) = compare_backups(text.encode(), replacement.encode()).changed
    assert change.changed_fields == ["policy_expiry_date"]
    bad = report(text.replace("2027-02-01 12:00:00", "invalid"))
    assert bad["deadlines"][0]["status"] == "invalid"
    utc = report(
        text.replace(
            "set policy-expiry-date 2027-02-01 12:00:00", "set policy-expiry-date-utc 1767225600"
        )
    )
    assert utc["deadlines"][-1]["expires"] == "2026-01-01"
    assert utc["deadlines"][-1]["basis"] == "UTC"


def test_health_assignment_and_disabled_members():
    text = SAMPLE.read_text()
    data = report(text)
    assert data["sdwan"][0]["assigned"] == 1
    assert any(a["id"] == "sdwan/root/2" for a in data["actions"])
    all_links = report(text.replace("set members 1", "set members 0"))
    assert all_links["sdwan"][0]["assigned"] == 2
    disabled = text.replace('set interface "wan2"', 'set interface "wan2"\nset status disable')
    group = report(disabled.replace("set members 1", "set members 1 3"))["sdwan"][0]
    assert group["active"] == 1 and group["unresolved"] == [{"member": "3", "check": "Primary"}]
    off = report(text.replace("set status enable", "set status disable"))
    assert not any(a["check"] == "sdwan-unassigned" for a in off["actions"])


def test_review_calendar_boundaries():
    start = date(2023, 8, 31)
    assert not review_evidence(start, TODAY, date(2024, 2, 29))
    assert review_evidence(start, TODAY, date(2024, 3, 1)) == ["review-too-old"]
    assert review_evidence(None, TODAY, TODAY) == ["review-date-missing"]
    assert review_evidence(date(2026, 12, 27), None, TODAY) == [
        "future-review-date",
        "review-unscheduled",
    ]
