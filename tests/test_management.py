"""Offline governance, history and CLI regression checks."""

import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from click.testing import CliRunner
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from forticheck.cli import main
from forticheck.management.controls import Register, certificate_dates, load_register
from forticheck.management.inventory import compare, inspect_backup
from forticheck.management.report import Options, build_management

TODAY = date(2026, 1, 31)
SINGLE = b"""config system global
set hostname test-fw
end
config firewall policy
edit 1
set name "Rule-1"
set comments "internal note"
set service HTTP HTTPS
next
end
"""
MULTI = b"""config global
config system global
set hostname test-fw
end
config system interface
edit port1
set vdom branch
next
end
end
config vdom
edit root
config firewall policy
edit 1
set name "Rule-1"
set comments "documented"
next
end
next
edit branch
config firewall policy
edit 1
set name "<test>"
next
end
next
end
"""
VALID = {"id": 1, "owner": "ops", "approved_by": "team", "review_due": "2026-03-30",
         "reviewed_on": "2026-01-01"}


def test_scoped_inventory_and_register() -> None:
    inventory = inspect_backup(MULTI)
    assert inventory.nested and inventory.hostname == "test-fw"
    register = Register.model_validate(
        {
            "policies": [VALID, dict(VALID, vdom="branch", review_due="2026-01-30")],
            "name_pattern": "Rule-.*",
            "exceptions": [
                {
                    "target": "policy/branch/1/missing-description",
                    "reason": "migration",
                    "approved_by": "lead",
                    "expires": TODAY,
                },
                {
                    "target": "policy/branch/1/review-overdue",
                    "reason": "legacy",
                    "approved_by": "lead",
                    "expires": "2026-01-30",
                },
            ],
        }
    )
    data = build_management(inventory, register, Options(), TODAY)
    assert data["processed"] == 2 and data["compliance"] == 50
    branch, root = data["domains"]
    assert branch["name"] == "branch" and branch["interfaces"] == 1
    assert root["compliance"] == 100 and root["interfaces"] == 0
    assert data["policies"][1]["checks"] == [
        "naming-standard",
        "missing-description",
        "review-overdue",
    ]
    assert [e["status"] for e in data["exceptions"]] == ["active", "expired"]
    assert data["pending"] == 2


def test_comparison_and_ha_scope(tmp_path: Path) -> None:
    base, peer = tmp_path / "base.conf", tmp_path / "peer.conf"
    base.write_bytes(SINGLE.replace(b"HTTP HTTPS", b"HTTPS HTTP"))
    peer.write_bytes(SINGLE.replace(b"Rule-1", b"Rule-2"))
    inv = inspect_backup(SINGLE)
    data = build_management(inv, Register(), Options(baseline=base, ha_peer=(peer,)), TODAY)
    assert data["baseline"]["status"] == "match"
    assert data["peers"][0]["drift"]["changed"] == ["root/firewall%20policy/1"]
    peer.write_bytes(b"config system ha")
    assert (
        build_management(inv, Register(), Options(ha_peer=(peer,)), TODAY)["peers"][0]["status"]
        == "inconclusive"
    )


def test_order_and_insertions() -> None:
    def snapshot(ids):
        body = "".join(f"edit {pid}\nnext\n" for pid in ids)
        return inspect_backup(f"config firewall policy\n{body}end".encode()).snapshot

    delta = compare(snapshot("123"), snapshot("4213"))
    assert len(delta["added"]) == 1
    assert len(delta["reordered"]) == 2
    assert not delta["changed"]


@pytest.mark.parametrize(
    "bad",
    [
        b"edit 2\nset name unfinished",
        b"edit 1\nnext\nend",
        b"edit 2\nset name\nnext\nend",
        b"edit 2\nend",
        b"edit 2\nset comments broken value\nnext\nend",
    ],
)
def test_partial_inventory_never_closes_history(tmp_path: Path, bad: bytes) -> None:
    path = tmp_path / "history.sqlite"
    inv = inspect_backup(SINGLE[:-4] + bad)
    data = build_management(inv, Register(), Options(history=path), TODAY)
    assert data["declared"] == 2 and data["coverage"] == 50
    assert data["backup"]["errors"] and not path.exists()


def test_monthly_state_reopening_and_device_isolation(tmp_path: Path) -> None:
    inventory = inspect_backup(SINGLE)
    settings = Options(history=tmp_path / "db.sqlite")
    start = build_management(inventory, Register(), settings, TODAY)
    assert len(start["history"]["opened"]) == 3
    valid = Register.model_validate({"policies": [VALID]})
    later = inspect_backup(SINGLE.replace(b"Rule-1", b"Rule-2"))
    end = build_management(later, valid, settings, TODAY + timedelta(days=2))
    history = end["history"]
    assert len(history["closed"]) == 3 and history["mean_resolution_days"] == 2
    assert [m["compliance"] for m in history["months"]] == [0, 100]
    assert history["months"][-1]["changes"] == 1
    repeated = build_management(later, valid, settings, TODAY + timedelta(days=2))
    assert not repeated["history"]["closed"]
    assert repeated["history"]["months"][-1]["closed"] == 3
    reopened = build_management(later, Register(), settings, TODAY + timedelta(days=3))
    assert len(reopened["history"]["opened"]) == 3
    settings.device_key = "other-fw"
    assert build_management(inventory, valid, settings, TODAY)["history"]["previous"] is None
    assert b"internal note" not in settings.history.read_bytes()


def test_cert_dates_and_private_material_exclusion(tmp_path: Path) -> None:
    key = ed25519.Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "sample")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime(2026, 1, 1, tzinfo=UTC))
        .not_valid_after(datetime(2026, 2, 1, tzinfo=UTC))
        .sign(key, None)
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    der = tmp_path / "x.der"
    der.write_bytes(cert.public_bytes(serialization.Encoding.DER))
    inv = inspect_backup(
        SINGLE
        + b'config vpn certificate local\nedit c\nset private-key "OMIT-ME"\nset certificate "'
        + pem
        + b'"\nnext\nend'
    )
    data = build_management(inv, Register(), Options(certificate=(der,)), TODAY)
    assert not inv.errors
    assert [row["days"] for row in data["certificates"]] == [1, 1]
    assert data["certificates"][0]["status"] == "renew"
    assert "OMIT-ME" not in json.dumps(data)
    assert certificate_dates("root", "x", pem, date(2026, 2, 2), 30)[0]["status"] == "expired"
    assert certificate_dates("root", "x", b"invalid", TODAY, 30)[0]["status"] == "unreadable"


def test_management_cli_outputs_and_checksum(tmp_path: Path) -> None:
    config, out = tmp_path / "source.conf", tmp_path / "result.html"
    config.write_bytes(MULTI)
    args = [
        "analyze",
        "-c",
        str(config),
        "-o",
        str(out),
        "-f",
        "both",
        "--executive-pdf",
        str(tmp_path / "summary.pdf"),
    ]
    run = CliRunner().invoke(main, args)
    assert run.exit_code == 0, run.output
    page = out.read_text()
    assert "Device risk score" in page
    assert (tmp_path / "summary.pdf").read_bytes().startswith(b"%PDF")
    result = json.loads(out.with_suffix(".json").read_text())
    assert "device_risk_score" in result
    assert result["analysis_scope"]["vdom"] == "root"
    assert result["management"]["coverage"] == 100
    branch = CliRunner().invoke(main, [*args, "--vdom", "branch", "-o", str(tmp_path / "branch.html")])
    assert branch.exit_code == 0, branch.output
    assert "&lt;test&gt;" in (tmp_path / "branch.html").read_text()
    run = CliRunner().invoke(main, ["manage", *args[1:], "--expected-sha256", "0" * 64])
    assert run.exit_code == 1 and "verification" in run.output
    assert "mismatch" in out.read_text()


def test_invalid_register(tmp_path: Path) -> None:
    src = tmp_path / "register.yaml"
    src.write_text("policies: [{id: 1}, {id: '1'}]")
    with pytest.raises(ValueError, match="Duplicate"):
        load_register(src)


def test_analysis_with_zone_file_and_filtered_management(tmp_path: Path) -> None:
    root = Path(__file__).parents[1]
    run = CliRunner().invoke(
        main,
        [
            "analyze",
            "-c",
            str(root / "sample_fortigate_all_findings.conf"),
            "-z",
            str(root / "zones_trust.yaml"),
            "--min-severity",
            "critical",
            "-f",
            "json",
            "-o",
            str(tmp_path / "result.json"),
        ],
    )
    assert run.exit_code == 0, run.output
    result = json.loads((tmp_path / "result.json").read_text())
    assert result["management"]["security"]["findings"] > len(result["findings"])
    assert not any(a["id"].startswith("finding/") for a in result["management"]["actions"])


def test_standalone_drift_chart_and_embedded_mark(tmp_path: Path) -> None:
    src = tmp_path / "input.conf"
    out = tmp_path / "management.html"
    args = ["manage", "-c", str(src), "--history", str(tmp_path / "runs.sqlite"), "-o", str(out)]
    for cfg in [SINGLE, SINGLE.replace(b"Rule-1", b"Rule-2")]:
        src.write_bytes(cfg)
        run = CliRunner().invoke(main, args)
        assert run.exit_code == 0, run.output
    page = out.read_text()
    assert "Inventory change events" in page and "changed · 1" in page
    assert 'href="data:image/svg+xml;base64,' in page
    assert 'src="data:image/svg+xml;base64,' in page
