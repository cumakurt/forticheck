"""Extended portal workflows: health, security, export, backup and scenarios."""

import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from forticheck.portal.app import create_app
from forticheck.portal.store import account, connect

CONFIG = b"""config firewall policy
edit 12
set name "Testing"
next
end
"""
PASSWORD = "test fixture only"
NEW_PASSWORD = "another fixture pass"


@pytest.fixture
def portal(tmp_path):
    db = tmp_path / "app.sqlite"
    app = create_app(db, scheduler=False)
    with connect(db, write=True) as conn:
        account(conn, "cli", "test-admin", "admin", PASSWORD, True)
    with TestClient(app, base_url="http://localhost", headers={"X-FortiCheck": "1"}) as client:
        assert client.post(
            "/api/login", json={"name": "test-admin", "password": PASSWORD}
        ).is_success
        yield client, db


def upload(client, name="DeviceA", raw=CONFIG):
    return client.post("/api/import", data={"name": name}, files={"backup": ("fw.conf", raw)})


def test_health_and_schema_version(portal):
    client, path = portal
    health = client.get("/api/health")
    assert health.is_success
    assert health.json()["status"] == "ok" and health.json()["database"] is True
    assert health.json()["version"] == "2.0.0"
    with connect(path) as db:
        assert db.execute("SELECT version FROM schema_meta WHERE id=1").fetchone()[0] == 2


def test_password_change_and_session_revocation(portal):
    client, _ = portal
    assert (
        client.post(
            "/api/password", json={"current": "wrong password", "new": NEW_PASSWORD}
        ).status_code
        == 422
    )
    assert client.post("/api/password", json={"current": PASSWORD, "new": NEW_PASSWORD}).is_success
    assert client.get("/api/dashboard").is_success
    assert client.post("/api/logout", json={}).is_success
    assert (
        client.post("/api/login", json={"name": "test-admin", "password": PASSWORD}).status_code
        == 401
    )
    assert client.post(
        "/api/login", json={"name": "test-admin", "password": NEW_PASSWORD}
    ).is_success
    assert client.put(
        "/api/accounts", json={"name": "auditor", "role": "auditor", "password": PASSWORD}
    ).is_success
    with TestClient(
        client.app, base_url="http://localhost", headers={"X-FortiCheck": "1"}
    ) as other:
        assert other.post("/api/login", json={"name": "auditor", "password": PASSWORD}).is_success
        sessions = client.get("/api/dashboard").json()["sessions"]
        assert any(row["account"] == "auditor" for row in sessions)
        revoked = client.delete("/api/accounts/auditor/sessions")
        assert revoked.is_success and revoked.json()["revoked"] >= 1
        assert other.get("/api/dashboard").status_code == 401


def test_totp_enrollment_and_login(portal):
    from forticheck.portal import totp

    client, path = portal
    credentials = {"name": "test-admin", "password": PASSWORD}
    assert client.get("/api/dashboard").json()["user"]["totp"] is False
    setup = client.post("/api/account/totp/setup", json={})
    assert setup.is_success
    secret = setup.json()["secret"]
    assert setup.json()["uri"].startswith("otpauth://totp/")
    assert (
        client.put("/api/account/totp", json={"secret": secret, "code": "badbad"}).status_code
        == 422
    )
    assert client.post("/api/logout", json={}).is_success
    assert client.post("/api/login", json=credentials).is_success
    assert client.get("/api/dashboard").json()["user"]["totp"] is False
    assert client.put(
        "/api/account/totp", json={"secret": secret, "code": totp.code_for(secret)}
    ).is_success
    assert client.get("/api/dashboard").json()["user"]["totp"] is True
    assert client.post("/api/logout", json={}).is_success

    challenge = client.post("/api/login", json=credentials)
    assert challenge.status_code == 401 and challenge.json()["detail"] == "totp_required"
    assert client.get("/api/dashboard").status_code == 401
    with connect(path) as db:
        assert (
            db.execute("SELECT count(*) FROM audit WHERE event='login.failed'").fetchone()[0] == 0
        )
    wrong = client.post("/api/login", json={**credentials, "password": "wrong password"})
    assert wrong.status_code == 401 and wrong.json()["detail"] == "login"
    assert client.post("/api/login", json={**credentials, "code": "badbad"}).status_code == 401
    assert client.get("/api/dashboard").status_code == 401
    with connect(path) as db:
        assert (
            db.execute("SELECT count(*) FROM audit WHERE event='login.failed'").fetchone()[0] == 2
        )
    assert client.post("/api/login", json={**credentials, "code": totp.code_for(secret)}).is_success
    assert (
        client.post(
            "/api/account/totp/disable",
            json={"password": "wrong password", "code": totp.code_for(secret)},
        ).status_code
        == 422
    )
    assert client.post(
        "/api/account/totp/disable",
        json={"password": PASSWORD, "code": totp.code_for(secret)},
    ).is_success
    assert client.post("/api/logout", json={}).is_success
    assert client.post("/api/login", json=credentials).is_success


def test_audit_filters_and_pagination(portal):
    client, _ = portal
    assert upload(client).is_success
    all_rows = client.get("/api/audit", params={"limit": 10}).json()
    assert all_rows["total"] >= 2 and all_rows["rows"]
    filtered = client.get("/api/audit", params={"actor": "test-admin", "q": "import"}).json()
    assert filtered["rows"] and all(row["actor"] == "test-admin" for row in filtered["rows"])
    page = client.get("/api/audit", params={"limit": 1, "offset": 1}).json()
    assert len(page["rows"]) == 1
    assert client.get("/api/audit", params={"limit": 0}).status_code == 422


def test_database_backup_and_restore(portal):
    client, _ = portal
    assert upload(client, "Before").is_success
    snapshot = client.get("/api/backup")
    assert snapshot.is_success and snapshot.content.startswith(b"SQLite format 3")
    assert upload(client, "After").is_success
    assert len(client.get("/api/dashboard").json()["devices"]) == 2
    restored = client.post("/api/restore", files={"file": ("portal.sqlite", snapshot.content)})
    assert restored.is_success, restored.text
    names = [row["name"] for row in client.get("/api/dashboard").json()["devices"]]
    assert names == ["Before"]
    bad = client.post("/api/restore", files={"file": ("bad.sqlite", b"not sqlite")})
    assert bad.status_code == 422


def test_bundle_zip_and_pdf_report(portal):
    client, _ = portal
    imported = upload(client)
    assert imported.is_success
    key = imported.json()["id"]
    bundle = client.get(f"/api/analyses/{key}/bundle")
    assert bundle.is_success and bundle.content[:2] == b"PK"
    with zipfile.ZipFile(io.BytesIO(bundle.content)) as archive:
        names = archive.namelist()
    assert {f"FortiCheck-{key}.html", f"FortiCheck-{key}.json", f"FortiCheck-{key}.xlsx"} <= set(
        names
    )
    report = client.get("/api/reports/pdf", params={"lang": "en", "audience": "technical"})
    assert report.is_success and report.content.startswith(b"%PDF")


def test_pdf_failure_keeps_analysis_available(portal, monkeypatch):
    client, _ = portal
    from forticheck.reporting import html_pdf

    def unavailable() -> str:
        raise ValueError("PDF export needs Chromium or Google Chrome.")

    monkeypatch.setattr(html_pdf, "browser_path", unavailable)
    imported = upload(client)
    assert imported.is_success, imported.text
    row = client.get("/api/analyses").json()["rows"][0]
    assert "html" in row["formats"] and "json" in row["formats"]
    assert "pdf" not in row["formats"]


def test_scheduled_report_delivery_hook(portal, monkeypatch):
    client, path = portal
    assert upload(client).is_success
    created = client.post(
        "/api/schedules",
        json={
            "format": "html",
            "lang": "en",
            "audience": "technical",
            "interval_days": 7,
            "next_run": "2026-01-01",
        },
    )
    assert created.is_success
    from datetime import date

    from forticheck.portal import notify
    from forticheck.portal.reports import run_due

    sent = []
    monkeypatch.setenv("FORTICHECK_WEBHOOK_URL", "http://hooks.invalid/report")
    monkeypatch.setattr(
        notify, "_webhook", lambda payload, url: sent.append((url, payload)) or True
    )
    with connect(path, write=True) as db:
        assert run_due(db, date(2026, 1, 1)) == 1
    assert sent and sent[0][1]["event"] == "report.created"
    assert sent[0][1]["format"] == "html" and sent[0][1]["content_base64"]
    with connect(path) as db:
        events = [row[0] for row in db.execute("SELECT event FROM audit")]
    assert "report.delivered" in events


def test_analysis_reports_vulnerabilities_and_mitre_links(portal):
    client, _ = portal
    from pathlib import Path

    sample = Path(__file__).parent.joinpath("samples/sample_fortigate.conf").read_bytes()
    analyzed = client.post(
        "/api/analyses/analyze",
        data={"name": "firmware-fw"},
        files={"backup": ("fw.conf", sample)},
    )
    assert analyzed.is_success, analyzed.text
    key = analyzed.json()["id"]
    detail = client.get(f"/api/analyses/{key}").json()
    audit = detail["payload"]["vulnerability_audit"]
    assert audit["version"] == "7.2.5"
    assert audit["total"] > 0 and audit["matches"][0]["cve"].startswith("CVE-")
    cve_findings = [
        item
        for item in detail["payload"]["findings"]
        if item["category"] == "firmware_vulnerability"
    ]
    assert len(cve_findings) == audit["total"]
    assert all(item["mitre"] and item["mitre_tactics"] for item in cve_findings)
    summary = client.get("/api/analyses").json()["rows"][0]["summary"]
    assert summary["vulnerabilities"] == audit["total"]
    html = client.get(f"/api/analyses/{key}/files/html").text
    assert "Firmware vulnerabilities" in html
    assert 'href="https://attack.mitre.org/techniques/T1190/" target="_blank"' in html
    assert 'href="https://attack.mitre.org/tactics/TA0001/" target="_blank"' in html
    from io import BytesIO

    from openpyxl import load_workbook

    workbook = load_workbook(BytesIO(client.get(f"/api/analyses/{key}/files/xlsx").content))
    assert "Vulnerabilities" in workbook.sheetnames
    assert workbook["Vulnerabilities"].max_row > 1


def test_what_if_accepts_multiple_policies(portal):
    client, _ = portal
    from pathlib import Path

    sample = Path(__file__).parent.joinpath("samples/sample_fortigate.conf").read_bytes()
    analyzed = client.post(
        "/api/analyses/analyze",
        data={"name": "multi", "retain_backup": "true"},
        files={"backup": ("fw.conf", sample)},
    )
    assert analyzed.is_success, analyzed.text
    key = analyzed.json()["id"]
    rows = client.get(f"/api/analyses/{key}").json()["payload"]["what_if"]
    ids = [row["policy_id"] for row in rows[:2]]
    assert len(ids) == 2
    result = client.post(
        f"/api/analyses/{key}/what-if",
        files=[("policy_id", (None, item)) for item in ids],
    )
    assert result.is_success, result.text
    assert set(result.json()["disabled"]) <= set(ids)
    assert result.json()["disabled"]


def test_retained_evidence_and_profile_exports(portal, monkeypatch):
    from pathlib import Path

    from openpyxl import load_workbook

    client, _ = portal
    monkeypatch.setattr(
        "forticheck.runner.html_to_pdf", lambda src, dst: dst.write_bytes(b"fixture")
    )
    raw = Path("tests/samples/rule_review.conf").read_bytes()
    files = {
        "backup": ("input.conf", raw),
        "baseline": ("base.conf", raw),
        "peers": ("peer.conf", raw),
        "certificates": ("public.pem", b"fixture"),
    }
    saved = client.post(
        "/api/import",
        data={"name": "Branch", "retain_backup": "true", "min_severity": "high"},
        files=files,
    )
    assert saved.is_success, saved.text
    original = f"/api/analyses/{saved.json()['id']}"
    repeat = client.post(original + "/rerun", json={})
    assert repeat.is_success, repeat.text
    current = client.get(f"/api/analyses/{repeat.json()['id']}").json()
    assert current["delta"]["opened_findings"] == current["delta"]["closed_findings"] == []
    m = current["payload"]["management"]
    assert m["baseline"]["status"] == "match" and m["peers"][0]["status"] == "match"
    assert m["certificates"] and current["payload"]["finding_summary"]["minimum_severity"] == "high"
    assert (
        client.get(original + "/files/html?lang=tr&profile=technical").text.find("Karşılaştırma")
        > 0
    )
    assert (
        client.get(original + "/files/html").content
        == client.get(original + "/files/html?lang=tr&profile=archive").content
    )
    assert client.get(original + "/files/html?profile=invalid").status_code == 422
    managed = client.post("/api/analyses/manage", data={"name": "Branch"}, files=files)
    assert managed.is_success, managed.text
    key = managed.json()["id"]
    record = client.get(f"/api/analyses/{key}").json()
    assert {"xlsx", "docx"} <= set(record["formats"])
    book = load_workbook(io.BytesIO(client.get(f"/api/analyses/{key}/files/xlsx?lang=tr").content))
    assert "Politikalar" in book and "Bulgular" not in book
    assert book["Karşılaştırma"]["B5"].value == "Eşleşiyor"
    summary = client.get("/api/dashboard?compact=true").json()
    assert not summary["tasks"] and summary["counts"]["open"] > 0
    page = client.get("/api/tasks?status=open&limit=1").json()
    assert len(page["rows"]) == 1 and page["matched"] == summary["counts"]["open"]
    assert client.get("/api/tasks?limit=501").status_code == 422
