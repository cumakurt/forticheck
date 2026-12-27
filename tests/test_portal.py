"""Local portal workflows. All data, users and schedules live in a temporary SQLite file."""

import hashlib
from datetime import date
from io import BytesIO
from pathlib import Path

import pytest
from click.testing import CliRunner
from docx import Document
from fastapi.testclient import TestClient
from openpyxl import load_workbook
from PIL import Image

from forticheck.cli import main
from forticheck.portal.app import create_app
from forticheck.portal.reports import run_due
from forticheck.portal.store import account, connect, dashboard, ingest

CONFIG = b"""config firewall policy
edit 12
set name "Testing"
set comments "internal-value-not-retained"
next
end
"""
PASSWORD = "test fixture only"
NAME = "Ankara-private"


def signin(client, name):
    res = client.post("/api/login", json={"name": name, "password": PASSWORD})
    assert res.status_code == 200, res.text


@pytest.fixture
def portal(tmp_path):
    db = tmp_path / "app.sqlite"
    app = create_app(db, scheduler=False)
    with connect(db, write=True) as conn:
        account(conn, "cli", "test-admin", "admin", PASSWORD, True)
    with TestClient(app, base_url="http://localhost", headers={"X-FortiCheck": "1"}) as client:
        signin(client, "test-admin")
        yield client, db


def upload(client, name=NAME, raw=CONFIG):
    return client.post("/api/import", data={"name": name}, files={"backup": ("fw.conf", raw)})


def test_ingest_update_reconcile(portal):
    client, path = portal
    assert upload(client).status_code == 200
    data = client.get("/api/dashboard").json()
    device = data["devices"][0]["id"]
    assert data["scores"]["documentation"] == 100
    assert data["security"]["findings"] is not None
    assert any(task["ref"].startswith("finding/") for task in data["tasks"])
    t = data["tasks"][0]
    body = {"owner": "Ops", "status": "progress", "version": t["version"], "due": "2020-01-01"}
    url = f"/api/tasks/{t['id']}"
    assert client.put(url, json=body).is_success
    assert client.put(url, json=body).status_code == 409
    assert upload(client, raw=b"config firewall policy").status_code == 422
    assert upload(client).is_success
    assert client.put(
        f"/api/devices/{device}",
        json={"asset": "id-52", "license_until": "2030-01-01", "support_until": None},
    ).is_success
    data = client.get("/api/dashboard").json()
    assert data["devices"][0]["asset"] == "id-52" and data["devices"][0]["late"] == 1
    assert data["tasks"][0]["owner"] == "Ops"
    assert data["tasks"][0]["status"] == "progress" and len(data["history"]) == 2
    previous = {task["ref"] for task in data["tasks"]}
    assert upload(client, raw=b"config firewall policy\nend").is_success
    cleared = client.get("/api/dashboard").json()
    assert any(task["status"] == "absent" and task["ref"] in previous for task in cleared["tasks"])
    assert upload(client).is_success
    assert upload(client, "second").is_success
    assert len(client.get("/api/dashboard").json()["devices"]) == 2
    restored = client.get(f"/api/dashboard?device={device}").json()["tasks"]
    assert previous <= {task["ref"] for task in restored}
    assert b"internal-value-not-retained" not in path.read_bytes()


def test_roles_and_masking(portal):
    c, _ = portal
    assert c.put("/api/accounts", json={"name": "test-admin", "role": "viewer"}).status_code == 422
    for role in ("viewer", "auditor"):
        assert c.put(
            "/api/accounts", json={"name": role, "role": role, "password": PASSWORD}
        ).is_success
    assert upload(c).is_success
    assert c.post("/api/logout", json={}).is_success
    assert c.get("/api/dashboard").status_code == 401
    signin(c, "viewer")
    data = c.get("/api/dashboard")
    assert NAME not in data.text and "accounts" not in data.json() and "audit" not in data.json()
    assert upload(c).status_code == 403
    assert c.put("/api/accounts", json={"name": "viewer", "role": "admin"}).status_code == 403
    assert NAME not in c.get("/api/reports/html?masked=false&audience=technical").text
    signin(c, "auditor")
    assert upload(c).is_success
    assert c.post("/api/theme", data={"title": "Test", "color": "#112233"}).status_code == 403
    assert NAME in c.get("/api/reports/html?masked=false").text


def test_exports_are_readable_and_branding_is_optional(portal):
    c, _ = portal
    assert upload(c, name="=Test").is_success
    image = BytesIO()
    Image.new("RGB", (50, 25), "blue").save(image, format="PNG")
    res = c.post(
        "/api/theme",
        data={"title": "Company", "color": "#551234"},
        files={"logo": ("a.png", image.getvalue())},
    )
    assert res.is_success
    data = c.get("/api/reports/xlsx?masked=false&lang=en").content
    book = load_workbook(BytesIO(data))
    assert book["Inventory"]["A5"].data_type == "s"
    assert book["Inventory"]["A5"].value == "=Test"
    assert "Company" in book["Inventory"]["A2"].value
    doc = Document(BytesIO(c.get("/api/reports/docx?audience=technical&lang=tr").content))
    assert "Teknik rapor" in doc.paragraphs[0].text
    assert "=Test" not in doc.tables[0].cell(1, 0).text
    assert len(doc.tables[-1].rows) > 4
    assert "Company" not in c.get("/api/reports/html").text


def test_sqlite_schedule_is_idempotent(portal):
    c, path = portal
    assert upload(c).is_success
    r = c.post(
        "/api/schedules",
        json={
            "format": "html",
            "lang": "en",
            "audience": "technical",
            "interval_days": 7,
            "next_run": "2026-01-01",
        },
    )
    assert r.is_success, r.text
    with connect(path, write=True) as db:
        assert run_due(db, date(2026, 1, 1)) == 1
        assert run_due(db, date(2026, 1, 1)) == 0
    data = c.get("/api/dashboard").json()
    assert data["schedules"][0]["next_run"] == "2026-01-08"
    report = c.get("/api/files/" + str(data["files"][0]["id"]))
    assert NAME not in report.text and "Technical report" in report.text
    assert c.post("/api/schedules/1/toggle", json={}).is_success
    with connect(path, write=True) as db:
        assert run_due(db, date(2026, 1, 20)) == 0


def test_admin_can_cancel_schedule(portal):
    c, path = portal
    assert upload(c).is_success
    created = c.post(
        "/api/schedules",
        json={
            "format": "html",
            "lang": "en",
            "audience": "technical",
            "interval_days": 7,
            "next_run": "2026-01-01",
        },
    )
    assert created.is_success, created.text
    key = created.json()["id"]
    with connect(path, write=True) as db:
        assert run_due(db, date(2026, 1, 1)) == 1
    data = c.get("/api/dashboard").json()
    assert data["schedules"][0]["id"] == key
    assert data["files"]
    assert c.delete("/api/schedules/" + str(key)).is_success
    data = c.get("/api/dashboard").json()
    assert data["schedules"] == []
    assert data["files"] == []
    with connect(path, write=True) as db:
        assert run_due(db, date(2026, 1, 8)) == 0
        events = [row["event"] for row in db.execute("SELECT event FROM audit")]
    assert "schedule.cancelled" in events
    assert c.delete("/api/schedules/" + str(key)).status_code == 404
    assert c.put(
        "/api/accounts", json={"name": "auditor", "role": "auditor", "password": PASSWORD}
    ).is_success
    signin(c, "auditor")
    assert c.delete("/api/schedules/99").status_code == 403


def test_dashboard_uses_one_observation_per_month_per_device(portal):
    _, path = portal
    with connect(path, write=True) as db:
        for month, name, score in [(2, "a", 80), (1, "a", 0), (1, "a", 50), (1, "b", 100)]:
            values = dict.fromkeys(
                ["documentation", "ownership", "approval", "reviews", "governance"], score
            )
            ingest(
                db, "admin", name, dict(values, pending=0), [], f"2026-0{month}-02T00:00:00+00:00"
            )
        data = dashboard(db)
    assert data["devices"][0]["previous"]["governance"] == 50
    assert [m["governance"] for m in data["trend"]] == [75, 80]


def test_history_limits_keep_inactive_device_comparison(portal):
    _, path = portal
    fields = ["documentation", "ownership", "approval", "reviews", "governance"]
    with connect(path, write=True) as db:
        for stamp, score in [("2024-01", 35), ("2024-02", 55)]:
            ingest(
                db,
                "admin",
                "inactive",
                dict.fromkeys(fields, score) | {"pending": 0},
                [],
                f"{stamp}-01T12:00:00+00:00",
            )
        for month in range(1, 14):
            stamp = f"{2025 + month // 13}-{(month - 1) % 12 + 1:02d}"
            for score in range(5):
                ingest(
                    db,
                    "admin",
                    "active",
                    dict.fromkeys(fields, score) | {"pending": 0},
                    [],
                    f"{stamp}-01T12:00:00+00:00",
                )
        data = dashboard(db)
        inactive = data["devices"][0]
        filtered = dashboard(db, inactive["id"])
    assert len(data["history"]) == 48
    assert len(data["trend"]) == 12
    assert data["trend"][0]["month"] == "2025-02"
    assert data["trend"][-1]["month"] == "2026-01"
    assert all(m["governance"] == 4 for m in data["trend"])
    assert inactive["latest"]["governance"] == 55
    assert inactive["previous"]["governance"] == 35
    assert [m["governance"] for m in filtered["trend"]] == [35, 55]


def test_cli_password_retries_before_confirmation(tmp_path):
    path = tmp_path / "test.sqlite"
    args = ["account", "--db", str(path)]
    runner = CliRunner()
    result = runner.invoke(main, args, input=f"short\n{'x' * 257}\n{PASSWORD}\n{PASSWORD}\n")
    assert result.exit_code == 0, result.output
    assert result.output.count("Parolayı tekrar girin") == 1
    assert "en az 12" in result.output and "en fazla 256" in result.output
    assert PASSWORD not in result.output and "short" not in result.output
    with connect(path) as db:
        assert db.execute("SELECT role FROM accounts WHERE name='admin'").fetchone()[0] == "admin"


def test_first_run_noninteractive_requires_account(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "forticheck.portal.launcher.PORTAL_DB", tmp_path / ".forticheck/portal.sqlite"
    )
    result = CliRunner().invoke(
        main, ["serve"], env={"FORTICHECK_DB": str(tmp_path / ".forticheck/portal.sqlite")}
    )
    assert result.exit_code == 1
    assert "forticheck account --name admin" in result.output
    assert "--db" not in result.output
    with connect(tmp_path / ".forticheck/portal.sqlite") as db:
        assert db.execute("SELECT count(*) FROM accounts").fetchone()[0] == 0


def test_bare_command_creates_admin_once(tmp_path, monkeypatch):
    from forticheck.portal import launcher

    db = tmp_path / "portal.sqlite"
    launched = []
    monkeypatch.setattr(launcher, "terminal_output", lambda: True)
    monkeypatch.setattr(
        launcher.PortalServer, "run", lambda self: launched.append(self.config.port)
    )
    env = {"FORTICHECK_DB": str(db)}
    runner = CliRunner()
    first = runner.invoke(main, [], env=env)
    assert first.exit_code == 0, first.exception
    password = first.output.split("Password: ")[1].splitlines()[0]
    assert len(password) >= 12
    assert f"Username: admin\nPassword: {password}" in first.output
    with TestClient(create_app(db, scheduler=False), base_url="http://localhost") as client:
        response = client.post(
            "/api/login",
            headers={"X-FortiCheck": "1"},
            json={"name": "admin", "password": password},
        )
        assert response.json()["role"] == "admin"
        assert client.get("/api/dashboard").json()["user"]["totp"] is False
    second = runner.invoke(main, [], env=env)
    assert second.exit_code == 0
    assert launched == [8787, 8787]
    assert f"Username: admin\nPassword: {password}" in second.output
    assert password.encode() not in db.read_bytes()
    secret = db.with_name(db.name + ".admin")
    assert secret.is_file() and secret.stat().st_mode & 0o777 == 0o600


def test_serve_prints_admin_password(tmp_path, monkeypatch):
    from forticheck.portal import launcher

    db = tmp_path / "portal.sqlite"
    started = []
    monkeypatch.setattr(launcher, "terminal_output", lambda: True)
    monkeypatch.setattr(
        "forticheck.portal.launcher.uvicorn.run",
        lambda *args, **kwargs: started.append(kwargs.get("port")),
    )
    env = {"FORTICHECK_DB": str(db)}
    runner = CliRunner()
    created = runner.invoke(
        main, ["account", "--db", str(db), "--name", "admin", "--password", PASSWORD]
    )
    assert created.exit_code == 0, created.output
    served = runner.invoke(main, ["serve", "--db", str(db)], env=env)
    assert served.exit_code == 0, served.output
    assert started == [8787]
    assert f"Username: admin\nPassword: {PASSWORD}" in served.output
    with TestClient(create_app(db, scheduler=False), base_url="http://localhost") as client:
        response = client.post(
            "/api/login",
            headers={"X-FortiCheck": "1"},
            json={"name": "admin", "password": PASSWORD},
        )
        assert response.json()["role"] == "admin"
        assert client.get("/api/dashboard").json()["user"]["totp"] is False


def test_serve_prints_password_after_unknown_hash(tmp_path, monkeypatch):
    from forticheck.portal.store import account, connect, initialize

    db = tmp_path / "portal.sqlite"
    initialize(db)
    with connect(db, write=True) as conn:
        account(conn, "cli", "admin", "admin", PASSWORD, True)
    monkeypatch.setattr(
        "forticheck.portal.launcher.uvicorn.run",
        lambda *args, **kwargs: None,
    )
    served = CliRunner().invoke(main, ["serve", "--db", str(db)])
    assert served.exit_code == 0, served.output
    password = served.output.split("Password: ")[1].splitlines()[0]
    assert password != PASSWORD and len(password) >= 12
    with TestClient(create_app(db, scheduler=False), base_url="http://localhost") as client:
        response = client.post(
            "/api/login",
            headers={"X-FortiCheck": "1"},
            json={"name": "admin", "password": password},
        )
        assert response.json()["role"] == "admin"


NESTED = b"""config global
config system global
set hostname nested-fw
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
set name "Branch-1"
next
end
next
end
"""
ROOT = Path(__file__).parents[1]


def analyses(client, **params):
    return client.get("/api/analyses", params=params)


def test_import_archives_security_analysis(portal):
    client, path = portal
    assert upload(client).is_success
    listing = analyses(client).json()
    assert listing["total"] == 1
    row = listing["rows"][0]
    assert row["kind"] == "analyze" and row["origin"] == "web"
    assert set(row["formats"]) == {"html", "json", "pdf", "xlsx", "docx"}
    assert row["summary"]["findings"] > 0
    html = client.get(f"/api/analyses/{row['id']}/files/html")
    pdf = client.get(f"/api/analyses/{row['id']}/files/pdf")
    assert html.is_success and b"FortiCheck" in html.content
    assert pdf.is_success and pdf.content.startswith(b"%PDF")
    assert b"internal-value-not-retained" not in path.read_bytes()


def test_analyses_manage_diff_and_roles(portal):
    client, _ = portal
    manage = client.post(
        "/api/analyses/manage",
        data={"name": "edge"},
        files={"backup": ("fw.conf", CONFIG)},
    )
    assert manage.is_success, manage.text
    diff = client.post(
        "/api/analyses/diff",
        files={"before": ("old.conf", CONFIG), "after": ("new.conf", CONFIG)},
    )
    assert diff.is_success, diff.text
    rows = {row["kind"]: row for row in analyses(client).json()["rows"]}
    assert rows["manage"]["summary"]["policies"] == 1
    assert rows["diff"]["summary"] == {"added": 0, "removed": 0, "changed": 0}
    assert client.put(
        "/api/accounts", json={"name": "viewer", "role": "viewer", "password": PASSWORD}
    ).is_success
    assert client.post("/api/logout", json={}).is_success
    signin(client, "viewer")
    masked = analyses(client).json()["rows"][0]
    assert masked["device"].startswith("R-") and masked["formats"] == []
    assert client.get(f"/api/analyses/{masked['id']}/files/json").status_code == 403
    assert (
        client.post("/api/analyses/analyze", files={"backup": ("fw.conf", CONFIG)}).status_code
        == 403
    )
    assert client.post("/api/logout", json={}).is_success
    signin(client, "test-admin")
    assert client.put(
        "/api/accounts", json={"name": "auditor", "role": "auditor", "password": PASSWORD}
    ).is_success
    assert client.post("/api/logout", json={}).is_success
    signin(client, "auditor")
    listed = next(row for row in analyses(client).json()["rows"] if row["kind"] == "manage")
    assert listed["device"] == "edge" and "json" in listed["formats"]
    downloaded = client.get(f"/api/analyses/{listed['id']}/files/json")
    assert downloaded.is_success and downloaded.content
    assert (
        client.post(f"/api/analyses/{listed['id']}/archive", params={"archived": True}).status_code
        == 403
    )
    assert client.delete(f"/api/analyses/{listed['id']}").is_success
    assert client.get(f"/api/analyses/{listed['id']}").status_code == 404
    devices = client.get("/api/dashboard").json()["devices"]
    assert [device["name"] for device in devices] == ["edge"]
    assert all(row["kind"] == "diff" for row in analyses(client).json()["rows"])
    assert client.delete(f"/api/devices/{devices[0]['id']}").is_success
    assert client.get("/api/dashboard").json()["devices"] == []


def test_delete_analysis_keeps_device_and_other_reports(portal):
    client, _ = portal
    first = upload(client).json()
    second = upload(client).json()
    assert client.delete(f"/api/analyses/{second['id']}").is_success
    data = client.get("/api/dashboard").json()
    assert [device["id"] for device in data["devices"]] == [first["device"]]
    remaining = client.get("/api/analyses").json()["rows"]
    assert [row["id"] for row in remaining] == [first["id"]]


def test_viewer_detail_redacts_scope_inputs_and_reference_names(portal):
    client, _ = portal
    register = b"""policies:
- id: 12
  owner: PrivateTeam
  approved_by: PrivateApprover
"""
    exceptions = b"""accepted_risks:
- category_pattern: disabled_rule
  justification: PrivateReason
  approved_by: PrivateApprover
"""
    imported = client.post(
        "/api/import",
        data={"name": NAME},
        files={
            "backup": ("fw.conf", CONFIG),
            "metadata_file": ("gov.yml", register),
            "exceptions": ("risks.yml", exceptions),
            "baseline": ("Ankara-private-baseline.conf", CONFIG),
        },
    )
    assert imported.is_success, imported.text
    key = imported.json()["id"]
    assert client.put(
        "/api/accounts", json={"name": "viewer", "role": "viewer", "password": PASSWORD}
    ).is_success
    assert client.post("/api/logout", json={}).is_success
    signin(client, "viewer")
    detail = client.get(f"/api/analyses/{key}")
    assert detail.is_success
    assert "Private" not in detail.text and NAME not in detail.text
    assert "Private" not in client.get("/api/analyses").text
    listing = client.get("/api/analyses", params={"q": f"R-{key}"}).json()
    assert [row["id"] for row in listing["rows"]] == [key]


def test_analyze_options_nested_and_checksum(portal, tmp_path):
    client, path = portal
    rules = tmp_path / "rules.yaml"
    rules.write_text(
        "rules:\n  - id: R1\n    type: forbid_service\n    zones: [lan, wan]\n"
        "    service: RDP\n    severity: high\n"
    )
    analyze = client.post(
        "/api/analyses/analyze",
        data={"name": "core", "min_severity": "high"},
        files={
            "backup": ("fw.conf", CONFIG),
            "zones_trust": ("zones.yaml", (ROOT / "zones_trust.yaml").read_bytes()),
            "rules": ("rules.yaml", rules.read_bytes()),
        },
    )
    assert analyze.is_success, analyze.text
    row = analyses(client, kind="analyze").json()["rows"][0]
    assert row["summary"]["minimum"] == "high"
    nested = client.post(
        "/api/analyses/analyze",
        data={"name": "nested"},
        files={"backup": ("nested.conf", NESTED)},
    )
    assert nested.is_success, nested.text
    kinds = {row["device"]: row["kind"] for row in analyses(client).json()["rows"]}
    assert kinds["nested"] == "analyze"
    digest = hashlib.sha256(CONFIG).hexdigest()
    mismatch = client.post(
        "/api/analyses/analyze",
        data={"checksum": "0" * 64},
        files={"backup": ("fw.conf", CONFIG)},
    )
    assert mismatch.status_code == 422 and mismatch.json()["detail"] == "checksum"
    assert analyses(client).json()["total"] == 2
    matched = client.post(
        "/api/import",
        data={"name": NAME, "checksum": digest},
        files={"backup": ("fw.conf", CONFIG)},
    )
    assert matched.is_success, matched.text
    before = analyses(client).json()["total"]
    devices = len(client.get("/api/dashboard").json()["devices"])
    bad = client.post(
        "/api/import",
        data={"name": "bad", "checksum": "0" * 64},
        files={"backup": ("fw.conf", CONFIG)},
    )
    assert bad.status_code == 422
    assert analyses(client).json()["total"] == before
    assert len(client.get("/api/dashboard").json()["devices"]) == devices
    assert path.exists()


def test_analyze_targets_and_rule_inventory(portal):
    client, _path = portal
    sample = (ROOT / "tests" / "samples" / "sample_fortigate.conf").read_bytes()
    targeted = client.post(
        "/api/analyses/analyze",
        data={"name": "targets", "targets_text": "10.1.1.10\n", "only_target": "true"},
        files={"backup": ("fw.conf", sample)},
    )
    assert targeted.is_success, targeted.text
    detail = client.get(f"/api/analyses/{targeted.json()['id']}").json()
    payload = detail["payload"]
    assert payload["target_analyses"][0]["target"] == "10.1.1.10"
    assert payload["analysis_scope"]["only_target"] is True
    assert payload["internet_services"]
    assert payload["remediation_script"]
    nested = client.post(
        "/api/analyses/analyze",
        data={"name": "branch", "vdom": "branch"},
        files={"backup": ("nested.conf", NESTED)},
    )
    assert nested.is_success, nested.text
    scoped = client.get(f"/api/analyses/{nested.json()['id']}").json()["payload"]
    assert scoped["analysis_scope"]["vdom"] == "branch"


def test_cli_archive_appears_in_portal(portal, tmp_path):
    client, path = portal
    config = tmp_path / "fw.conf"
    report = tmp_path / "report.html"
    config.write_bytes(CONFIG)
    run = CliRunner().invoke(
        main,
        ["analyze", "-c", str(config), "-o", str(report), "--db", str(path)],
    )
    assert run.exit_code == 0, run.output
    rows = analyses(client, kind="analyze").json()["rows"]
    assert rows and rows[0]["origin"] == "cli"
    assert "html" in rows[0]["formats"]


def test_analysis_detail_compliance_and_diff_exports(portal, tmp_path):
    client, path = portal
    analyzed = client.post(
        "/api/analyses/analyze",
        data={"name": NAME},
        files={"backup": ("fw.conf", CONFIG)},
    )
    assert analyzed.is_success, analyzed.text
    key = analyzed.json()["id"]
    detail = client.get(f"/api/analyses/{key}").json()
    assert detail["kind"] == "analyze"
    assert detail["payload"]["findings"]
    assert "action_items" not in detail["payload"]
    dashboard = client.get("/api/dashboard").json()
    assert dashboard["devices"][0]["name"] == NAME
    overview = client.get("/api/compliance").json()
    assert {row["key"] for row in overview["controls"]} == {
        "documentation",
        "governance",
        "approval",
        "reviews",
    }
    evidence = client.get("/api/compliance/approval").json()
    assert evidence["devices"][0]["policies"]
    assert evidence["devices"][0]["analysis"] == key
    before = client.get("/api/dashboard").json()
    finding_tasks = [
        task["id"]
        for task in before["tasks"]
        if task["ref"].startswith("finding/") and task["status"] in {"open", "progress"}
    ]
    managed = client.post(
        "/api/analyses/manage",
        data={"name": NAME},
        files={"backup": ("fw.conf", CONFIG)},
    )
    assert managed.is_success, managed.text
    after = client.get("/api/dashboard").json()
    assert after["security"]["findings"] == before["security"]["findings"]
    assert after["devices"][0]["latest"]["risk"] == before["devices"][0]["latest"]["risk"]
    still_open = {
        task["id"]
        for task in after["tasks"]
        if task["ref"].startswith("finding/") and task["status"] in {"open", "progress"}
    }
    assert finding_tasks and set(finding_tasks) <= still_open
    diff = client.post(
        "/api/analyses/diff",
        files={"before": ("old.conf", CONFIG), "after": ("new.conf", CONFIG)},
    )
    assert diff.is_success, diff.text
    diff_id = diff.json()["id"]
    listed = next(
        row for row in analyses(client, kind="diff").json()["rows"] if row["id"] == diff_id
    )
    assert set(listed["formats"]) == {"html", "json", "pdf"}
    html = tmp_path / "report.html"
    json_path = tmp_path / "report.json"
    html.write_bytes(client.get(f"/api/analyses/{key}/files/html").content)
    json_path.write_bytes(client.get(f"/api/analyses/{key}/files/json").content)
    imported = client.post(
        "/api/analyses/import",
        files=[
            ("files", ("copy.html", html.read_bytes())),
            ("files", ("copy.json", json_path.read_bytes())),
        ],
    )
    assert imported.is_success, imported.text
    assert imported.json()["reports"]
    assert client.put(
        "/api/accounts", json={"name": "viewer", "role": "viewer", "password": PASSWORD}
    ).is_success
    assert client.post("/api/logout", json={}).is_success
    signin(client, "viewer")
    masked = client.get(f"/api/analyses/{key}").json()
    assert masked["device"].startswith("R-")
    assert masked["payload"]["device_hostname"].startswith("R-")
    assert client.get(f"/api/analyses/{key}/files/json").status_code == 403
    assert path.exists()


def test_exact_device_archive_and_report_link(portal):
    client, _ = portal
    first = upload(client, "Branch").json()
    second = upload(client, "Branch 2").json()
    latest = upload(client, "Branch", CONFIG.replace(b"12", b"23")).json()
    assert first["device"] == latest["device"] != second["device"]
    all_rows = client.get("/api/analyses").json()
    assert all_rows["total"] == 3
    scope = f"?device={first['device']}"
    rows = client.get("/api/analyses" + scope).json()["rows"]
    assert [row["id"] for row in rows] == [latest["id"], first["id"]]
    assert client.get(f"/api/analyses/{first['id']}").json()["device_id"] == first["device"]
    endpoint = "/api/compliance/governance" + scope
    (current,) = client.get(endpoint).json()["devices"]
    assert current["analysis"] == latest["id"] and current["policies"][0]["id"] == "23"
    assert client.post(f"/api/analyses/{latest['id']}/archive?archived=true").is_success
    (current,) = client.get(endpoint).json()["devices"]
    assert current["analysis"] is None and current["policies"] == []
    assert client.get("/api/analyses" + scope + "&archived=true").json()["total"] == 1
    assert client.get("/api/analyses" + scope).json()["rows"][0]["id"] == first["id"]


def test_evidence_consistent_for_viewer_and_auditor(portal):
    client, _ = portal
    register = b"""policies:
- id: 12
  owner: PrivateTeam
  approved_by: PrivateApprover
  reviewed_on: 2000-01-01
  review_due: 2099-12-31
"""
    imported = client.post(
        "/api/import",
        data={"name": NAME},
        files={"backup": ("fw.conf", CONFIG), "metadata_file": ("gov.yml", register)},
    )
    assert imported.is_success, imported.text
    for role in ("viewer", "auditor"):
        signin(client, "test-admin")
        assert client.put(
            "/api/accounts", json={"name": role, "role": role, "password": PASSWORD}
        ).is_success
        signin(client, role)
        for control in ("ownership", "approval", "documentation", "governance", "reviews"):
            response = client.get("/api/compliance/" + control)
            if role == "viewer":
                assert "Private" not in response.text and NAME not in response.text
            body = response.json()
            (item,) = body["devices"]
            assert item["score"] == body["score"] == (0 if control == "reviews" else 100)
            assert item["policies"][0]["passed"] == (control != "reviews")
            if control == "reviews":
                assert item["policies"][0]["checks"] == ["review-too-old"]
                assert item["tasks"][0]["kind"] == "review-too-old"


def test_portal_feature_exports_rules_and_retention(portal):
    client, path = portal
    sample = (ROOT / "tests" / "samples" / "sample_fortigate.conf").read_bytes()
    first = client.post(
        "/api/analyses/analyze",
        data={"name": "feature-fw", "retain_backup": "true"},
        files={"backup": ("fw.conf", sample)},
    )
    assert first.is_success, first.text
    key = first.json()["id"]
    detail = client.get(f"/api/analyses/{key}").json()
    assert "xlsx" in detail["formats"] and "docx" in detail["formats"]
    assert detail["payload"]["topology"]["nodes"]
    assert detail["backup"]["digest"]
    xlsx = client.get(f"/api/analyses/{key}/files/xlsx")
    docx = client.get(f"/api/analyses/{key}/files/docx")
    assert xlsx.is_success and xlsx.content[:2] == b"PK"
    assert docx.is_success and docx.content[:2] == b"PK"
    rules = client.post("/api/analyses/rules", files={"backup": ("fw.conf", sample)})
    assert rules.is_success and rules.json()["rules"]
    second = client.post(
        "/api/analyses/analyze",
        data={"name": "feature-fw"},
        files={"backup": ("fw.conf", sample)},
    )
    assert second.is_success
    delta = client.get(f"/api/analyses/{second.json()['id']}").json()["delta"]
    assert delta is not None
    rerun = client.post(f"/api/analyses/{key}/rerun")
    assert rerun.is_success, rerun.text
    imported = client.post(
        "/api/import",
        data={"name": "feature-fw", "vdom": "root", "targets_text": "10.1.1.10"},
        files={"backup": ("fw.conf", sample)},
    )
    assert imported.is_success, imported.text
    assert path.with_suffix(path.suffix + ".key").exists()


def test_reset_all_data_keeps_signed_in_admin(portal):
    client, _ = portal
    assert upload(client).is_success
    assert client.post(
        "/api/analyses/diff",
        files={"before": ("old.conf", CONFIG), "after": ("new.conf", CONFIG)},
    ).is_success
    assert client.put(
        "/api/accounts", json={"name": "auditor", "role": "auditor", "password": PASSWORD}
    ).is_success
    assert client.post("/api/reset", json={"confirm": "wrong"}).status_code == 422
    assert client.post("/api/reset", json={"confirm": "RESET_ALL_DATA"}).is_success
    data = client.get("/api/dashboard").json()
    assert data["devices"] == []
    assert data["tasks"] == []
    assert data["history"] == []
    assert data["audit"][0]["event"] == "data.reset"
    assert client.get("/api/analyses").json()["rows"] == []
    assert [row["name"] for row in data["accounts"]] == ["test-admin"]
    assert client.get("/api/dashboard").status_code == 200
    with connect(_) as db:
        assert db.execute("SELECT count(*) FROM sessions").fetchone()[0] == 1
        assert db.execute("SELECT count(*) FROM backups").fetchone()[0] == 0
