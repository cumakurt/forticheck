"""Network integrity, NAT, secret hygiene and portal remediation parity."""

from pathlib import Path

from fastapi.testclient import TestClient

from forticheck.portal.app import create_app
from forticheck.portal.store import account, connect
from forticheck.runner import analyze_backup

SAMPLE = Path(__file__).parent / "samples" / "audit.conf"
PASSWORD = "test fixture only"


def test_analyze_backup_reports_network_nat_and_secrets() -> None:
    result = analyze_backup(SAMPLE.read_bytes())
    ids = {finding.id for finding in result.findings}

    assert {
        "NET-INTERFACE-OVERLAP",
        "NET-MGMT-CLEARTEXT",
        "NET-VLAN-DUPLICATE",
        "NET-ZONE-DUPLICATE",
        "NET-ZONE-EMPTY",
        "REF-INTERFACE",
        "REF-ADDRESS",
        "REF-SERVICE",
        "REF-SCHEDULE",
        "REF-ZONE-MEMBER",
        "REF-GROUP-MEMBER",
        "REF-VIP-INTERFACE",
        "ROUTE-GATEWAY-UNREACHABLE",
        "ROUTE-DEVICE-MISSING",
        "VIP-CONFLICT",
        "VIP-WIDE-PORT",
        "VIP-UNREFERENCED",
        "NAT-POOL-MISSING",
        "SECRET-PLAINTEXT",
        "SECRET-PRIVATE-KEY",
        "SNMP-WEAK-COMMUNITY",
        "API-SUPER-ADMIN",
    } <= ids
    assert result.network_audit["overlaps"][0]["kind"] == "duplicate"
    assert result.network_audit["duplicate_zone_members"][0]["interface"] == "internal"
    assert result.network_audit["empty_zones"] == ["EMPTY"]
    assert result.network_audit["score"] < 100
    assert result.nat_audit["score"] < 100
    assert result.secrets_audit["score"] < 100

    serialized = result.model_dump_json()
    for secret in (
        "PlainAdminPass1!",
        "PlainApiKey123",
        "PlainUserPass1!",
        "PlainPskSecret1!",
        "BEGIN PRIVATE KEY",
        '"public"',
    ):
        assert secret not in serialized


def test_portal_exposes_remediation_script_download(tmp_path) -> None:
    db = tmp_path / "app.sqlite"
    app = create_app(db, scheduler=False)
    with connect(db, write=True) as conn:
        account(conn, "cli", "test-admin", "admin", PASSWORD, True)
    with TestClient(app, base_url="http://localhost", headers={"X-FortiCheck": "1"}) as client:
        assert client.post(
            "/api/login", json={"name": "test-admin", "password": PASSWORD}
        ).status_code == 200
        response = client.post(
            "/api/analyses/analyze",
            data={"name": "audit"},
            files={"backup": ("audit.conf", SAMPLE.read_bytes())},
        )
        assert response.status_code == 200, response.text
        key = response.json()["id"]
        detail = client.get(f"/api/analyses/{key}").json()
        assert detail["payload"]["remediation_script"].startswith("# FortiGate remediation script")
        export = client.get(f"/api/analyses/{key}/files/conf")
        assert export.status_code == 200
        assert export.text == detail["payload"]["remediation_script"]
        dashboard = client.get("/api/dashboard").json()
        assert dashboard["security"]["network"] is not None
        assert dashboard["security"]["nat"] is not None
        assert dashboard["security"]["secrets"] is not None
        assert dashboard["security"]["hardening"] is not None
        assert dashboard["security"]["coverage"] is not None
