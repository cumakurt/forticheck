"""Keep CLI integration tests out of the operator's SQLite database."""

import pytest


@pytest.fixture(autouse=True)
def isolate_portal(monkeypatch, tmp_path):
    monkeypatch.setenv("FORTICHECK_DB", str(tmp_path / "portal.sqlite"))
