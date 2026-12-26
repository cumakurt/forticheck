"""Regression tests for configuration change tracking."""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from forticheck.cli import main
from forticheck.diff import diff_devices
from forticheck.models.canonical import VDOM, Device, PolicyRule


def device(*ids: str) -> Device:
    return Device(vdoms=[VDOM(policies=[PolicyRule(id=pid) for pid in ids])])


def test_diff_tracks_relative_order_without_insertion_noise() -> None:
    before = device("2", "1", "3", "4")
    result = diff_devices(before, device("5", "1", "2", "4"))
    assert [item.policy_id for item in result.added] == ["5"]
    assert [item.policy_id for item in result.removed] == ["3"]
    assert [item.policy_id for item in result.changed] == ["2", "1"]
    assert result.changed[0].changed_fields == ["relative_position"]
    assert result.changed[0].before["relative_position"] == 1
    assert result.changed[0].after["relative_position"] == 2


def test_diff_ignores_service_list_order() -> None:
    old = device("1")
    new = device("1")
    old.all_policies[0].services = ["A", "B"]
    new.all_policies[0].services = ["B", "A"]
    assert diff_devices(old, new).total_changes == 0


def test_diff_rejects_ambiguous_ids() -> None:
    with pytest.raises(ValueError, match="Ambiguous policy ID"):
        diff_devices(device("1", "1"), device("1"))


def test_diff_cli_preserves_vdom_identity(tmp_path: Path) -> None:
    before, after, output = [tmp_path / name for name in ("a.conf", "b.conf", "out.json")]
    config = """config global
    config system global
        set hostname sample
    end
end
config vdom
    edit root
        config firewall policy
            edit 1
                set schedule always
            next
        end
    next
    edit branch
        config firewall policy
            edit 1
                set schedule always
            next
        end
    next
end
"""
    before.write_text(config)
    after.write_text(
        config.replace(
            "set schedule always",
            "set schedule workday\nset srcaddr-negate enable\nset ips-sensor example",
            1,
        )
    )
    result = CliRunner().invoke(
        main, ["diff", "-b", str(before), "-a", str(after), "-o", str(output)]
    )
    assert result.exit_code == 0, result.output
    data = json.loads(output.read_text())
    assert data["before_hostname"] == "sample"
    (change,) = data["changed"]
    assert change["vdom"] == "root"
    assert change["policy_id"] == "1"
    assert set(change["changed_fields"]) == {
        "schedule",
        "source_addresses_negate",
        "security_profiles",
    }
    assert change["after"]["security_profiles"]["ips"] == "example"
