"""Exercise installer privilege checks without invoking the host's sudo."""

from pathlib import Path
from subprocess import run

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "install.sh"


def installer_path(tmp_path: Path, *, uid: int = 1000, allow_sudo: bool = True) -> str:
    tools = tmp_path / "tools"
    tools.mkdir()
    identity = tools / "id"
    identity.write_text(f"#!/bin/sh\necho {uid}\n")
    identity.chmod(0o700)
    sudo = tools / "sudo"
    sudo.write_text(
        f'#!/bin/sh\necho "$@" >> "$(dirname "$0")/sudo.log"\nexit {0 if allow_sudo else 1}\n'
    )
    sudo.chmod(0o700)
    return f"{tools}:/bin:/usr/bin"


def test_portable_installer_help(tmp_path: Path) -> None:
    result = run(
        ["/bin/sh", str(SCRIPT), "--help"],
        env={"PATH": installer_path(tmp_path, allow_sudo=False)},
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "--demo" in result.stdout and "--no-system" in result.stdout
    assert not (tmp_path / "tools/sudo.log").exists()


@pytest.mark.parametrize("flags", [[], ["--no-system"], ["--link-only"]])
def test_installer_requires_sudo(tmp_path: Path, flags: list[str]) -> None:
    result = run(
        ["/bin/sh", str(SCRIPT), *flags],
        check=False,
        env={"PATH": installer_path(tmp_path, allow_sudo=False), "FORTICHECK_VENV": str(tmp_path)},
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "sudo yetkisi doğrulanamadı" in result.stderr
    assert (tmp_path / "tools/sudo.log").read_text() == "-v\n"


def test_installer_without_sudo(tmp_path: Path) -> None:
    installer_path(tmp_path)
    (tmp_path / "tools/sudo").unlink()
    result = run(
        ["/bin/sh", str(SCRIPT)],
        check=False,
        env={"PATH": str(tmp_path / "tools")},
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "sudo bulunamadı" in result.stderr and "root" in result.stderr


def test_installer_rejects_non_environment(tmp_path: Path) -> None:
    marker = tmp_path / "unrelated"
    marker.write_text("keep")
    result = run(
        ["/bin/sh", str(SCRIPT), "--no-system"],
        cwd=tmp_path,
        env={"FORTICHECK_VENV": str(tmp_path), "PATH": installer_path(tmp_path, uid=0)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert "Hedef bir sanal ortam değil" in result.stderr
    assert not (tmp_path / "tools/sudo.log").exists()
    assert marker.read_text() == "keep"


def test_link_existing_environment(tmp_path: Path) -> None:
    from venv import EnvBuilder

    venv = tmp_path / "my env"
    EnvBuilder(with_pip=False, symlinks=True).create(venv)
    cli = venv / "bin/forticheck"
    cli.write_text("#!/bin/sh\necho test-cli\n")
    cli.chmod(0o700)
    user_bin = tmp_path / ".local/bin"
    target = user_bin / "forticheck"
    env = {"HOME": str(tmp_path), "PATH": installer_path(tmp_path), "FORTICHECK_VENV": str(venv)}

    def link_only() -> str:
        return run(
            ["/bin/sh", str(SCRIPT), "--link-only"],
            env=env,
            cwd=tmp_path,
            capture_output=True,
            check=True,
            text=True,
        ).stdout

    assert "export PATH=" in link_only()
    assert (tmp_path / "tools/sudo.log").read_text() == "-v\n"
    assert target.is_symlink() and target.resolve() == cli
    env["PATH"] = f"{user_bin}:{env['PATH']}"
    summary = link_only()
    assert "Terminal komutu hazır" in summary
    assert "test-cli" not in summary and len(summary.splitlines()) == 3
    verbose = run(
        ["/bin/sh", str(SCRIPT), "--link-only", "--verbose"],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "test-cli" in verbose.stdout and "forticheck-help.txt" in verbose.stdout
    assert run(["forticheck"], env=env, capture_output=True, check=True).stdout == b"test-cli\n"
    target.unlink()
    target.write_text("keep")
    assert "export PATH=" in link_only()
    assert target.read_text() == "keep"


def test_explicit_help() -> None:
    from click.testing import CliRunner

    from forticheck.cli import main

    result = CliRunner().invoke(main, ["--help"])
    assert result.exit_code == 0
    assert "serve" in result.output and "account" in result.output
