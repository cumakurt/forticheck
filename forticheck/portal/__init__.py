"""Local governance dashboard."""

from pathlib import Path

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256

# Editable installs and all entry points must agree even after a directory change.
_project = Path(__file__).resolve().parents[2]
_home = _project if (_project / "pyproject.toml").is_file() else Path.home()
PORTAL_DB = _home / ".forticheck" / "portal.sqlite"
