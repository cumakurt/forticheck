"""Print the HTML report to PDF so both exports share the same content."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

BROWSERS = (
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/google-chrome",
)
DETAILS = re.compile(r"<details\b(?![^>]*\bopen\b)", re.IGNORECASE)


def _needs_no_sandbox() -> bool:
    if os.environ.get("FORTICHECK_CHROMIUM_NO_SANDBOX", "").strip() in {"1", "true", "yes"}:
        return True
    if Path("/.dockerenv").exists():
        return True
    return hasattr(os, "geteuid") and os.geteuid() == 0


def browser_path() -> str:
    configured = os.environ.get("FORTICHECK_CHROMIUM", "").strip()
    for candidate in (configured, *BROWSERS):
        if not candidate:
            continue
        found = candidate if Path(candidate).is_file() else shutil.which(candidate)
        if found:
            return found
    raise ValueError("PDF export needs Chromium or Google Chrome.")


def printable_html(source: Path) -> str:
    """Open collapsed report details so the PDF includes the HTML evidence."""
    return DETAILS.sub("<details open", source.read_text(encoding="utf-8"))


def html_to_pdf(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    browser = browser_path()
    with tempfile.TemporaryDirectory() as tmp:
        page = Path(tmp) / "report.html"
        page.write_text(printable_html(source), encoding="utf-8")
        command = [
            browser,
            "--headless=new",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--no-first-run",
            "--no-default-browser-check",
            f"--user-data-dir={tmp}/profile",
            "--no-pdf-header-footer",
            f"--print-to-pdf={destination.resolve()}",
            page.resolve().as_uri(),
        ]
        if _needs_no_sandbox():
            command.insert(1, "--no-sandbox")
        env = os.environ.copy()
        env["HOME"] = tmp
        env["TMPDIR"] = tmp
        try:
            completed = subprocess.run(
                command,
                check=False,
                capture_output=True,
                timeout=180,
                env=env,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ValueError("PDF export needs Chromium or Google Chrome.") from exc
    if completed.returncode or not destination.is_file() or not destination.read_bytes().startswith(b"%PDF"):
        raise ValueError("PDF export needs Chromium or Google Chrome.")
    destination.chmod(0o600)
