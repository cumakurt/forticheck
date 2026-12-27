"""Compatibility entry point for printable management summaries."""

from pathlib import Path
from typing import Any

from forticheck.portal.analysis_export import export_analysis


def executive_pdf(report: dict[str, Any], path: Path) -> None:
    payload = {**report, "standalone": True}
    path.write_bytes(
        export_analysis(payload, report.get("device", ""), "pdf", profile="executive")
    )
