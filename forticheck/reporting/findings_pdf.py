"""Print the same report and threshold as the HTML export."""

from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from forticheck.models.findings import AnalysisResult, Severity
from forticheck.reporting.engine import ReportEngine
from forticheck.reporting.html_pdf import html_to_pdf


def findings_pdf(
    result: AnalysisResult, management: dict[str, Any], path: Path, minimum: Severity | None = None
) -> None:
    with TemporaryDirectory() as folder:
        html = Path(folder) / "report.html"
        ReportEngine(minimum, management).generate_html(result, str(html))
        html_to_pdf(html, path)
