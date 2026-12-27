"""HTML and PDF exports for configuration diffs."""

from __future__ import annotations

from html import escape
from pathlib import Path
from tempfile import TemporaryDirectory

from forticheck.diff import ConfigDiffResult, PolicyDiff
from forticheck.reporting.html_pdf import html_to_pdf


def _rows(result: ConfigDiffResult) -> list[tuple[str, PolicyDiff]]:
    rows = []
    for change in ("added", "removed", "changed"):
        for item in getattr(result, change):
            rows.append((change, item))
    return rows


def write_html(result: ConfigDiffResult, path: Path) -> None:
    sections = []
    for change, item in _rows(result):
        fields = item.changed_fields or sorted((item.after or item.before or {}).keys())
        before = item.before or {}
        after = item.after or {}
        cells = "".join(
            f"<tr><td>{escape(field)}</td><td>{escape(str(before.get(field, '—')))}</td>"
            f"<td>{escape(str(after.get(field, '—')))}</td></tr>"
            for field in fields
        )
        sections.append(
            f"<section><h2>{escape(change)} · {escape(item.vdom)} / {escape(item.policy_id)}</h2>"
            f"<table><thead><tr><th>Field</th><th>Before</th><th>After</th></tr></thead>"
            f"<tbody>{cells}</tbody></table></section>"
        )
    html = (
        "<!doctype html><html lang='en'><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'><title>FortiCheck configuration diff</title>"
        "<style>body{font:15px/1.5 system-ui;max-width:1100px;margin:3% auto;color:#1a3049}"
        "h1{color:#235bd9}table{table-layout:fixed;overflow-wrap:anywhere;width:100%;border-collapse:collapse}th,td{padding:8px;border-bottom:1px solid #dce4ef;"
        "text-align:left;vertical-align:top}th{background:#eef3fc}"
        "@page{size:A4;margin:15mm}@media print{body{margin:0;max-width:none}h2{break-after:avoid}tr{break-inside:avoid}}</style>"
        f"<h1>FortiCheck configuration diff</h1>"
        f"<p>{escape(result.before_hostname or '—')} → {escape(result.after_hostname or '—')}</p>"
        f"<p>Added {len(result.added)} · Removed {len(result.removed)} · Changed {len(result.changed)}</p>"
        + ("".join(sections) or "<p>No policy changes.</p>")
        + "</html>"
    )
    path.write_text(html, encoding="utf-8")


def write_pdf(result: ConfigDiffResult, path: Path) -> None:
    with TemporaryDirectory() as tmp:
        html = Path(tmp) / "diff.html"
        write_html(result, html)
        html_to_pdf(html, path)
