"""Multi-page findings PDF for a completed security analysis."""

from __future__ import annotations

from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from forticheck.models.findings import AnalysisResult
from forticheck.reporting.summary import FindingSummary


def findings_pdf(result: AnalysisResult, management: dict, path: Path, minimum=None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    styles = getSampleStyleSheet()
    title = ParagraphStyle("TitleInk", parent=styles["Heading1"], textColor=colors.HexColor("#182b4c"))
    heading = ParagraphStyle("HeadInk", parent=styles["Heading2"], textColor=colors.HexColor("#245bd7"))
    body = ParagraphStyle("BodyInk", parent=styles["BodyText"], fontSize=9, leading=12)
    summary = FindingSummary(result.findings, minimum)
    findings = summary.visible

    def table(rows: list[list[str]], widths: list[float]) -> Table:
        grid = Table(rows, colWidths=widths, repeatRows=1)
        grid.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#245bd7")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f4f7fb")),
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#d5deea")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 4),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        return grid

    story = [
        Paragraph("FortiCheck security findings", title),
        Paragraph(
            f"{result.device_hostname} · VDOM {result.analysis_scope.get('vdom', 'root')} · "
            f"{result.analysis_timestamp}",
            body,
        ),
        Spacer(1, 6),
        table(
            [
                ["Metric", "Value"],
                ["Policies", str(result.total_policies)],
                ["Findings", str(len(findings))],
                ["Device risk", f"{result.device_risk_score:.1f}"],
                ["CIS score", f"{result.cis_score:.1f}"],
                ["Coverage", str(management.get("processed", ""))],
            ],
            [80 * mm, 90 * mm],
        ),
        Spacer(1, 10),
        Paragraph("Findings", heading),
    ]
    finding_rows = [["ID", "Severity", "Category", "Title"]]
    for finding in findings[:200]:
        finding_rows.append(
            [
                finding.id,
                finding.severity.value,
                finding.category.value,
                Paragraph(finding.title, body),
            ]
        )
    if len(finding_rows) == 1:
        finding_rows.append(["—", "—", "—", "No findings in this export"])
    story.append(table(finding_rows, [28 * mm, 24 * mm, 38 * mm, 80 * mm]))

    if result.target_analyses:
        story.extend([Spacer(1, 10), Paragraph("Target IP analysis", heading)])
        target_rows = [["Target", "Risk", "Inbound", "Outbound", "Internet"]]
        for item in result.target_analyses:
            target_rows.append(
                [
                    item.get("target", ""),
                    item.get("highest_risk", ""),
                    str(len(item.get("inbound") or [])),
                    str(len(item.get("outbound") or [])),
                    "yes" if item.get("internet_accessible") else "no",
                ]
            )
        story.append(table(target_rows, [40 * mm, 28 * mm, 28 * mm, 28 * mm, 28 * mm]))

    if result.vip_mappings:
        story.extend([Spacer(1, 10), Paragraph("VIP / DNAT mappings", heading)])
        vip_rows = [["Name", "External", "Mapped", "Interface"]]
        for item in result.vip_mappings[:80]:
            vip_rows.append(
                [
                    str(item.get("name", "")),
                    str(item.get("external_ip", "")),
                    str(item.get("mapped_ip", "")),
                    str(item.get("external_interface", "")),
                ]
            )
        story.append(table(vip_rows, [40 * mm, 40 * mm, 40 * mm, 40 * mm]))

    if result.accepted_findings:
        story.extend([Spacer(1, 10), Paragraph("Accepted risks", heading)])
        accepted_rows = [["ID", "Category", "Justification"]]
        for item in result.accepted_findings[:80]:
            accepted_rows.append(
                [
                    str(item.get("id", "")),
                    str(item.get("category", "")),
                    Paragraph(str(item.get("justification", "")), body),
                ]
            )
        story.append(table(accepted_rows, [35 * mm, 40 * mm, 95 * mm]))

    document = SimpleDocTemplate(
        str(path),
        pagesize=A4,
        title="FortiCheck findings",
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
    )
    document.build(story)
    path.chmod(0o600)
