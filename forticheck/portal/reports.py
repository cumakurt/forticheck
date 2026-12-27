"""One projection per audience. Generate every format from the same redacted data."""

from __future__ import annotations

import base64
import io
import logging
import sqlite3
from datetime import date, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from docx import Document
from docx.oxml import OxmlElement
from docx.shared import Inches, Pt, RGBColor
from jinja2 import Environment, FileSystemLoader, select_autoescape
from openpyxl import Workbook
from openpyxl.chart import BarChart, Reference
from openpyxl.drawing.image import Image
from openpyxl.formatting.rule import ColorScale, FormatObject, Rule
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from forticheck.portal import notify
from forticheck.portal.store import audit, dashboard, now

MIME = {
    "html": "text/html",
    "pdf": "application/pdf",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
}
CONTROLS = [
    ("ISO 27001:2022 A.8.9", "documentation"),
    ("NIST CSF 2.0 PR.PS-01", "governance"),
    ("PCI DSS 4.0.1 1.2.2", "approval"),
    ("PCI DSS 4.0.1 1.2.7", "reviews"),
]
TR = {
    "documentation": "Açıklama",
    "governance": "Yönetişim",
    "approval": "Onay",
    "reviews": "Gözden geçirme",
    "ownership": "Sahiplik",
    "open": "Açık",
    "progress": "Devam ediyor",
    "closed": "Kapalı",
    "absent": "Gözlenmedi",
    "missing-name": "Ad eksik",
    "missing-description": "Açıklama eksik",
    "missing-owner": "Sahip eksik",
    "approval-pending": "Onay bekliyor",
    "review-unscheduled": "İnceleme planlanmamış",
    "review-overdue": "İnceleme gecikti",
    "review-date-missing": "Son inceleme tarihi eksik",
    "review-too-old": "Son incelemenin üzerinden altı ay geçti",
    "deadline-expired": "Bitiş tarihi geçti",
    "deadline-expiring": "Bitiş tarihi yaklaşıyor",
    "deadline-invalid": "Bitiş tarihi geçersiz",
    "sdwan-unassigned": "SD-WAN sağlık kontrolü atanmamış",
    "future-review-date": "Gelecekteki inceleme",
    "naming-standard": "Ad standardı",
    "duplicate-name": "Yinelenen ad",
    "renew": "Yenile",
    "expired": "Süresi doldu",
    "unreadable": "Okunamadı",
    "missing": "Eksik",
    "not yet valid": "Henüz geçerli değil",
}


def projection(
    data: dict[str, Any], lang: str, audience: str
) -> tuple[str, str, list[tuple[str, list[str], list[list[Any]]]]]:
    def t(tr: str, en: str) -> str:
        return tr if lang == "tr" else en

    def term(value: str) -> str:
        return TR.get(value, value) if lang == "tr" else value.replace("-", " ").title()

    def pct(value: float | None) -> str:
        if value is None:
            return "—"
        result = f"{value:g}%"
        return result.replace(".", ",") if lang == "tr" else result

    devices = {d["id"]: d["name"] for d in data["devices"]}
    title = (
        t("Yönetici özeti", "Executive summary")
        if audience == "executive"
        else t("Teknik rapor", "Technical report")
    )
    device = t("Cihaz", "Device")
    tables = [
        (
            t("Envanter", "Inventory"),
            [
                device,
                t("Politika", "Policies"),
                "VDOM",
                term("governance"),
                t("Önceki", "Previous"),
                term("open"),
                t("Gecikmiş", "Overdue"),
                t("Lisans", "License"),
                t("Destek", "Support"),
            ],
            [
                [
                    d["name"],
                    d["latest"]["policies"],
                    d["latest"]["domains"],
                    pct(d["latest"]["governance"]),
                    pct(d["previous"]["governance"]) if d["previous"] else "—",
                    d["open"],
                    d["late"],
                    d["license_until"],
                    d["support_until"],
                ]
                for d in data["devices"]
            ],
        ),
        (
            t("Aylık eğilim", "Monthly trend"),
            [
                t("Ay", "Month"),
                t("Cihazlar", "Devices"),
                term("governance"),
                t("Bekleyen", "Pending"),
                "Risk",
            ],
            [
                [r["month"], r["devices"], pct(r["governance"]), r["pending"], r.get("risk")]
                for r in data["trend"]
            ],
        ),
        (
            t("Kontrol kanıtları", "Control evidence"),
            [t("Kontrol", "Control"), t("Kanıt", "Evidence"), t("Kayıt oranı", "Evidence rate")],
            [[label, term(key), pct(data["scores"][key])] for label, key in CONTROLS],
        ),
        (t("Açık işlerin yaşı", "Open task age"), ["0–7", "8–30", "31–90", "91+"], [data["aging"]]),
    ]
    security = data.get("security") or {}
    if security.get("risk") is not None:
        ranked = sorted(
            data["devices"],
            key=lambda d: d["latest"].get("risk") if d["latest"].get("risk") is not None else -1,
            reverse=True,
        )
        tables.insert(
            1,
            (
                t("Risk sıralaması", "Risk ranking"),
                [
                    device,
                    "Risk",
                    "CIS",
                    t("Bulgu", "Findings"),
                    t("CVE eşleşmesi", "CVE matches"),
                    t("Sıkılaştırma", "Hardening"),
                    t("Ağ", "Network"),
                    t("Kapsam", "Coverage"),
                    "VDOM",
                    t("Ölçüm (UTC)", "Assessed (UTC)"),
                ],
                [
                    [
                        d["name"],
                        d["latest"].get("risk"),
                        pct(d["latest"].get("cis")),
                        d["latest"].get("findings"),
                        d["latest"].get("vulnerabilities"),
                        pct(d["latest"].get("hardening")),
                        pct(d["latest"].get("network")),
                        pct(d["latest"].get("coverage")),
                        d["latest"].get("security_vdom"),
                        d["latest"].get("security_observed"),
                    ]
                    for d in ranked
                ],
            ),
        )
        tables.append(
            (
                t("Filo özeti", "Fleet overview"),
                [
                    t("Ort. risk", "Mean risk"),
                    "CIS",
                    t("Bulgu", "Findings"),
                    t("CVE eşleşmesi", "CVE matches"),
                    t("Benzersiz CVE", "Unique CVEs"),
                ],
                [
                    [
                        security["risk"],
                        pct(security["cis"]),
                        security["findings"],
                        security["vulnerabilities"],
                        security.get("unique_cves"),
                    ]
                ],
            )
        )
        tables.append(
            (
                t("Önem dağılımı", "Severity breakdown"),
                [
                    device,
                    *[
                        t(tr, en)
                        for tr, en in zip(
                            ["Kritik", "Yüksek", "Orta", "Düşük", "Bilgi"],
                            ["Critical", "High", "Medium", "Low", "Info"],
                        )
                    ],
                ],
                [
                    [
                        d["name"],
                        *[
                            (d["latest"].get("severity") or {}).get(k)
                            for k in ("critical", "high", "medium", "low", "info")
                        ],
                    ]
                    for d in ranked
                ],
            )
        )
    if audience == "executive":
        priority = sorted(
            (r for r in data["tasks"] if not r["closed"]),
            key=lambda r: (not r["late"], r["due"] or "9999"),
        )[:10]
        tables.append(
            (
                t("Öncelikli 10 açık iş", "Top 10 open tasks"),
                [device, t("Kayıt", "Reference"), t("Denetim", "Check"), t("Termin", "Due")],
                [[devices[r["device"]], r["ref"], term(r["kind"]), r["due"]] for r in priority],
            )
        )
    if audience == "technical":
        tables.append(
            (
                t("Aksiyonlar", "Actions"),
                [
                    device,
                    t("Kayıt", "Reference"),
                    t("Denetim", "Check"),
                    t("Sorumlu", "Owner"),
                    t("Termin", "Due"),
                    t("Durum", "Status"),
                    t("Gün", "Days"),
                ],
                [
                    [
                        devices[r["device"]],
                        r["ref"],
                        term(r["kind"]),
                        r["owner"],
                        r["due"],
                        term(r["status"]),
                        r["age"],
                    ]
                    for r in data["tasks"]
                ],
            )
        )
    note = t(
        "Kanıt eşleştirmeleri uygunluk belgesi değildir. Oranlar cihaz ortalamasıdır.",
        "Evidence mappings do not certify compliance. Rates are device averages.",
    )
    if data["masked"]:
        note += t(" Kimlik alanları maskelendi.", " Identity fields masked.")
    return title, note, tables


def render(data: dict[str, Any], lang: str, audience: str, fmt: str) -> bytes:
    title, note, tables = projection(data, lang, audience)
    heading = f"{data['theme']['title']} · {title} · {data['date']}"
    return render_tables(heading, note, tables, lang, fmt, data["theme"])


def _column_widths(label: str, columns: list[str]) -> list[float]:
    """Reserve enough space for identifiers and short values alongside long prose."""
    widths: list[float]
    if label in {"Bulgular", "Findings"}:
        widths = [16, 9, 7, 21, 10, 37]
    elif label in {"Zafiyetler", "Vulnerabilities"}:
        widths = [12, 8, 6, 5, 9, 12, 13, 23, 12]
    elif label in {"Kanıtlar", "Evidence"}:
        widths = [18, 16, 12, 39, 15]
    elif label == "CIS":
        widths = [20, 30, 50]
    elif label in {"Risk sıralaması", "Risk ranking"}:
        widths = [14, 7, 7, 8, 10, 12, 8, 9, 9, 16]
    else:
        widths = [100 / len(columns)] * len(columns)
    if len(widths) != len(columns):
        raise ValueError(f"Column count mismatch for {label}")
    return widths


def render_tables(
    heading: str,
    note: str,
    tables: list[tuple[str, list[str], list[list[Any]]]],
    lang: str,
    fmt: str,
    theme: dict[str, Any],
) -> bytes:
    color = theme["color"][1:]
    image = base64.b64decode(theme["logo"]) if theme["logo"] else None
    out = io.BytesIO()

    def text(value: object) -> str:
        if isinstance(value, float):
            formatted = f"{value:.1f}"
            return formatted.replace(".", ",") if lang == "tr" else formatted
        return str(value) if value is not None and value != "" else "—"

    if fmt in {"html", "pdf"}:
        logo = (
            "data:image/png;base64," + theme["logo"]
            if image
            else "data:image/svg+xml;base64,"
            + base64.b64encode(
                (Path(__file__).parents[1] / "reporting" / "forticheck.svg").read_bytes()
            ).decode()
        )
        env = Environment(
            loader=FileSystemLoader(Path(__file__).parents[1] / "reporting" / "templates"),
            autoescape=select_autoescape(["html"]),
        )
        content = (
            env.get_template("tables.html")
            .render(
                lang=lang,
                heading=heading,
                note=note,
                color=color,
                logo=logo,
                tables=tables,
                display=text,
                widths=_column_widths,
            )
            .encode()
        )
        if fmt == "html":
            return content
        from forticheck.reporting.html_pdf import html_to_pdf

        with TemporaryDirectory() as tmp:
            source = Path(tmp) / "report.html"
            target = Path(tmp) / "report.pdf"
            source.write_bytes(content)
            try:
                html_to_pdf(source, target)
            except ValueError as exc:
                raise ValueError("pdf") from exc
            return target.read_bytes()
    if fmt == "xlsx":
        book = Workbook()
        book.remove(book.worksheets[0])
        for label, columns, rows in tables:
            sheet = book.create_sheet(label)
            if image:
                logo = Image(io.BytesIO(image))
                logo.width, logo.height = 100, 40
                sheet.add_image(logo, "A1")
                sheet.row_dimensions[1].height = 34
            for i, row in enumerate([[heading], [note], columns, *rows], start=2):
                for j, value in enumerate(row, start=1):
                    cell = sheet.cell(
                        i, j, value if isinstance(value, (int, float)) else text(value)
                    )
                    if isinstance(value, str):
                        cell.data_type = "s"
                    if i == 4:
                        cell.font = Font(color="FFFFFF", bold=True)
                        cell.fill = PatternFill("solid", fgColor=color)
                    if i >= 4:
                        cell.alignment = Alignment(wrap_text=True, vertical="top")
                        if i > 4 and i % 2 == 0:
                            cell.fill = PatternFill("solid", fgColor="F0F5FC")
                        if isinstance(value, float):
                            cell.number_format = "0.0"
            sheet.sheet_view.showGridLines = False
            for index in (2, 3):
                sheet.merge_cells(
                    start_row=index, end_row=index, start_column=1, end_column=len(columns)
                )
                sheet.row_dimensions[index].height = 44
                sheet.cell(index, 1).alignment = Alignment(wrap_text=True, vertical="center")
            sheet.print_title_rows = "4:4"
            sheet.sheet_properties.pageSetUpPr.fitToPage = True
            sheet.page_setup.orientation = "landscape"
            sheet.page_setup.fitToWidth = 1
            sheet.page_setup.fitToHeight = 0
            for j, column in enumerate(columns, 1):
                col = get_column_letter(j)
                sheet.column_dimensions[col].width = max(
                    16, min(64, max([len(column), *[len(text(r[j - 1])) for r in rows[:200]]]) + 4)
                )
                if column == "Risk" and rows:
                    sheet.conditional_formatting.add(
                        f"{col}5:{col}{len(rows) + 4}",
                        Rule(
                            type="colorScale",
                            colorScale=ColorScale(
                                cfvo=[
                                    FormatObject(type="num", val=0),
                                    FormatObject(type="num", val=100),
                                ],
                                color=["DBFAF4", "FFD2D7"],
                            ),
                        ),
                    )
            if label in {"Risk ranking", "Risk sıralaması", "Severity", "Önem"} and rows:
                chart = BarChart()
                chart.title = label
                chart.legend = None
                chart.add_data(
                    Reference(sheet, min_col=2, min_row=4, max_row=min(len(rows) + 4, 14)),
                    titles_from_data=True,
                )
                chart.set_categories(
                    Reference(sheet, min_col=1, min_row=5, max_row=min(len(rows) + 4, 14))
                )
                sheet.add_chart(chart, f"A{6 + len(rows)}")
            sheet.freeze_panes = "A5"
            sheet.auto_filter.ref = f"A4:{get_column_letter(len(columns))}{4 + len(rows)}"
        book.save(out)
    elif fmt == "docx":
        doc = Document()
        section = doc.sections[0]
        section.page_width, section.page_height = Inches(11.7), Inches(8.3)
        section.left_margin = section.right_margin = Inches(0.55)
        if image:
            doc.add_picture(io.BytesIO(image), height=Inches(0.48))
        doc.styles["Normal"].font.size = Pt(9)
        section.footer.paragraphs[0].text = "FortiCheck    ·    "
        page = OxmlElement("w:fldSimple")
        from docx.oxml.ns import qn

        page.set(qn("w:instr"), "PAGE")
        section.footer.paragraphs[0]._p.append(page)
        doc.add_heading(heading, 0)
        doc.add_paragraph(note)
        for label, columns, rows in tables:
            doc.add_heading(label, 1).runs[0].font.color.rgb = RGBColor.from_string(color)
            table = doc.add_table(rows=0, cols=len(columns))
            table.style = "Light Shading Accent 1"
            table.autofit = False
            for column, width in zip(table.columns, _column_widths(label, columns), strict=True):
                column.width = Inches(10.5 * width / 100)
            for n, row in enumerate([columns, *rows]):
                line = table.add_row()
                if n == 0:
                    line._tr.get_or_add_trPr().append(OxmlElement("w:tblHeader"))
                for index, (cell, value) in enumerate(zip(line.cells, row, strict=True)):
                    cell.text = text(value)
                    if len(columns) >= 8:
                        for run in cell.paragraphs[0].runs:
                            run.font.size = Pt(8)
                    if (
                        label in {"Risk ranking", "Risk sıralaması"}
                        and isinstance(value, (int, float))
                        and index == 1
                    ):
                        cell.add_paragraph("▰" * round(value / 10)).runs[
                            0
                        ].font.color.rgb = RGBColor.from_string(color)
        doc.save(out)
    else:
        raise ValueError("format")
    return out.getvalue()


def run_due(db: sqlite3.Connection, today: date) -> int:
    """Use a dedicated connection. Compare-and-swap the due date before delivery."""
    due = db.execute(
        "SELECT * FROM schedules WHERE enabled AND next_run<=? ORDER BY id", (today.isoformat(),)
    ).fetchall()
    db.commit()
    count = 0
    for row in due:
        try:
            with db:
                db.execute("BEGIN")
                data = dashboard(db, row["device"], masked=True)
            content = render(data, row["lang"], row["audience"], row["format"])
            created = now()
            with db:
                db.execute("BEGIN IMMEDIATE")
                current = db.execute("SELECT * FROM schedules WHERE id=?", (row["id"],)).fetchone()
                if current != row:
                    continue
                db.execute(
                    "UPDATE schedules SET next_run=? WHERE id=?",
                    ((today + timedelta(days=row["interval_days"])).isoformat(), row["id"]),
                )
                artifact = db.execute(
                    "INSERT INTO artifacts(schedule,created,format,content) VALUES(?,?,?,?)",
                    (row["id"], created, row["format"], content),
                ).lastrowid
                db.execute(
                    """DELETE FROM artifacts WHERE schedule=? AND id NOT IN
                    (SELECT id FROM artifacts WHERE schedule=? ORDER BY id DESC LIMIT 12)""",
                    (row["id"], row["id"]),
                )
                audit(db, "scheduler", "report.created", row["id"])
            count += 1
        except Exception:  # Isolate failures from third-party renderers per schedule.
            logging.getLogger(__name__).exception("Schedule %s failed", row["id"])
            with db:
                audit(db, "scheduler", "report.failed", row["id"])
            continue
        # A failure in another job cannot roll back this delivery.
        try:
            outcome = notify.deliver(
                schedule=row["id"],
                fmt=row["format"],
                created=created,
                content=content,
                lang=row["lang"],
                audience=row["audience"],
            )
        except Exception:  # The artifact is already committed. Continue other deliveries.
            logging.getLogger(__name__).exception("Delivery failed")
            outcome = "failed"
        if outcome != "disabled":
            with db:
                audit(db, "scheduler", "report.delivered", f"{row['id']} / {artifact} / {outcome}")
    return count
