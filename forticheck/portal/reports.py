"""One projection per audience. Generate every format from the same redacted data."""

from __future__ import annotations

import base64
import io
from datetime import date, timedelta
from html import escape
from pathlib import Path
from tempfile import TemporaryDirectory

from docx import Document
from docx.shared import Inches, RGBColor
from openpyxl import Workbook
from openpyxl.drawing.image import Image
from openpyxl.styles import Font, PatternFill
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


def projection(data: dict, lang: str, audience: str):
    def t(tr, en):
        return tr if lang == "tr" else en

    def term(value):
        return TR.get(value, value) if lang == "tr" else value.replace("-", " ").title()

    def pct(value):
        return f"{value:g}%" if value is not None else "—"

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
            ],
            [[r["month"], r["devices"], pct(r["governance"]), r["pending"]] for r in data["trend"]],
        ),
        (
            t("Kontrol kanıtları", "Control evidence"),
            [t("Kontrol", "Control"), t("Kanıt", "Evidence"), t("Kayıt oranı", "Evidence rate")],
            [[label, term(key), pct(data["scores"][key])] for label, key in CONTROLS],
        ),
        (t("Açık işlerin yaşı", "Open task age"), ["0–7", "8–30", "31–90", "91+"], [data["aging"]]),
    ]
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


def render(data: dict, lang: str, audience: str, fmt: str) -> bytes:
    title, note, tables = projection(data, lang, audience)
    theme = data["theme"]
    heading = f"{theme['title']} · {title} · {data['date']}"
    color = theme["color"][1:]
    image = base64.b64decode(theme["logo"]) if theme["logo"] else None
    out = io.BytesIO()

    def text(value):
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
        html = [
            f'<!doctype html><html lang="{lang}"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{escape(heading)}</title>',
            "<style>body{font:15px/1.55 system-ui;color:#1a3049;max-width:1130px;margin:4% auto;padding:18px}img{max-width:180px;height:44px}h1,h2{color:#"
            + color
            + "}section{overflow:auto}table{width:100%;border-collapse:collapse;text-align:left}th,td{padding:10px;border-bottom:1px solid #dce4ef;overflow-wrap:anywhere}th{background:#eef3fc}tr{break-inside:avoid}</style>",
            f'<img alt="" src="{logo}"><h1>{escape(heading)}</h1><p>{escape(note)}</p>',
        ]
        for label, columns, rows in tables:
            html.append(
                f"<section><h2>{label}</h2><table><thead><tr>"
                + "".join(f"<th>{escape(c)}</th>" for c in columns)
                + "</tr></thead><tbody>"
            )
            for row in rows:
                html.append("<tr>" + "".join(f"<td>{escape(text(v))}</td>" for v in row) + "</tr>")
            html.append("</tbody></table></section>")
        content = ("".join(html) + "</html>").encode()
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
        book.remove(book.active)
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
                    sheet.column_dimensions[get_column_letter(j)].width = 27 if j != 2 else 44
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
        doc.add_heading(heading, 0)
        doc.add_paragraph(note)
        for label, columns, rows in tables:
            doc.add_heading(label, 1).runs[0].font.color.rgb = RGBColor.from_string(color)
            table = doc.add_table(rows=0, cols=len(columns))
            table.style = "Light Shading Accent 1"
            for row in [columns, *rows]:
                for cell, value in zip(table.add_row().cells, row, strict=True):
                    cell.text = text(value)
        doc.save(out)
    else:
        raise ValueError("format")
    return out.getvalue()


def run_due(db, today: date) -> int:
    """Caller holds an immediate transaction so competing workers cannot duplicate a run."""
    due = db.execute(
        "SELECT * FROM schedules WHERE enabled AND next_run<=? ORDER BY id", (today.isoformat(),)
    ).fetchall()
    for row in due:
        data = dashboard(db, row["device"], masked=True)
        content = render(data, row["lang"], row["audience"], row["format"])
        db.execute(
            "INSERT INTO artifacts(schedule,created,format,content) VALUES(?,?,?,?)",
            (row["id"], now(), row["format"], content),
        )
        next_run = today + timedelta(days=row["interval_days"])
        db.execute("UPDATE schedules SET next_run=? WHERE id=?", (next_run.isoformat(), row["id"]))
        db.execute(
            """DELETE FROM artifacts WHERE schedule=? AND id NOT IN
                      (SELECT id FROM artifacts WHERE schedule=? ORDER BY id DESC LIMIT 12)""",
            (row["id"], row["id"]),
        )
        audit(db, "scheduler", "report.created", row["id"])
        created = now()
        outcome = notify.deliver(
            schedule=row["id"],
            fmt=row["format"],
            created=created,
            content=content,
            lang=row["lang"],
            audience=row["audience"],
        )
        if outcome != "disabled":
            audit(db, "scheduler", "report.delivered", f"{row['id']} / {outcome}")
    return len(due)
