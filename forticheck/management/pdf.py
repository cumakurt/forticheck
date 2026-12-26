"""One-page executive export using fixed-size charts and bounded text."""

from __future__ import annotations

from pathlib import Path
from xml.etree import ElementTree

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen.canvas import Canvas


def executive_pdf(report: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    canvas = Canvas(str(path), pagesize=A4)
    canvas.setTitle("FortiCheck | Management summary")
    ink, muted, blue, teal = "#182b4c", "#51627b", "#245bd7", "#11806f"

    def label(x, y, value, size=10, color=ink, bold=False, width=500):
        face = "Helvetica-Bold" if bold else "Helvetica"
        text = " ".join(str(value).split())
        if canvas.stringWidth(text, face, size) > width:
            text = text[:120]
            while text and canvas.stringWidth(text + "...", face, size) > width:
                text = text[:-1]
            text += "..."
        canvas.setFillColor(color)
        canvas.setFont(face, size)
        canvas.drawString(x, y, text)

    def pct(value):
        return f"{value:g}%" if value is not None else "N/A"

    def bar(x, y, width, value):
        canvas.setFillColor("#e6edf7")
        canvas.rect(x, y, width, 6, fill=1, stroke=0)
        if value:
            canvas.setFillColor(teal)
            canvas.rect(x, y, width * value / 100, 6, fill=1, stroke=0)

    # Render the bundled mark as vector shapes, even in an offline PDF.
    logo = Path(__file__).parents[1] / "reporting" / "forticheck.svg"
    canvas.saveState()
    canvas.translate(40, 807)
    canvas.scale(0.26, -0.26)
    for polygon in ElementTree.parse(logo).iter("{http://www.w3.org/2000/svg}polygon"):
        outline = canvas.beginPath()
        for index, point in enumerate(polygon.attrib["points"].split()):
            x, y = map(float, point.split(","))
            (outline.lineTo if index else outline.moveTo)(x, y)
        outline.close()
        canvas.setFillColor(polygon.attrib["fill"])
        canvas.drawPath(outline, fill=1, stroke=0)
    canvas.restoreState()

    label(77, 790, "FortiCheck    /    MANAGEMENT SUMMARY", 11, blue, True)
    label(452, 790, report["observed"], 11, muted)
    label(40, 747, report["device"], 23, ink, True)
    backup = report["backup"]
    status = "Readable" if backup["readable"] else "Incomplete"
    label(
        40,
        724,
        f"{status} backup   |   SHA-256: {backup['checksum']}   |   "
        f"{report['processed']} of {report['declared']} policy records processed",
        11,
        muted if backup["reliable"] else "#ab1934",
    )
    for i, (caption, value) in enumerate(
        [
            ("Policy coverage", pct(report["coverage"])),
            ("Governance", pct(report["compliance"])),
            ("Pending actions", report["pending"]),
            ("VDOMs", len(report["domains"])),
        ]
    ):
        x = 40 + 131 * i
        canvas.setFillColor("#eff5ff")
        canvas.roundRect(x, 639, 120, 62, 6, fill=1, stroke=0)
        label(x + 10, 681, caption, 10, muted)
        label(x + 10, 653, value, 18, blue, True, 105)

    security = report["security"]
    if security:
        label(
            40,
            614,
            f"Device risk   {security['risk']} / 100       CIS   {security['cis']}%       "
            f"Findings   {security['findings']}",
            11,
            ink,
            True,
        )
    else:
        label(
            40, 614, "Inventory and governance only. Security assessment not included.", 10, muted
        )
    label(40, 577, "Operational checks", 14, ink, True)
    base, peers = report["baseline"], report["peers"]
    history = report["history"]
    for index, (name, value) in enumerate(
        [
            ("Approved baseline", base["status"] if base else "Not supplied"),
            ("HA comparisons", ", ".join(p["status"] for p in peers) or "Not supplied"),
            (
                "Certificate dates",
                f"{sum(c['status'] != 'current' for c in report['certificates'])} "
                f"to review out of {len(report['certificates'])}"
                if report["certificates"]
                else "No certificate data",
            ),
            (
                "Approved exceptions",
                (
                    f"{sum(e['status'] == 'active' for e in report['exceptions'])} active, "
                    f"{sum(e['status'] == 'expired' for e in report['exceptions'])} expired"
                ),
            ),
            ("History", history["status"]),
        ]
    ):
        label(40, 551 - index * 21, name, 10, muted)
        label(235, 551 - index * 21, value, 10, ink, True, 310)
    label(40, 424, "Policy governance by VDOM", 14, ink, True)
    label(40, 406, "Up to six domains, ordered by lowest compliance first.", 9, muted)
    domains = sorted(
        report["domains"], key=lambda d: 101 if d["compliance"] is None else d["compliance"]
    )
    for i, row in enumerate(domains[:6]):
        y = 382 - 21 * i
        label(40, y, row["name"], 10, width=160)
        bar(210, y, 265, row["compliance"])
        label(492, y, pct(row["compliance"]), 10, ink, True)
    label(40, 239, "Monthly governance trend", 14, ink, True)
    months = history.get("months", [])
    for index, month in enumerate(months):
        x = 40 + index * 43
        rate = month["compliance"]
        canvas.setFillColor(blue)
        canvas.rect(x, 132, 29, (rate or 0) * 0.65, fill=1, stroke=0)
        label(x, 137 + (rate or 0) * 0.65, pct(rate), 8)
        label(x, 116, month["month"], 8, muted)
    if not months:
        label(40, 192, "No saved observations for this run.", 10, muted)
    else:
        mean = history["mean_resolution_days"]
        label(
            40,
            92,
            f"Opened   {len(history['opened'])}       Closed   {len(history['closed'])}       "
            f"Mean observed resolution   {mean if mean is not None else 'N/A'} days",
            10,
        )
    label(
        40,
        50,
        "Governance measures documented policies meeting all checks, before exceptions.",
        9,
        muted,
    )
    label(
        40,
        36,
        "Coverage measures policy record processing only. See the HTML report for scope and omissions.",
        9,
        muted,
    )
    canvas.showPage()
    canvas.save()
