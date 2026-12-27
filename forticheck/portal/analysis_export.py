"""Generate Excel and Word files from a stored analysis payload."""

from __future__ import annotations

import io
from typing import Any

from docx import Document
from openpyxl import Workbook
from openpyxl.styles import Font


def analysis_xlsx(payload: dict[str, Any], device: str) -> bytes:
    book = Workbook()
    summary = book.active
    summary.title = "Summary"
    summary["A1"] = "FortiCheck analysis"
    summary["A1"].font = Font(bold=True, size=14)
    rows = [
        ("Device", device),
        ("Hostname", payload.get("device_hostname")),
        ("Firmware", payload.get("firmware_version")),
        ("Risk", payload.get("device_risk_score")),
        ("CIS", payload.get("cis_score")),
        ("Hardening", payload.get("hardening_score")),
        ("Coverage", payload.get("coverage_score")),
        ("Network integrity", (payload.get("network_audit") or {}).get("score")),
        ("NAT audit", (payload.get("nat_audit") or {}).get("score")),
        ("Secret hygiene", (payload.get("secrets_audit") or {}).get("score")),
        ("Findings", len(payload.get("findings") or [])),
        ("Attack paths", len(payload.get("attack_paths") or [])),
        ("VDOM", (payload.get("analysis_scope") or {}).get("vdom")),
    ]
    for index, (label, value) in enumerate(rows, start=3):
        summary.cell(index, 1, label)
        summary.cell(index, 2, "" if value is None else value)

    findings = book.create_sheet("Findings")
    findings.append(["ID", "Severity", "Risk", "Category", "Title", "Policies", "Zones"])
    for item in payload.get("findings") or []:
        findings.append(
            [
                item.get("id"),
                item.get("severity"),
                item.get("risk_score"),
                item.get("category"),
                item.get("title"),
                ", ".join(item.get("affected_policies") or []),
                ", ".join(item.get("affected_zones") or []),
            ]
        )

    paths = book.create_sheet("Attack paths")
    paths.append(["ID", "Start", "End", "Risk", "Internet", "Hops"])
    for item in payload.get("attack_paths") or []:
        paths.append(
            [
                item.get("id"),
                item.get("start_zone"),
                item.get("end_zone"),
                item.get("risk_score"),
                item.get("is_internet_originating"),
                len(item.get("hops") or []),
            ]
        )

    ipv6 = book.create_sheet("IPv6")
    ipv6.append(["ID", "Name", "Action", "Enabled", "Sources", "Destinations"])
    for item in (payload.get("ipv6") or {}).get("policies") or []:
        ipv6.append(
            [
                item.get("id"),
                item.get("name"),
                item.get("action"),
                item.get("enabled"),
                ", ".join(item.get("source_addresses") or []),
                ", ".join(item.get("destination_addresses") or []),
            ]
        )

    network = payload.get("network_audit") or {}
    addresses = book.create_sheet("Network")
    addresses.append(["Interface", "IP", "Role", "Type", "VLAN", "Parent", "Allow access", "Status"])
    for item in network.get("interfaces") or []:
        addresses.append(
            [
                item.get("name"),
                item.get("ip"),
                item.get("role"),
                item.get("type"),
                item.get("vlan_id"),
                item.get("parent"),
                ", ".join(item.get("allowaccess") or []),
                item.get("status"),
            ]
        )
    routes = book.create_sheet("Routes")
    routes.append(["ID", "Destination", "Gateway", "Interface", "Distance", "Status"])
    for item in (network.get("routes") or {}).get("static") or []:
        routes.append(
            [
                item.get("id"),
                item.get("destination"),
                item.get("gateway"),
                item.get("device"),
                item.get("distance"),
                item.get("status"),
            ]
        )
    nat = payload.get("nat_audit") or {}
    vips = book.create_sheet("NAT and VIP")
    vips.append(
        ["VIP", "External IP", "Interface", "Protocol", "External port", "Mapped IP", "Mapped port", "Port forward", "Referenced"]
    )
    for item in nat.get("vips") or []:
        vips.append(
            [
                item.get("name"),
                item.get("external_ip"),
                item.get("external_interface"),
                item.get("protocol"),
                item.get("external_port"),
                item.get("mapped_ip"),
                item.get("mapped_port"),
                item.get("port_forward"),
                item.get("referenced"),
            ]
        )
    secrets = book.create_sheet("Secrets")
    secrets.append(["Section", "Object", "Field"])
    for item in (payload.get("secrets_audit") or {}).get("plaintext") or []:
        secrets.append([item.get("section"), item.get("object"), item.get("field")])

    vulnerabilities = book.create_sheet("Vulnerabilities")
    vulnerability_audit = payload.get("vulnerability_audit") or {}
    vulnerabilities.append(
        [
            "CVE",
            "Severity",
            "CVSS",
            "KEV",
            "Published",
            "Affected ranges",
            "Title",
            "Description",
            "References",
        ]
    )
    for item in vulnerability_audit.get("matches") or []:
        vulnerabilities.append(
            [
                item.get("cve"),
                item.get("severity"),
                item.get("cvss"),
                item.get("kev"),
                item.get("published"),
                ", ".join(item.get("affected_ranges") or []),
                item.get("title"),
                item.get("description"),
                ", ".join(item.get("references") or []),
            ]
        )

    out = io.BytesIO()
    book.save(out)
    return out.getvalue()


def analysis_docx(payload: dict[str, Any], device: str) -> bytes:
    document = Document()
    document.add_heading("FortiCheck analysis", level=1)
    document.add_paragraph(f"Device: {device}")
    document.add_paragraph(f"Hostname: {payload.get('device_hostname') or '—'}")
    document.add_paragraph(f"Risk: {payload.get('device_risk_score')}")
    document.add_paragraph(f"CIS: {payload.get('cis_score')}")
    document.add_paragraph(f"Hardening: {payload.get('hardening_score')}")
    document.add_paragraph(f"Coverage: {payload.get('coverage_score')}")
    document.add_paragraph(f"Network integrity: {(payload.get('network_audit') or {}).get('score')}")
    document.add_paragraph(f"NAT audit: {(payload.get('nat_audit') or {}).get('score')}")
    document.add_paragraph(f"Secret hygiene: {(payload.get('secrets_audit') or {}).get('score')}")
    document.add_paragraph(f"Findings: {len(payload.get('findings') or [])}")
    vulnerability_audit = payload.get("vulnerability_audit") or {}
    if vulnerability_audit:
        document.add_paragraph(
            f"FortiOS {vulnerability_audit.get('version') or 'unknown'}: "
            f"{vulnerability_audit.get('total') or 0} known CVE(s)"
        )
    table = document.add_table(rows=1, cols=4)
    headers = table.rows[0].cells
    headers[0].text = "ID"
    headers[1].text = "Severity"
    headers[2].text = "Risk"
    headers[3].text = "Title"
    for item in (payload.get("findings") or [])[:80]:
        row = table.add_row().cells
        row[0].text = str(item.get("id") or "")
        row[1].text = str(item.get("severity") or "")
        row[2].text = str(item.get("risk_score") or "")
        row[3].text = str(item.get("title") or "")
    if vulnerability_audit.get("matches"):
        document.add_heading("Firmware vulnerabilities", level=1)
        cves = document.add_table(rows=1, cols=5)
        for cell, value in zip(
            cves.rows[0].cells,
            ["CVE", "Severity", "CVSS", "KEV", "Title"],
            strict=True,
        ):
            cell.text = value
        for item in (vulnerability_audit.get("matches") or [])[:200]:
            row = cves.add_row().cells
            row[0].text = str(item.get("cve") or "")
            row[1].text = str(item.get("severity") or "")
            row[2].text = str(item.get("cvss") if item.get("cvss") is not None else "")
            row[3].text = "Yes" if item.get("kev") else ""
            row[4].text = str(item.get("title") or "")
    out = io.BytesIO()
    document.save(out)
    return out.getvalue()
