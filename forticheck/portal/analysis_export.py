"""Project a stored assessment once for office files and printable reports."""

from __future__ import annotations

from typing import Any

from forticheck.portal.reports import TR, render_tables

THEME = {"color": "#235BD9", "title": "FortiCheck", "logo": None}
TERMS = {
    **TR,
    "match": "Eşleşiyor",
    "different": "Farklı",
    "current": "Geçerli",
    "opened": "Açılan",
    "closed": "Kapanan",
    "critical": "Kritik",
    "high": "Yüksek",
    "medium": "Orta",
    "low": "Düşük",
    "info": "Bilgi",
    "pending": "Bekliyor",
    "excepted": "İstisna",
    "enable": "Etkin",
    "disable": "Kapalı",
}


def export_analysis(
    payload: dict[str, Any],
    device: str,
    fmt: str,
    lang: str = "en",
    profile: str = "technical",
    theme: dict[str, Any] | None = None,
) -> bytes:
    m = payload.get("management") or (payload if payload.get("standalone") else {})
    managed = bool(m.get("standalone"))
    theme = theme or THEME

    def t(tr: str, en: str) -> str:
        return tr if lang == "tr" else en

    def cell(value: Any) -> Any:
        if isinstance(value, list):
            return ", ".join(map(str, value))
        if isinstance(value, bool):
            return t("Evet", "Yes") if value else t("Hayır", "No")
        if isinstance(value, float):
            return round(value, 1)
        return value

    def term(value: str) -> str:
        return TERMS.get(value.lower(), value) if lang == "tr" else value

    tables: list[tuple[str, list[str], list[list[Any]]]] = []

    def table(title: str, headings: str, values: list[list[Any]]) -> None:
        tables.append((title, headings.split("|"), [[cell(v) for v in r] for r in values]))

    def records(title: str, headings: str, items: list[dict[str, Any]], fields: str) -> None:
        def value(item: dict[str, Any], key: str) -> Any:
            raw = item.get(key)
            if isinstance(raw, str) and key in {"severity", "check", "status"}:
                return term(raw)
            if isinstance(raw, list) and key in {"checks", "review_checks"}:
                return [term(k) for k in raw]
            return raw

        table(title, headings, [[value(item, k) for k in fields.split()] for item in items])

    summary = payload.get("finding_summary") or {}
    findings = payload.get("findings") or []
    security = m.get("security") or {}
    total = summary.get("total", security.get("findings", len(findings)))
    title = t("Yönetim", "Management") if managed else t("Analiz", "Analysis")
    if profile == "executive":
        title = t("Yönetici özeti", "Executive summary")
    date = payload.get("analysis_timestamp") or m.get("observed") or ""
    heading = f"{theme['title']} · {title} · {device} · {date}"
    note = t("Kayıtlı değerlendirme", "Stored assessment")
    rows: list[list[Any]] = [
        [t("Cihaz", "Device"), device],
        [t("Ana makine", "Hostname"), payload.get("device_hostname") or m.get("device")],
    ]
    if not managed:
        rows.extend(
            [
                ["FortiOS", payload.get("firmware_version")],
                ["VDOM", (payload.get("analysis_scope") or {}).get("vdom")],
                [
                    t("Yalnızca hedef", "Only target"),
                    (payload.get("analysis_scope") or {}).get("only_target"),
                ],
                [t("Hedefler", "Targets"), (payload.get("analysis_scope") or {}).get("targets")],
                ["Risk", payload.get("device_risk_score")],
                ["CIS (%)", payload.get("cis_score")],
                [t("Sıkılaştırma (%)", "Hardening (%)"), payload.get("hardening_score")],
                [
                    t("Denetim kapsamı (%)", "Assessment coverage (%)"),
                    payload.get("coverage_score"),
                ],
                [
                    t("Ağ bütünlüğü", "Network integrity"),
                    (payload.get("network_audit") or {}).get("score"),
                ],
                ["NAT", (payload.get("nat_audit") or {}).get("score")],
                [
                    t("Gizli bilgiler", "Secret hygiene"),
                    (payload.get("secrets_audit") or {}).get("score"),
                ],
                [t("Toplam bulgu", "Total findings"), total],
                [t("Görünen bulgular", "Visible findings"), len(findings)],
                [t("Saldırı yolları", "Attack paths"), len(payload.get("attack_paths") or [])],
                ["CVE", (payload.get("vulnerability_audit") or {}).get("total")],
            ]
        )
        if summary.get("minimum_severity"):
            note += f" · {term(summary['minimum_severity'])} · {len(findings)} / {total}"
    if m:
        rows.extend(
            [
                [t("İşlenen politika", "Policies processed"), m.get("processed")],
                [t("Politika kapsamı (%)", "Policy coverage (%)"), m.get("coverage")],
                [t("Yönetişim (%)", "Governance (%)"), m.get("compliance")],
                [t("Bekleyen", "Pending"), m.get("pending")],
            ]
        )
    table(t("Özet", "Summary"), t("Ölçüm|Değer", "Metric|Value"), rows)
    if not managed:
        counts = summary.get("unfiltered_counts") or {}
        table(
            t("Önem", "Severity"),
            t("Önem|Toplam|Görünen", "Severity|Total|Visible"),
            [
                [
                    term(k),
                    counts.get(k, sum(f.get("severity") == k for f in findings)),
                    sum(f.get("severity") == k for f in findings),
                ]
                for k in ("critical", "high", "medium", "low", "info")
            ],
        )
        if profile == "executive":
            findings = sorted(findings, key=lambda f: f.get("risk_score") or 0, reverse=True)[:10]
            note += t(" · En yüksek riskli 10 görünür bulgu", " · Top 10 visible findings by risk")
        table(
            t("Bulgular", "Findings"),
            t(
                "Kimlik|Önem|Risk|Başlık|Politikalar|Öneri",
                "ID|Severity|Risk|Title|Policies|Remediation",
            ),
            [
                [
                    f.get("id"),
                    term(f.get("severity", "")),
                    f.get("risk_score"),
                    f.get("title"),
                    f.get("affected_policies"),
                    f.get("remediation"),
                ]
                for f in findings
            ],
        )
    if m:
        records(
            t("VDOM envanteri", "VDOM inventory"),
            t("Ad|İşlenen|Kapsam|Yönetişim", "Name|Processed|Coverage|Governance"),
            m.get("domains", []),
            "name processed coverage compliance",
        )
        actions = m.get("actions", [])
        records(
            t("Aksiyonlar", "Actions"),
            t("VDOM|Kayıt|Kontrol|Sahip|Durum", "VDOM|Reference|Check|Owner|Status"),
            actions[:10] if profile == "executive" else actions,
            "vdom item check owner status",
        )
    if profile != "executive":
        if m:
            records(
                t("Politikalar", "Policies"),
                t(
                    "VDOM|Kimlik|Ad|Sahip|Onay|İnceleme|Kontroller",
                    "VDOM|ID|Name|Owner|Approval|Review due|Checks",
                ),
                m.get("policies", []),
                "vdom id name owner approved_by review_due checks",
            )
            records(
                t("Sertifikalar", "Certificates"),
                t("VDOM|Ad|Durum|Bitiş", "VDOM|Name|Status|Expiry"),
                m.get("certificates", []),
                "vdom name status expires",
            )
            records(
                t("Son tarihler", "Deadlines"),
                t("VDOM|Politika|Bitiş|Gün|Durum", "VDOM|Policy|Expires|Days|Status"),
                m.get("deadlines") or [],
                "vdom id expires days status",
            )
            comparisons = ([m["baseline"]] if m.get("baseline") else []) + list(
                m.get("peers") or []
            )
            records(
                t("Karşılaştırma", "Comparison"),
                t("Dosya|Durum|SHA-256", "File|Status|SHA-256"),
                comparisons,
                "file status sha256",
            )
            records(
                t("İstisnalar", "Exceptions"),
                t("Hedef|Onay|Bitiş|Durum|Gerekçe", "Target|Approval|Expires|Status|Reason"),
                m.get("exceptions") or [],
                "target approved_by expires status reason",
            )
            history = m.get("history") or {}
            records(
                t("Geçmiş", "History"),
                t("Ay|Yeni|Kapanan|Değişim", "Month|Opened|Closed|Changes"),
                history.get("months", []),
                "month opened closed changes",
            )
            table(
                t("Değişimler", "Changes"),
                t("Tür|Kayıt", "Type|Reference"),
                [
                    [term(key), entry]
                    for key in ("opened", "closed")
                    for entry in history.get(key, [])
                ],
            )
        if not managed:
            records(
                t("Kanıtlar", "Evidence"),
                t("Kimlik|Kategori|Bölgeler|Açıklama|MITRE", "ID|Category|Zones|Description|MITRE"),
                findings,
                "id category affected_zones description mitre",
            )
            records(
                t("VDOM puanları", "VDOM scores"),
                t(
                    "VDOM|Politika|Bulgu|Risk|CIS (%)|Saldırı yolları",
                    "VDOM|Policies|Findings|Risk|CIS (%)|Attack paths",
                ),
                payload.get("vdom_summaries") or [],
                "vdom policies findings risk cis attack_paths",
            )
            records(
                "CIS",
                t("Kimlik|Başlık|Öneri", "ID|Title|Remediation"),
                [f for f in findings if f.get("category") == "cis_benchmark"],
                "id title remediation",
            )
            records(
                t("Saldırı yolları", "Attack paths"),
                t("Kimlik|Başlangıç|Bitiş|Risk|İnternet", "ID|Start|End|Risk|Internet"),
                payload.get("attack_paths", []),
                "id start_zone end_zone risk_score is_internet_originating",
            )
            records(
                "IPv6",
                t(
                    "Kimlik|Ad|Karar|Etkin|Kaynak|Hedef",
                    "ID|Name|Action|Enabled|Sources|Destinations",
                ),
                (payload.get("ipv6") or {}).get("policies", []),
                "id name action enabled source_addresses destination_addresses",
            )
            net = payload.get("network_audit") or {}
            records(
                t("Ağ", "Network"),
                t(
                    "Arayüz|IP|Rol|Tür|VLAN|Üst|Erişim|Durum",
                    "Interface|IP|Role|Type|VLAN|Parent|Access|Status",
                ),
                net.get("interfaces", []),
                "name ip role type vlan_id parent allowaccess status",
            )
            records(
                t("Rotalar", "Routes"),
                t(
                    "Kimlik|Hedef|Ağ geçidi|Arayüz|Mesafe|Durum",
                    "ID|Destination|Gateway|Interface|Distance|Status",
                ),
                (net.get("routes") or {}).get("static", []),
                "id destination gateway device distance status",
            )
            records(
                t("NAT ve VIP", "NAT and VIP"),
                t(
                    "VIP|Dış IP|Arayüz|Protokol|Dış port|İç IP|İç port|Yönlendirme|Referans",
                    "VIP|External IP|Interface|Protocol|External port|Mapped IP|Mapped port|Forward|Referenced",
                ),
                (payload.get("nat_audit") or {}).get("vips", []),
                "name external_ip external_interface protocol external_port mapped_ip mapped_port port_forward referenced",
            )
            records(
                t("Gizli bilgiler", "Secrets"),
                t("Bölüm|Nesne|Alan", "Section|Object|Field"),
                (payload.get("secrets_audit") or {}).get("plaintext", []),
                "section object field",
            )
            records(
                t("Kullanıcılar", "Users"),
                t("Ad|Rol|Durum|Gruplar|MFA", "Name|Role|Status|Groups|MFA"),
                payload.get("users", []),
                "name role status groups two_factor",
            )
            records(
                "VPN",
                t("Ad|Tür|Arayüz|Durum", "Name|Type|Interface|Status"),
                payload.get("vpn_tunnels", []),
                "name type interface status",
            )
            records(
                t("Zafiyetler", "Vulnerabilities"),
                t(
                    "CVE|Önem|CVSS|KEV|Yayın|Sürümler|Başlık|Açıklama|Kaynaklar",
                    "CVE|Severity|CVSS|KEV|Published|Affected ranges|Title|Description|References",
                ),
                (payload.get("vulnerability_audit") or {}).get("matches", []),
                "cve severity cvss kev published affected_ranges title description references",
            )
    if fmt != "xlsx":
        tables = [row for row in tables if row[2]]
    return render_tables(heading, note, tables, lang, fmt, theme)


def analysis_xlsx(payload: dict[str, Any], device: str) -> bytes:
    return export_analysis(payload, device, "xlsx")


def analysis_docx(payload: dict[str, Any], device: str) -> bytes:
    return export_analysis(payload, device, "docx")
