import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Chart, DetailDialog, Translate, api, pct, text } from "./shared";
import { CardHeading, Mark, type MarkName } from "./marks";

export const LEVELS = ["critical", "high", "medium", "low", "info"] as const;
export const TONE: Record<string, string> = {
  critical: "#e9485e",
  high: "#fa8737",
  medium: "#efbc31",
  low: "#4384ed",
  info: "#a7b7ce",
};
export const MITRE_TACTICS: Record<string, string> = {
  TA0001: "Initial Access",
  TA0002: "Execution",
  TA0003: "Persistence",
  TA0004: "Privilege Escalation",
  TA0005: "Defense Evasion",
  TA0006: "Credential Access",
  TA0007: "Discovery",
  TA0008: "Lateral Movement",
  TA0009: "Collection",
  TA0010: "Exfiltration",
  TA0011: "Command and Control",
  TA0040: "Impact",
};
export const MITRE_TECHNIQUES: Record<string, [string, string[]]> = {
  T1040: ["Network Sniffing", ["TA0006", "TA0007"]],
  T1068: ["Exploitation for Privilege Escalation", ["TA0004"]],
  T1078: ["Valid Accounts", ["TA0001", "TA0003", "TA0004", "TA0005"]],
  T1133: ["External Remote Services", ["TA0001", "TA0003"]],
  T1190: ["Exploit Public-Facing Application", ["TA0001"]],
  T1199: ["Trusted Relationship", ["TA0001"]],
  T1203: ["Exploitation for Client Execution", ["TA0002"]],
  T1210: ["Exploitation of Remote Services", ["TA0008"]],
  T1021: ["Remote Services", ["TA0008"]],
  "T1021.001": ["Remote Services: Remote Desktop Protocol", ["TA0008"]],
  "T1021.002": ["Remote Services: SMB/Windows Admin Shares", ["TA0008"]],
  "T1021.004": ["Remote Services: SSH", ["TA0008"]],
  T1499: ["Endpoint Denial of Service", ["TA0040"]],
  T1553: ["Subvert Trust Controls", ["TA0005"]],
  T1557: ["Adversary-in-the-Middle", ["TA0006", "TA0009"]],
  T1562: ["Impair Defenses", ["TA0005"]],
  "T1562.001": ["Impair Defenses: Disable or Modify Tools", ["TA0005"]],
  "T1562.004": ["Impair Defenses: Disable or Modify System Firewall", ["TA0005"]],
};
export function techniqueUrl(id: string) {
  const [base, sub] = id.split(".");
  return sub
    ? `https://attack.mitre.org/techniques/${base}/${sub}/`
    : `https://attack.mitre.org/techniques/${base}/`;
}
export function tacticUrl(id: string) {
  return `https://attack.mitre.org/tactics/${id}/`;
}

type Labels = Record<string, string>;
type Finding = {
  id: string;
  category: string;
  severity: string;
  title: string;
  description: string;
  affected_policies?: string[];
  affected_zones?: string[];
  risk_score?: number;
  remediation?: string;
  details?: Record<string, unknown>;
  mitre?: string[];
  mitre_tactics?: string[];
};

export function findingsOf(payload: any): Finding[] {
  return Array.isArray(payload?.findings) ? payload.findings : [];
}

function zoneTrust(payload: any): Record<string, number> {
  return Object.fromEntries((payload?.zones || []).map((zone: any) => [zone.name, Number(zone.trust_level || 0)]));
}

function pathRisk(startTrust: number, endTrust: number, hops: number, internet: boolean) {
  const gain = Math.max(0, endTrust - startTrust);
  const depth = Math.min(20, Math.max(0, hops - 1) * 5);
  return Math.max(0, Math.min(100, gain * 0.4 + endTrust * 0.3 + (internet ? 20 : 0) - depth));
}

export function pathsOf(payload: any) {
  const stored = Array.isArray(payload?.attack_paths) ? payload.attack_paths : [];
  if (stored.length) return stored;
  const trust = zoneTrust(payload);
  const matrix = payload?.zone_exposure_matrix || {};
  const derived: any[] = [];
  const seen = new Set<string>();
  const add = (start: string, end: string, hops: any[], internet: boolean) => {
    const key = [start, end, ...hops.map((hop) => hop.policy_id)].join(">");
    if (!start || !end || seen.has(key)) return;
    seen.add(key);
    const startTrust = trust[start] ?? 50;
    const endTrust = trust[end] ?? 50;
    derived.push({
      id: "ZP-" + String(derived.length + 1).padStart(3, "0"),
      start_zone: start,
      end_zone: end,
      hops,
      total_trust_gain: Math.max(0, endTrust - startTrust),
      risk_score: pathRisk(startTrust, endTrust, hops.length, internet),
      is_internet_originating: internet,
      derived: true,
    });
  };
  for (const flow of payload?.traffic_flows?.zone_connectivity || []) {
    const services = matrix[flow.source]?.[flow.destination] || [];
    add(
      flow.source,
      flow.destination,
      [
        {
          source_zone: flow.source,
          destination_zone: flow.destination,
          policy_id: (flow.policies || []).join(", ") || "—",
          services,
          trust_delta: (trust[flow.destination] ?? 0) - (trust[flow.source] ?? 0),
        },
      ],
      (trust[flow.source] ?? 50) === 0,
    );
  }
  for (const finding of findingsOf(payload)) {
    if (!["attack_path", "east_west_exposure", "trust_violation"].includes(finding.category)) continue;
    const hops = Array.isArray(finding.details?.hops)
      ? finding.details.hops.map((hop: any) => ({
          source_zone: hop.from || hop.source_zone,
          destination_zone: hop.to || hop.destination_zone,
          policy_id: hop.policy || hop.policy_id || "—",
          services: hop.services || [],
          trust_delta: 0,
        }))
      : [
          {
            source_zone: finding.affected_zones?.[0],
            destination_zone: finding.affected_zones?.[1] || finding.affected_zones?.[0],
            policy_id: (finding.affected_policies || []).join(", ") || "—",
            services: finding.details?.all_services || finding.details?.lateral_services || [],
            trust_delta: 0,
          },
        ];
    add(hops[0]?.source_zone, hops[hops.length - 1]?.destination_zone, hops, (trust[hops[0]?.source_zone] ?? 50) === 0);
  }
  for (const pair of payload?.transitive_access_pairs || []) {
    add(
      pair.source,
      pair.destination,
      [
        {
          source_zone: pair.source,
          destination_zone: pair.destination,
          policy_id: pair.path_depth ? pair.path_depth + " hops" : "transitive",
          services: [],
          trust_delta: Number(pair.dst_trust || 0) - Number(pair.src_trust || 0),
        },
      ],
      Number(pair.src_trust || 0) === 0,
    );
  }
  return derived.sort((a, b) => b.risk_score - a.risk_score);
}

export function severityCounts(payload: any, findings: Finding[]) {
  const stored = payload?.finding_summary?.severity_counts;
  if (stored && typeof stored === "object") {
    return Object.fromEntries(LEVELS.map((level) => [level, Number(stored[level] || 0)]));
  }
  const counts = Object.fromEntries(LEVELS.map((level) => [level, 0]));
  for (const finding of findings) counts[finding.severity] = (counts[finding.severity] || 0) + 1;
  return counts;
}

export function categoryRows(payload: any, findings: Finding[], labels: Labels) {
  const stored = payload?.finding_summary?.categories;
  if (Array.isArray(stored) && stored.length) {
    return stored.map((row: any) => ({
      key: String(row.key),
      name: labels[row.key] || row.name || row.key,
      count: Number(row.count || 0),
      severities: row.severities || {},
    }));
  }
  const grouped = new Map<string, { count: number; severities: Record<string, number> }>();
  for (const finding of findings) {
    const row = grouped.get(finding.category) || {
      count: 0,
      severities: Object.fromEntries(LEVELS.map((level) => [level, 0])),
    };
    row.count += 1;
    row.severities[finding.severity] = (row.severities[finding.severity] || 0) + 1;
    grouped.set(finding.category, row);
  }
  return [...grouped.entries()]
    .sort((a, b) => b[1].count - a[1].count || a[0].localeCompare(b[0]))
    .map(([key, row]) => ({ key, name: labels[key] || key, ...row }));
}

export function riskCopy(t: Translate, findings: Finding[], counts: Record<string, number>) {
  if (!findings.length) {
    return {
      level: t("Derecesiz", "Unrated"),
      tone: "info",
      text: t(
        "Bulgu bildirilmedi. Sonuç çıkarmadan önce değerlendirme kapsamını kontrol edin.",
        "No findings were reported. Check the assessment scope before drawing conclusions.",
      ),
    };
  }
  if ((counts.critical || 0) > 0) {
    return {
      level: t("Kritik", "Critical"),
      tone: "critical",
      text: t(
        "Acil müdahale gerekli. Kritik ve yüksek önemdeki bulgular ciddi güvenlik açıklığı oluşturuyor.",
        "Immediate attention required. Critical and high-severity findings pose significant security exposure.",
      ),
    };
  }
  if ((counts.high || 0) > 0) {
    return {
      level: t("Yüksek", "Elevated"),
      tone: "high",
      text: t(
        "Yüksek önemdeki bulgular hızlı düzeltme istiyor. İncelemeyi planlayın ve önerilen değişiklikleri uygulayın.",
        "High-severity findings require prompt remediation. Schedule review and implement recommended actions.",
      ),
    };
  }
  if ((counts.medium || 0) > 0) {
    return {
      level: t("Orta", "Moderate"),
      tone: "medium",
      text: t(
        "Bazı orta önemdeki maddeler gözden geçirilmeli. Güvenlik duruşunu iyileştirmek için düzeltmeleri önceliklendirin.",
        "Some medium-severity items require review. Prioritize remediation to improve security posture.",
      ),
    };
  }
  return {
    level: t("Düşük", "Low"),
    tone: "low",
    text: t(
      "Yapılandırma iyi bir güvenlik duruşu gösteriyor. Kalan düşük önemdeki maddeleri bakım sırasında ele alın.",
      "Configuration demonstrates good security posture. Address remaining low-severity items during regular maintenance.",
    ),
  };
}

export function Meter({
  label,
  value,
  tone = "mint",
}: {
  label: string;
  value?: number | null;
  tone?: "mint" | "blue" | "amber" | "red";
}) {
  const width = Math.max(0, Math.min(100, Number(value ?? 0)));
  return (
    <div className="meter">
      <div>
        <span>{label}</span>
        <strong>{pct(value == null ? null : Math.round(Number(value) * 10) / 10)}</strong>
      </div>
      <div className={"bar " + tone}>
        <div style={{ width: width + "%" }} />
      </div>
    </div>
  );
}

export function AnalyzeBoard({
  t,
  labels,
  payload,
  onSection,
  onSeverity,
  onCategory,
}: {
  t: Translate;
  labels: Labels;
  payload: any;
  onSection: (section: string) => void;
  onSeverity: (level: string) => void;
  onCategory: (category: string) => void;
}) {
  const findings = findingsOf(payload);
  const counts = severityCounts(payload, findings);
  const total = findings.length;
  const categories = categoryRows(payload, findings, labels);
  const risk = Number(payload?.device_risk_score ?? 0);
  const copy = riskCopy(t, findings, counts);
  const cis = payload?.cis_score == null ? null : Number(payload.cis_score);
  const hardening = payload?.hardening_score == null ? null : Number(payload.hardening_score);
  const coverage = payload?.coverage_score == null ? null : Number(payload.coverage_score);
  const segmentation =
    payload?.segmentation_effectiveness == null ? null : Number(payload.segmentation_effectiveness) * 100;
  const paths = pathsOf(payload);
  const transitive = payload?.transitive_access_pairs || [];
  const insights = (
    [
      {
        keys: ["intent_behavior_gap", "trust_boundary_mismatch"],
        message: t("Güvenlik niyeti ile yapılandırma örtüşmeyebilir", "Firewall configuration may not align with security intent"),
      },
      {
        keys: ["segmentation_drift"],
        message: t("Bölge segmentasyonu etkisiz olabilir", "Zone segmentation may be ineffective"),
      },
      {
        keys: ["implicit_trust"],
        message: t("Gizli güven ilişkileri tespit edildi", "Hidden trust relationships detected"),
      },
      {
        keys: ["blast_radius", "lateral_movement"],
        message: t("Ele geçirmede saldırının yayılma potansiyeli yüksek", "High attack spread potential from compromise"),
      },
      {
        keys: ["transitive_access", "behavior_chain"],
        message: t("Gizli geçişli erişim yolları var", "Hidden transitive access paths exist"),
      },
    ] as { keys: string[]; message: string }[]
  )
    .map((row) => ({
      message: row.message,
      count: findings.filter((finding) => row.keys.includes(finding.category)).length,
    }))
    .filter((row) => row.count > 0);

  const gauge = useMemo(
    () => ({
      series: [
        {
          type: "gauge",
          startAngle: 210,
          endAngle: -30,
          min: 0,
          max: 100,
          radius: "92%",
          center: ["50%", "58%"],
          pointer: { length: "62%", width: 5, itemStyle: { color: "#162543" } },
          axisLine: {
            lineStyle: {
              width: 16,
              color: [
                [0.4, "#13b697"],
                [0.7, "#efbc31"],
                [0.85, "#fa8737"],
                [1, "#e9485e"],
              ],
            },
          },
          axisTick: { distance: -18, length: 6, lineStyle: { color: "#afbdd1" } },
          splitLine: { distance: -20, length: 12, lineStyle: { color: "#8ea0b8" } },
          axisLabel: { distance: 18, color: "#64748d", fontSize: 11 },
          detail: {
            valueAnimation: false,
            formatter: (value: number) => value.toFixed(1),
            fontSize: 28,
            color: "#162947",
            offsetCenter: [0, "28%"],
          },
          data: [{ value: Math.round(risk * 10) / 10 }],
        },
      ],
    }),
    [risk],
  );

  const donut = useMemo(
    () => ({
      tooltip: { trigger: "item" },
      series: [
        {
          type: "pie",
          radius: ["58%", "78%"],
          center: ["50%", "50%"],
          label: { show: false },
          data: LEVELS.map((level) => ({
            name: level,
            value: counts[level] || 0,
            itemStyle: { color: TONE[level] },
          })).filter((item) => item.value),
        },
      ],
    }),
    [counts.critical, counts.high, counts.medium, counts.low, counts.info],
  );

  const pickSeverity = useCallback(
    (params: { name?: string }) => {
      if (params.name) onSeverity(params.name);
    },
    [onSeverity],
  );
  const pickCategory = useCallback(
    (params: { name?: string }) => {
      const match = categories.find((row) => row.name === params.name);
      if (match) onCategory(match.key);
    },
    [categories, onCategory],
  );

  const bars = useMemo(
    () => ({
      grid: { top: 8, left: 8, right: 28, bottom: 8, containLabel: true },
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      xAxis: { type: "value", splitLine: { lineStyle: { color: "#e7edf6" } } },
      yAxis: {
        type: "category",
        inverse: true,
        data: categories.map((row) => row.name),
        axisLine: { show: false },
        axisTick: { show: false },
      },
      series: LEVELS.map((level) => ({
        name: level,
        type: "bar",
        stack: "severity",
        barWidth: 14,
        itemStyle: { color: TONE[level] },
        data: categories.map((row) => row.severities[level] || 0),
      })),
    }),
    [categories],
  );

  return (
    <>
      <div className="inspect-stats">
        {(
          [
            [t("Politikalar", "Policies"), payload?.total_policies, "findings", "policies"],
            [t("Arayüzler", "Interfaces"), payload?.total_interfaces, "interfaces", "interfaces"],
            [
              t("Güvenlik bölgeleri", "Security zones"),
              payload?.total_zones,
              "zones",
              "zones",
            ],
            [t("Rotalar", "Routes"), payload?.total_routes, "ruleset", "routes"],
            [t("Kullanıcılar", "Users"), payload?.total_users, "users", "users"],
            ["VPN", payload?.total_vpn_tunnels, "vpn", "vpn"],
          ] as [string, number | undefined, string, MarkName][]
        ).map(([label, value, section, mark]) => (
          <button
            key={String(label)}
            type="button"
            className="card inspect-stat"
            onClick={() => onSection(String(section))}
          >
            <span className="inspect-stat-head">
              <Mark name={mark} size={27} />
              <small>{label}</small>
            </span>
            <strong>{value ?? "—"}</strong>
          </button>
        ))}
      </div>
      <div className="inspect-grid">
        <section className="card">
          <div className="row">
            <CardHeading mark="risk">{t("Cihaz risk puanı", "Device risk score")}</CardHeading>
            <span className={"tag tone-" + copy.tone}>{copy.level}</span>
          </div>
          <Chart className="gauge" options={gauge} />
          <p className="score-line">
            <b>{risk.toFixed(1)}</b>
            <small> / 100</small>
          </p>
          <p>{copy.text}</p>
        </section>
        <section className="card">
          <div className="row">
            <CardHeading mark="findings">{t("Öneme göre bulgular", "Findings by severity")}</CardHeading>
            <button type="button" className="plain" onClick={() => onSection("findings")}>
              {t("Tümünü gör", "View all")}
            </button>
          </div>
          <div className="donut-row">
            <div className="donut-wrap">
              <Chart
                className="donut"
                options={donut}
                onPick={pickSeverity}
              />
              <div className="donut-center">
                <strong>{total}</strong>
                <small>{t("Bulgu", "Findings")}</small>
              </div>
            </div>
            <div className="legend">
              {LEVELS.map((level) => {
                const count = counts[level] || 0;
                const share = total ? ((100 * count) / total).toFixed(1) : "0.0";
                return (
                  <button
                    key={level}
                    type="button"
                    className="legend-item"
                    disabled={!count}
                    onClick={() => onSeverity(level)}
                  >
                    <i style={{ background: TONE[level] }} />
                    <span>{level}</span>
                    <b>{count}</b>
                    <small>{share}%</small>
                  </button>
                );
              })}
            </div>
          </div>
        </section>
      </div>
      <div className="inspect-grid">
        <section className="card">
          <div className="row">
            <CardHeading mark="findings">{t("Kategoriye göre bulgular", "Findings by category")}</CardHeading>
            <small>
              {categories.length} {t("kategori", "categories")}
            </small>
          </div>
          {categories.length ? (
            <Chart
              className="bars"
              options={bars}
              onPick={pickCategory}
            />
          ) : (
            <p>{t("Kategori dağılımı yok.", "No category distribution.")}</p>
          )}
          <div className="chip-row">
            {LEVELS.map((level) => (
              <span key={level} className="chip">
                <i style={{ background: TONE[level] }} />
                {level}
              </span>
            ))}
          </div>
        </section>
        <section className="card">
          <CardHeading mark="coverage">{t("Değerlendirme metrikleri", "Assessment metrics")}</CardHeading>
          <Meter label={t("CIS uyumu", "CIS compliance")} value={cis} tone={cis != null && cis < 50 ? "red" : "blue"} />
          <Meter
            label={t("Kontrol düzlemi", "Control plane")}
            value={hardening}
            tone={hardening != null && hardening < 50 ? "red" : "mint"}
          />
          <Meter
            label={t("Kapsam", "Coverage")}
            value={coverage}
            tone={coverage != null && coverage < 50 ? "red" : "blue"}
          />
          <Meter
            label={t("Segmentasyon etkinliği", "Segmentation effectiveness")}
            value={segmentation}
            tone={segmentation != null && segmentation < 70 ? "amber" : "mint"}
          />
          <div className="pair">
            <button type="button" className="pair-card" onClick={() => onSection("paths")}>
              <strong>{paths.length}</strong>
              <small>{t("Saldırı yolu", "Attack paths")}</small>
            </button>
            <button type="button" className="pair-card" onClick={() => onSection("hardening")}>
              <strong>{payload?.hardening?.failed ?? "—"}</strong>
              <small>{t("Başarısız kontrol", "Failed controls")}</small>
            </button>
            <button type="button" className="pair-card" onClick={() => onSection("coverage")}>
              <strong>{payload?.coverage?.failed ?? "—"}</strong>
              <small>{t("Kapsam açığı", "Coverage gaps")}</small>
            </button>
          </div>
          {!!insights.length && (
            <>
              <h3>{t("Öne çıkan gözlemler", "Key observations")}</h3>
              <ul className="insights">
                {insights.map((item) => (
                  <li key={item.message}>
                    <span>{item.message}</span>
                    <b>{item.count}</b>
                  </li>
                ))}
              </ul>
            </>
          )}
        </section>
      </div>
    </>
  );
}

export function FindingCard({
  t,
  labels,
  finding,
  open,
  onToggle,
  task,
  readonly,
  onSave,
}: {
  t: Translate;
  labels: Labels;
  finding: Finding;
  open: boolean;
  onToggle: () => void;
  task?: { id: number; owner: string; status: string; due: string; version: number };
  readonly?: boolean;
  onSave?: (task: { id: number; owner: string; status: string; due: string; version: number }) => void;
}) {
  const tactics =
    finding.mitre_tactics && finding.mitre_tactics.length
      ? finding.mitre_tactics
      : Array.from(
          new Set((finding.mitre || []).flatMap((item) => MITRE_TECHNIQUES[item]?.[1] || [])),
        );
  return (
    <article className={"finding-card sev-" + finding.severity}>
      <div className="finding-top">
        <span className={"sev-badge " + finding.severity}>{finding.severity}</span>
        <strong className="risk-pill">{Number(finding.risk_score ?? 0).toFixed(1)}</strong>
        <small>{finding.id}</small>
        <span className="finding-policies">
          {t("Etkilenen politikalar", "Affected policies")}: {text(finding.affected_policies)}
        </span>
      </div>
      <button type="button" className="link finding-title" onClick={onToggle}>
        {finding.title}
      </button>
      <p>{finding.description}</p>
      <div className="chip-row">
        <span className="chip">{labels[finding.category] || finding.category}</span>
        {(finding.affected_zones || []).map((zone) => (
          <span key={zone} className="chip">
            {zone}
          </span>
        ))}
      </div>
      {finding.remediation && (
        <p className="remedy">
          <b>{t("Önerilen işlem", "Recommended action")}:</b> {finding.remediation}
        </p>
      )}
      {((finding.mitre && finding.mitre.length > 0) || tactics.length > 0) && (
        <div className="mitre-row">
          <small>{t("MITRE ATT&CK", "MITRE ATT&CK")}</small>
          {finding.mitre?.map((item) => (
            <a
              key={item}
              className="chip mitre-link"
              href={techniqueUrl(item)}
              target="_blank"
              rel="noopener noreferrer"
              title={MITRE_TECHNIQUES[item]?.[0] || item}
            >
              {item} {MITRE_TECHNIQUES[item]?.[0] || ""}
            </a>
          ))}
          {tactics.map((item) => (
            <a
              key={item}
              className="chip tactic-link"
              href={tacticUrl(item)}
              target="_blank"
              rel="noopener noreferrer"
              title={MITRE_TACTICS[item] || item}
            >
              {item} {MITRE_TACTICS[item] || ""}
            </a>
          ))}
        </div>
      )}
      {open && (
        <div className="finding-detail">
          <p>
            <b>{t("Bölgeler", "Zones")}</b> {text(finding.affected_zones)}
          </p>
          {finding.details && Object.keys(finding.details).length > 0 && (
            <dl className="detail-list">
              {Object.entries(finding.details).map(([key, value]) => (
                <React.Fragment key={key}>
                  <dt>{key}</dt>
                  <dd>
                    {Array.isArray(value) ? (
                      <span className="chip-row">
                        {value.map((item, index) => (
                          <span key={index} className="chip">
                            {typeof item === "object" ? text(item) : String(item)}
                          </span>
                        ))}
                      </span>
                    ) : value && typeof value === "object" ? (
                      <dl className="detail-list">
                        {Object.entries(value as Record<string, unknown>).map(([inner, nested]) => (
                          <React.Fragment key={inner}>
                            <dt>{inner}</dt>
                            <dd>{text(nested)}</dd>
                          </React.Fragment>
                        ))}
                      </dl>
                    ) : (
                      text(value)
                    )}
                  </dd>
                </React.Fragment>
              ))}
            </dl>
          )}
          {task && !readonly && onSave && (
            <form
              className="task-edit"
              onSubmit={(event) => {
                event.preventDefault();
                const data = new FormData(event.currentTarget);
                onSave({
                  id: task.id,
                  owner: String(data.get("owner") || ""),
                  status: String(data.get("status") || "open"),
                  due: String(data.get("due") || ""),
                  version: task.version,
                });
              }}
            >
              <label>
                {t("Sahip", "Owner")}
                <input name="owner" defaultValue={task.owner} maxLength={100} />
              </label>
              <label>
                {t("Durum", "Status")}
                <select name="status" defaultValue={task.status}>
                  <option value="open">{t("Açık", "Open")}</option>
                  <option value="progress">{t("Devam ediyor", "In progress")}</option>
                  <option value="closed">{t("Kapalı", "Closed")}</option>
                </select>
              </label>
              <label>
                {t("Son tarih", "Due")}
                <input name="due" type="date" defaultValue={task.due || ""} />
              </label>
              <button type="submit">{t("Kaydet", "Save")}</button>
            </form>
          )}
        </div>
      )}
    </article>
  );
}

export function PathBoard({ t, payload }: { t: Translate; payload: any }) {
  const paths = pathsOf(payload);
  const derived = paths.some((path: any) => path.derived);
  const internet = paths.filter((path: any) => path.is_internet_originating).length;
  const scores = useMemo(
    () => ({
      grid: { top: 16, left: 36, right: 16, bottom: 28 },
      tooltip: { trigger: "axis" },
      xAxis: {
        type: "category",
        data: paths.slice(0, 16).map((path: any) => path.id),
        axisLabel: { rotate: 35, fontSize: 10 },
      },
      yAxis: { type: "value", max: 100, splitLine: { lineStyle: { color: "#e7edf6" } } },
      series: [
        {
          type: "bar",
          data: paths.slice(0, 16).map((path: any) => ({
            value: path.risk_score,
            itemStyle: { color: path.risk_score >= 70 ? TONE.critical : path.risk_score >= 40 ? TONE.high : TONE.medium },
          })),
        },
      ],
    }),
    [paths],
  );
  const topology = payload?.topology || {};
  const graph = useMemo(() => {
    const nodes = (topology.nodes || payload?.zones || []).map((node: any) => ({
      name: node.name,
      symbolSize: 18 + Math.round(Number(node.trust_level || 0) / 8),
      itemStyle: { color: Number(node.trust_level || 0) <= 20 ? TONE.high : "#275ddc" },
      value: node.trust_level,
    }));
    const links = (topology.edges || []).map((edge: any) => ({
      source: edge.source,
      target: edge.target,
    }));
    return {
      tooltip: { formatter: (item: any) => item.data?.name || `${item.data?.source} → ${item.data?.target}` },
      series: [
        {
          type: "graph",
          layout: "force",
          roam: true,
          draggable: true,
          label: { show: true, fontSize: 10 },
          force: { repulsion: 180, edgeLength: 80 },
          data: nodes,
          links,
          lineStyle: { color: "#9bb0cc" },
        },
      ],
    };
  }, [payload, topology]);
  if (!paths.length && !(topology.nodes || []).length)
    return <section className="card">{t("Saldırı yolu yok.", "No attack paths.")}</section>;
  return (
    <>
      {!!(topology.nodes || payload?.zones || []).length && (
        <section className="card">
          <CardHeading mark="network">{t("Ağ topolojisi", "Network topology")}</CardHeading>
          <p>
            {t(
              "Düğümler bölgeleri, çizgiler politika geçişlerini gösterir. Yakınlaştırıp sürükleyebilirsiniz.",
              "Nodes are zones and lines are policy transitions. Zoom and drag to inspect.",
            )}
          </p>
          <Chart className="topology" options={graph} />
        </section>
      )}
      {!paths.length && <section className="card">{t("Saldırı yolu yok.", "No attack paths.")}</section>}
      {!!paths.length && derived && (
        <p className="notice">
          {t(
            "Kayıtlı saldırı yolu yok. Bölgeler arası bağlantılar, güven ihlalleri ve geçişli erişim gösteriliyor.",
            "No stored attack paths. Zone connections, trust violations, and transitive access are shown.",
          )}
        </p>
      )}
      {!!paths.length && (
      <>
      <div className="inspect-stats">
        <div className="card inspect-stat">
          <small>{t("Yol", "Paths")}</small>
          <strong>{paths.length}</strong>
        </div>
        <div className="card inspect-stat">
          <small>{t("İnternet kaynaklı", "Internet originating")}</small>
          <strong>{internet}</strong>
        </div>
        <div className="card inspect-stat">
          <small>{t("En yüksek risk", "Highest risk")}</small>
          <strong>{Math.max(...paths.map((path: any) => Number(path.risk_score || 0))).toFixed(1)}</strong>
        </div>
      </div>
      <section className="card">
        <CardHeading mark="nextgen">{t("Yol risk puanları", "Path risk scores")}</CardHeading>
        <Chart options={scores} />
      </section>
      {paths.map((path: any) => (
        <article key={path.id} className="card path-card">
          <div className="row">
            <h3>
              {path.id} · {path.start_zone} → {path.end_zone}
            </h3>
            <span className={"tag " + (path.risk_score >= 70 ? "red" : "")}>{path.risk_score}</span>
          </div>
          <p>
            {t("Güven kazancı", "Trust gain")}: {path.total_trust_gain} ·{" "}
            {path.is_internet_originating ? t("İnternet kaynaklı", "Internet originating") : t("İç kaynaklı", "Internal")}
          </p>
          <div className="path-flow">
            {(path.hops || []).map((hop: any, index: number) => (
              <React.Fragment key={index}>
                <span className="zone-chip">{hop.source_zone}</span>
                <span className="path-arrow">→</span>
              </React.Fragment>
            ))}
            <span className="zone-chip">{path.end_zone}</span>
          </div>
          <details>
            <summary>{t("Politika zinciri", "Policy chain")}</summary>
            <div className="scroll">
              <table>
                <thead>
                  <tr>
                    {[t("Kaynak", "Source"), t("Hedef", "Destination"), t("Politika", "Policy"), t("Servis", "Services"), "Δ"].map(
                      (heading) => (
                        <th key={heading}>{heading}</th>
                      ),
                    )}
                  </tr>
                </thead>
                <tbody>
                  {(path.hops || []).map((hop: any, index: number) => (
                    <tr key={index}>
                      <td>{hop.source_zone}</td>
                      <td>{hop.destination_zone}</td>
                      <td>{hop.policy_id}</td>
                      <td>{text(hop.services)}</td>
                      <td>{hop.trust_delta}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </details>
        </article>
      ))}
      </>
      )}
    </>
  );
}

export function ExposureBoard({ t, payload }: { t: Translate; payload: any }) {
  const matrix = payload?.zone_exposure_matrix || {};
  const unused = new Set(payload?.unused_zones || []);
  const [showUnused, setShowUnused] = useState(false);
  const names = [...new Set([...Object.keys(matrix), ...Object.values(matrix).flatMap((row: any) => Object.keys(row || {}))])]
    .filter((name) => showUnused || !unused.has(name))
    .sort();
  const [picked, setPicked] = useState<{ from: string; to: string; services: string[] } | null>(null);
  const pairs = names.flatMap((from) =>
    names.flatMap((to) => {
      const services = Array.isArray(matrix[from]?.[to]) ? matrix[from][to] : [];
      return services.length ? [{ from, to, services }] : [];
    }),
  );
  if (!names.length) return <section className="card">{t("Maruziyet matrisi yok.", "No exposure matrix.")}</section>;
  const pick = (from: string, to: string) => {
    const services = Array.isArray(matrix[from]?.[to]) ? matrix[from][to] : [];
    setPicked({ from, to, services });
  };
  return (
    <section className="card">
      <CardHeading mark="targets">{t("Bölgeler arası maruziyet matrisi", "Zone-to-zone exposure matrix")}</CardHeading>
      <p>
        {t("Aktif bölgeler:", "Active zones:")} {text(payload?.active_zones)}
      </p>
      <p>
        {t(
          "Hücreye veya listedeki çifte tıklayın. Sayı kayıtlı servis adedidir. Yeşil 1–3, turuncu 4–8, kırmızı 9 ve üzeri.",
          "Click a cell or a listed pair. Values are recorded service counts. Green 1–3, orange 4–8, red 9 or more.",
        )}
      </p>
      {!!unused.size && (
        <label className="check">
          <input type="checkbox" checked={showUnused} onChange={(e) => setShowUnused(e.target.checked)} />
          {t("Kullanılmayan bölgeleri göster", "Show unused zones")} ({unused.size})
        </label>
      )}
      {picked && (
        <p className="notice">
          {picked.from} → {picked.to}: {picked.services.length ? picked.services.join(", ") : t("Kayıtlı servis yok", "No services recorded")}
        </p>
      )}
      {!!pairs.length && (
        <div className="pair-list">
          {pairs.map((pair) => (
            <button
              key={pair.from + ">" + pair.to}
              type="button"
              className={"pair-pick" + (picked?.from === pair.from && picked?.to === pair.to ? " selected" : "")}
              onClick={() => pick(pair.from, pair.to)}
            >
              <strong>
                {pair.from} → {pair.to}
              </strong>
              <small>
                {pair.services.length} · {pair.services.slice(0, 4).join(", ")}
              </small>
            </button>
          ))}
        </div>
      )}
      <div className="heatmap-wrap">
        <table className="heatmap">
          <thead>
            <tr>
              <th>{t("Kaynak \\ Hedef", "From \\ To")}</th>
              {names.map((name) => (
                <th key={name}>
                  <button type="button" className="heat-head" onClick={() => pick(picked?.from || names[0], name)}>
                    {name}
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {names.map((source) => (
              <tr key={source}>
                <th>
                  <button type="button" className="heat-head" onClick={() => pick(source, picked?.to || names[0])}>
                    {source}
                  </button>
                </th>
                {names.map((target) => {
                  const services = Array.isArray(matrix[source]?.[target]) ? matrix[source][target] : [];
                  const count = services.length;
                  const tone = count === 0 ? "zero" : count <= 3 ? "low" : count <= 8 ? "med" : "high";
                  const selected = picked?.from === source && picked?.to === target;
                  return (
                    <td key={target}>
                      <button
                        type="button"
                        className={"heat " + tone + (selected ? " picked" : "")}
                        title={count ? services.join(", ") : t("Kayıtlı servis yok", "No services recorded")}
                        onClick={() => pick(source, target)}
                      >
                        {count}
                      </button>
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export function ZoneBoard({
  t,
  payload,
  onFindings,
}: {
  t: Translate;
  payload: any;
  onFindings?: (zone: string) => void;
}) {
  const zones = payload?.zones || [];
  const [picked, setPicked] = useState("");
  const detailRef = useRef<HTMLElement>(null);
  useEffect(() => {
    if (picked) detailRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  }, [picked]);
  const chart = useMemo(
    () => ({
      grid: { top: 16, left: 36, right: 16, bottom: 40 },
      tooltip: { trigger: "axis" },
      xAxis: { type: "category", data: zones.map((zone: any) => zone.name), axisLabel: { rotate: 30 } },
      yAxis: { type: "value", max: 100, splitLine: { lineStyle: { color: "#e7edf6" } } },
      series: [{ type: "bar", data: zones.map((zone: any) => zone.trust_level), itemStyle: { color: "#275ddc" } }],
    }),
    [zones],
  );
  const zone = zones.find((item: any) => item.name === picked);
  const matrix = payload?.zone_exposure_matrix || {};
  const outbound = Object.entries(matrix[picked] || {}).filter(([, services]) => Array.isArray(services) && services.length);
  const inbound = Object.entries(matrix).flatMap(([source, row]: [string, any]) => {
    const services = row?.[picked];
    return Array.isArray(services) && services.length ? [[source, services] as const] : [];
  });
  const related = findingsOf(payload).filter((finding) => (finding.affected_zones || []).includes(picked));
  const relatedPaths = pathsOf(payload).filter((path: any) => path.start_zone === picked || path.end_zone === picked);
  return (
    <>
      <section className="card">
        <CardHeading mark="coverage">{t("Bölge güven seviyeleri", "Zone trust levels")}</CardHeading>
        {zones.length ? (
          <Chart options={chart} onPick={(params) => setPicked(String(params.name || ""))} />
        ) : (
          <p>{t("Bölge yok.", "No zones.")}</p>
        )}
      </section>
      {zone && (
        <section className="card zone-detail" ref={detailRef}>
          <div className="row">
            <h2>
              {zone.name} · {zone.trust_level}
            </h2>
            {onFindings && (
              <button type="button" className="plain" onClick={() => onFindings(zone.name)}>
                {t("Bulguları aç", "Open findings")}
              </button>
            )}
          </div>
          <div className="detail-grid">
            <div>
              <small>{t("Arayüzler", "Interfaces")}</small>
              <strong>{text(zone.interfaces)}</strong>
            </div>
            <div>
              <small>{t("Giden bağlantı", "Outbound")}</small>
              <strong>{outbound.length}</strong>
            </div>
            <div>
              <small>{t("Gelen bağlantı", "Inbound")}</small>
              <strong>{inbound.length}</strong>
            </div>
            <div>
              <small>{t("Bulgu", "Findings")}</small>
              <strong>{related.length}</strong>
            </div>
          </div>
          {!!outbound.length && (
            <>
              <h3>{t("Giden maruziyet", "Outbound exposure")}</h3>
              <ul className="insights">
                {outbound.map(([target, services]) => (
                  <li key={String(target)}>
                    <span>
                      {zone.name} → {target}
                    </span>
                    <b>{text(services)}</b>
                  </li>
                ))}
              </ul>
            </>
          )}
          {!!inbound.length && (
            <>
              <h3>{t("Gelen maruziyet", "Inbound exposure")}</h3>
              <ul className="insights">
                {inbound.map(([source, services]) => (
                  <li key={String(source)}>
                    <span>
                      {source} → {zone.name}
                    </span>
                    <b>{text(services)}</b>
                  </li>
                ))}
              </ul>
            </>
          )}
          {!!relatedPaths.length && (
            <>
              <h3>{t("İlgili yollar", "Related paths")}</h3>
              <ul className="insights">
                {relatedPaths.slice(0, 12).map((path: any) => (
                  <li key={path.id}>
                    <span>
                      {path.id} · {path.start_zone} → {path.end_zone}
                    </span>
                    <b>{Number(path.risk_score || 0).toFixed(1)}</b>
                  </li>
                ))}
              </ul>
            </>
          )}
          {!!related.length && (
            <>
              <h3>{t("İlgili bulgular", "Related findings")}</h3>
              <ul className="insights">
                {related.slice(0, 12).map((finding) => (
                  <li key={finding.id}>
                    <span>{finding.title}</span>
                    <b>{finding.severity}</b>
                  </li>
                ))}
              </ul>
            </>
          )}
        </section>
      )}
      <section className="card">
        <div className="zone-grid">
          {zones.map((item: any) => (
            <button
              key={item.name}
              type="button"
              className={"zone-card" + (picked === item.name ? " selected" : "")}
              onClick={() => setPicked(item.name)}
            >
              <div className="row">
                <h3>{item.name}</h3>
                <span className="tag">{item.trust_level}</span>
              </div>
              <Meter label={t("Güven", "Trust")} value={Number(item.trust_level)} tone="blue" />
              <p>{text(item.interfaces)}</p>
            </button>
          ))}
        </div>
      </section>
    </>
  );
}

export function InterfaceBoard({ t, payload }: { t: Translate; payload: any }) {
  const rows = payload?.interfaces || [];
  const types = [...new Set(rows.map((item: any) => item.type || "—"))];
  const chart = useMemo(
    () => ({
      tooltip: { trigger: "item" },
      series: [
        {
          type: "pie",
          radius: ["46%", "70%"],
          data: types.map((type) => ({
            name: String(type),
            value: rows.filter((item: any) => (item.type || "—") === type).length,
          })),
        },
      ],
    }),
    [rows, types],
  );
  return (
    <>
      <section className="card">
        <CardHeading mark="network">{t("Arayüz türleri", "Interface types")}</CardHeading>
        {rows.length ? <Chart className="donut" options={chart} /> : <p>{t("Arayüz yok.", "No interfaces.")}</p>}
      </section>
      <section className="card">
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[t("Ad", "Name"), t("Bölge", "Zone"), "IP", t("Tür", "Type"), t("Açıklama", "Description")].map((heading) => (
                  <th key={heading}>{heading}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((item: any) => (
                <tr key={item.name}>
                  <td>{item.name}</td>
                  <td>
                    <span className="chip">{item.zone}</span>
                  </td>
                  <td>{item.ip}</td>
                  <td>{item.type}</td>
                  <td>{item.description || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}

export function UserBoard({ t, payload }: { t: Translate; payload: any }) {
  const admins = payload?.admin_users || [];
  const users = payload?.users || [];
  const groups = payload?.user_groups || [];
  const system = payload?.coverage?.system || {};
  const passwordPolicy =
    system.password_policy || {
      configured: false,
      enabled: false,
      min_length: 0,
      min_upper: 0,
      min_lower: 0,
      min_number: 0,
      min_non_alphanumeric: 0,
      complexity: Boolean(system.password_complexity),
      expire_enabled: Number(system.password_expire_days || 0) > 0,
      expire_days: Number(system.password_expire_days || 0),
    };
  const effectivePolicy = (user: any) =>
    user.password_policy ||
    (passwordPolicy.enabled ? t("Sistem politikası", "System policy") : "—");
  const withMfa = admins.filter((user: any) => user.two_factor).length;
  const chart = useMemo(
    () => ({
      tooltip: { trigger: "item" },
      series: [
        {
          type: "pie",
          radius: ["50%", "72%"],
          data: [
            { name: "MFA", value: withMfa, itemStyle: { color: "#0ca78b" } },
            { name: t("MFA yok", "No MFA"), value: Math.max(0, admins.length - withMfa), itemStyle: { color: "#e9485e" } },
          ],
        },
      ],
    }),
    [admins.length, withMfa, t],
  );
  return (
    <>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="accounts">{t("Yönetici MFA durumu", "Administrator MFA status")}</CardHeading>
          <Chart className="donut" options={chart} />
        </section>
        <section className="card">
          <div className="inspect-stats compact">
            <div className="inspect-stat">
              <small>{t("Yöneticiler", "Administrators")}</small>
              <strong>{admins.length}</strong>
            </div>
            <div className="inspect-stat">
              <small>{t("Kullanıcılar", "Users")}</small>
              <strong>{users.length}</strong>
            </div>
            <div className="inspect-stat">
              <small>{t("Gruplar", "Groups")}</small>
              <strong>{groups.length}</strong>
            </div>
          </div>
        </section>
      </div>
      <section className="card">
        <h2>
          <span className="heading-with-mark">
            <Mark name="password" size={24} />
            {t("Parola politikası", "Password policy")}
          </span>
        </h2>
        <p>
          {!passwordPolicy.configured
            ? t(
                "Yedekte system password-policy bölümü yok; varsayılan kurallar geçerlidir.",
                "The backup has no system password-policy section; default rules apply.",
              )
            : passwordPolicy.enabled
              ? t("Sistem parola politikası etkin.", "System password policy is enabled.")
              : t("Sistem parola politikası devre dışı.", "System password policy is disabled.")}
        </p>
        <div className="detail-grid compact">
          <div>
            <small>{t("Durum", "Status")}</small>
            <strong>
              <span className={"tag " + (passwordPolicy.enabled ? "green" : "red")}>
                {passwordPolicy.enabled ? t("Etkin", "Enabled") : t("Kapalı", "Disabled")}
              </span>
            </strong>
          </div>
          <div>
            <small>{t("Asgari uzunluk", "Minimum length")}</small>
            <strong>{passwordPolicy.min_length ?? 0}</strong>
          </div>
          <div>
            <small>{t("Büyük harf", "Upper case")}</small>
            <strong>{passwordPolicy.min_upper ?? 0}</strong>
          </div>
          <div>
            <small>{t("Küçük harf", "Lower case")}</small>
            <strong>{passwordPolicy.min_lower ?? 0}</strong>
          </div>
          <div>
            <small>{t("Rakam", "Number")}</small>
            <strong>{passwordPolicy.min_number ?? 0}</strong>
          </div>
          <div>
            <small>{t("Özel karakter", "Special character")}</small>
            <strong>{passwordPolicy.min_non_alphanumeric ?? 0}</strong>
          </div>
          <div>
            <small>{t("Karmaşıklık", "Complexity")}</small>
            <strong>{passwordPolicy.complexity ? t("Var", "Yes") : t("Yok", "No")}</strong>
          </div>
          <div>
            <small>{t("Geçerlilik", "Expiry")}</small>
            <strong>
              {passwordPolicy.expire_enabled
                ? t(`${passwordPolicy.expire_days} gün`, `${passwordPolicy.expire_days} days`)
                : t("Kapalı", "Off")}
            </strong>
          </div>
          <div>
            <small>{t("Kullanıcıya özel politika", "Per-user policy")}</small>
            <strong>{users.filter((item: any) => item.password_policy).length}</strong>
          </div>
        </div>
      </section>
      <section className="card">
        <h3>{t("Yöneticiler", "Administrators")}</h3>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[t("Ad", "Name"), "MFA", t("Yöntem", "Method"), t("Durum", "Status"), t("Parola politikası", "Password policy")].map((heading) => (
                  <th key={heading}>{heading}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {admins.map((user: any) => (
                <tr key={user.name}>
                  <td>{user.name}</td>
                  <td>
                    <span className={"tag " + (user.two_factor ? "green" : "red")}>
                      {user.two_factor ? t("Var", "Yes") : t("Yok", "No")}
                    </span>
                  </td>
                  <td>{user.two_factor_method || "—"}</td>
                  <td>{user.status}</td>
                  <td>{effectivePolicy(user)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <h3>{t("Kullanıcılar", "Users")}</h3>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[t("Ad", "Name"), t("Tür", "Type"), t("Rol", "Role"), "MFA", t("E-posta", "Email"), t("Durum", "Status"), t("Parola politikası", "Password policy"), t("VPN erişimi", "VPN access")].map((heading) => (
                  <th key={heading}>{heading}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {users.length ? users.map((user: any) => (
                <tr key={user.name}>
                  <td>{user.name}</td>
                  <td>{user.type}</td>
                  <td>{user.role}</td>
                  <td>{user.two_factor ? t("Var", "Yes") : t("Yok", "No")}</td>
                  <td>{user.email || "—"}</td>
                  <td>{user.status}</td>
                  <td>{effectivePolicy(user)}</td>
                  <td>{user.vpn_access ? t("Var", "Yes") : t("Yok", "No")}</td>
                </tr>
              )) : (
                <tr>
                  <td colSpan={8}>{t("Kullanıcı yok.", "No users.")}</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        <h3>{t("Gruplar", "Groups")}</h3>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[t("Ad", "Name"), t("Üyeler", "Members")].map((heading) => (
                  <th key={heading}>{heading}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {groups.map((group: any) => (
                <tr key={group.name}>
                  <td>{group.name}</td>
                  <td>{text(group.members || group.member)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}

export function VpnBoard({ t, payload }: { t: Translate; payload: any }) {
  const tunnels = payload?.vpn_tunnels || [];
  const weak = tunnels.filter((tunnel: any) => tunnel.has_weak_crypto).length;
  const pfs = tunnels.filter((tunnel: any) => tunnel.has_pfs).length;
  const split = tunnels.filter((tunnel: any) => tunnel.split_tunnelling).length;
  const chart = useMemo(
    () => ({
      tooltip: { trigger: "item" },
      series: [
        {
          type: "pie",
          radius: ["48%", "72%"],
          data: [
            { name: "PFS", value: pfs, itemStyle: { color: "#0ca78b" } },
            { name: t("PFS yok", "No PFS"), value: Math.max(0, tunnels.length - pfs), itemStyle: { color: "#e9485e" } },
            { name: t("Zayıf şifre", "Weak crypto"), value: weak, itemStyle: { color: "#fa8737" } },
            { name: t("Bölünmüş tünel", "Split tunnel"), value: split, itemStyle: { color: "#efbc31" } },
          ],
        },
      ],
    }),
    [pfs, split, t, tunnels.length, weak],
  );
  return (
    <>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="password">{t("VPN duruşu", "VPN posture")}</CardHeading>
          {tunnels.length ? <Chart className="donut" options={chart} /> : <p>{t("Tünel yok.", "No tunnels.")}</p>}
        </section>
        <section className="card">
          <div className="inspect-stats compact">
            <div className="inspect-stat">
              <small>{t("Tünel", "Tunnels")}</small>
              <strong>{tunnels.length}</strong>
            </div>
            <div className="inspect-stat">
              <small>PFS</small>
              <strong>
                {pfs}/{tunnels.length || 0}
              </strong>
            </div>
            <div className="inspect-stat">
              <small>{t("Zayıf şifre", "Weak crypto")}</small>
              <strong>{weak}</strong>
            </div>
          </div>
        </section>
      </div>
      <section className="card">
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[
                  t("Ad", "Name"),
                  t("Tür", "Type"),
                  t("Uzak", "Remote"),
                  "IKE",
                  "DH",
                  t("Faz 1", "Phase 1"),
                  t("Faz 2", "Phase 2"),
                  "PFS",
                  t("Şifre", "Crypto"),
                  t("Kimlik doğrulama", "Authentication"),
                  "DPD",
                  t("Kaynak / hedef ağ", "Source / destination subnet"),
                  t("SSL portal", "SSL portal"),
                  t("Bölünmüş ağlar", "Split networks"),
                ].map((heading) => (
                  <th key={heading}>{heading}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {tunnels.map((tunnel: any) => (
                <tr key={tunnel.name}>
                  <td>{tunnel.name}</td>
                  <td>{tunnel.type}</td>
                  <td>{tunnel.remote_gateway || "—"}</td>
                  <td>{tunnel.ike_version || "—"}</td>
                  <td>{text(tunnel.phase1_dh_group)}</td>
                  <td>{text([...(tunnel.phase1_encryption || []), ...(tunnel.phase1_hash || [])])}</td>
                  <td>{text([...(tunnel.phase2_encryption || []), ...(tunnel.phase2_hash || [])])}</td>
                  <td>
                    <span className={"tag " + (tunnel.has_pfs ? "green" : "red")}>
                      {tunnel.has_pfs ? t("Var", "Yes") : t("Yok", "No")}
                    </span>
                  </td>
                  <td>
                    <span className={"tag " + (tunnel.has_weak_crypto ? "red" : "green")}>
                      {tunnel.has_weak_crypto ? t("Zayıf", "Weak") : t("Uygun", "OK")}
                    </span>
                  </td>
                  <td>{tunnel.phase1_auth || "—"}</td>
                  <td>{tunnel.dpd || "—"}</td>
                  <td>{text([tunnel.src_subnet, tunnel.dst_subnet].filter(Boolean))}</td>
                  <td>{tunnel.sslvpn_portal || tunnel.sslvpn_realm || "—"}</td>
                  <td>{text(tunnel.split_tunnelling_networks)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}

export function CisBoard({ t, payload }: { t: Translate; payload: any }) {
  const findings = findingsOf(payload).filter((finding) => finding.category === "cis_benchmark");
  const score = payload?.cis_score == null ? null : Number(payload.cis_score);
  const gauge = useMemo(
    () => ({
      series: [
        {
          type: "gauge",
          min: 0,
          max: 100,
          progress: { show: true, width: 14 },
          axisLine: { lineStyle: { width: 14 } },
          pointer: { show: false },
          axisTick: { show: false },
          splitLine: { show: false },
          axisLabel: { show: false },
          detail: { formatter: "{value}%", fontSize: 26, color: score != null && score < 50 ? "#b72e47" : "#007868" },
          data: [{ value: score ?? 0, itemStyle: { color: score != null && score < 50 ? "#e9485e" : "#13ab91" } }],
        },
      ],
    }),
    [score],
  );
  return (
    <>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="cis">{t("CIS uyum puanı", "CIS compliance score")}</CardHeading>
          <Chart className="gauge" options={gauge} />
          <p>
            {t(
              "CIS FortiGate kıyaslama önerilerine göre sistem ayarları, yönetici erişimi, günlükleme ve ağ servisi sıkılaştırması.",
              "Compliance score based on CIS FortiGate benchmark recommendations covering system settings, administrative access, logging and network service hardening.",
            )}
          </p>
        </section>
        <section className="card">
          <div className="inspect-stats compact">
            <div className="inspect-stat">
              <small>{t("Başarısız kontrol", "Failed checks")}</small>
              <strong>{findings.length}</strong>
            </div>
            <div className="inspect-stat">
              <small>CIS</small>
              <strong>{pct(score)}</strong>
            </div>
          </div>
          <Meter label={t("CIS uyumu", "CIS compliance")} value={score} tone={score != null && score < 50 ? "red" : "mint"} />
        </section>
      </div>
      <section className="card">
        {findings.map((finding) => (
          <article key={finding.id} className="cis-row">
            <div>
              <small>{finding.id}</small>
              <h3>{finding.title}</h3>
              <p>{finding.description}</p>
            </div>
            <span className="tag red">FAIL</span>
            <span className={"sev-badge " + finding.severity}>{finding.severity}</span>
          </article>
        ))}
        {!findings.length && <p>{t("Başarısız CIS kontrolü yok.", "No failed CIS checks.")}</p>}
      </section>
    </>
  );
}

export function NextgenBoard({
  t,
  labels,
  payload,
  findings,
  management,
  onOpenFinding,
}: {
  t: Translate;
  labels?: Labels;
  payload: any;
  findings?: Finding[];
  management?: any;
  onOpenFinding?: (findingId: string) => void;
}) {
  const blast = Object.entries(payload?.blast_radius_map || {}) as [string, any][];
  const lateral = Object.entries(payload?.lateral_movement_scores || {}) as [string, number][];
  const transitive = payload?.transitive_access_pairs || [];
  const implicit = payload?.implicit_trust_findings || [];
  const [selected, setSelected] = useState<Finding | null>(null);
  const nextgenCategories = new Set([
    "implicit_trust",
    "blast_radius",
    "segmentation_drift",
    "transitive_access",
    "behavior_chain",
    "trust_boundary_mismatch",
    "lateral_movement",
    "policy_complexity",
    "intent_behavior_gap",
  ]);
  const nextgenFindings = useMemo(
    () => (findings || findingsOf(payload)).filter((finding) => nextgenCategories.has(finding.category)),
    [findings, payload],
  );
  const ruleRecords = useMemo(() => {
    const map = new Map<string, any>();
    for (const rule of management?.rule_audit?.rules || []) {
      map.set(`${rule.vdom}/${rule.id}`, rule);
      if (!map.has(String(rule.id))) map.set(String(rule.id), rule);
    }
    return map;
  }, [management]);
  const policyRecords = useMemo(() => {
    const map = new Map<string, any>();
    for (const policy of management?.policies || []) {
      map.set(`${policy.vdom}/${policy.id}`, policy);
      if (!map.has(String(policy.id))) map.set(String(policy.id), policy);
    }
    return map;
  }, [management]);
  const selectorLabels: Record<string, string> = {
    srcintf: t("Giriş arayüzü", "Incoming interface"),
    dstintf: t("Çıkış arayüzü", "Outgoing interface"),
    srcaddr: t("Kaynak", "Source"),
    dstaddr: t("Hedef", "Destination"),
    service: t("Servis", "Service"),
  };
  const policyIds = (finding: Finding): string[] => {
    const ids = new Set<string>();
    for (const item of finding.affected_policies || []) ids.add(String(item));
    const details = (finding.details || {}) as Record<string, any>;
    for (const item of details.policies || []) ids.add(String(item));
    for (const item of details.path_policies || []) {
      if (item?.policy_id) ids.add(String(item.policy_id));
    }
    for (const hop of details.hops || []) {
      const raw = String(hop.policy || hop.policy_id || "");
      for (const part of raw.split(",")) {
        if (part.trim()) ids.add(part.trim());
      }
    }
    return [...ids];
  };
  const findingFor = (predicate: (finding: Finding) => boolean) => nextgenFindings.find(predicate);
  const blastChart = useMemo(
    () => ({
      grid: { top: 16, left: 36, right: 16, bottom: 40 },
      tooltip: { trigger: "axis" },
      xAxis: { type: "category", data: blast.map(([zone]) => zone), axisLabel: { rotate: 30 } },
      yAxis: { type: "value", splitLine: { lineStyle: { color: "#e7edf6" } } },
      series: [{ type: "bar", data: blast.map(([, row]) => row.reachable_count), itemStyle: { color: "#fa8737" } }],
    }),
    [blast],
  );
  const lateralChart = useMemo(
    () => ({
      grid: { top: 16, left: 36, right: 16, bottom: 40 },
      tooltip: { trigger: "axis" },
      xAxis: { type: "category", data: lateral.map(([zone]) => zone), axisLabel: { rotate: 30 } },
      yAxis: { type: "value", max: 100, splitLine: { lineStyle: { color: "#e7edf6" } } },
      series: [{ type: "bar", data: lateral.map(([, score]) => score), itemStyle: { color: "#e9485e" } }],
    }),
    [lateral],
  );
  const selectedPolicyIds = selected ? policyIds(selected) : [];
  const selectedDetails = selected?.details || {};
  const detailEntries = Object.entries(selectedDetails).filter(
    ([key]) => !["risk_breakdown", "policies", "path_policies", "hops"].includes(key),
  );
  const selectedTactics =
    selected?.mitre_tactics?.length
      ? selected.mitre_tactics
      : Array.from(
          new Set((selected?.mitre || []).flatMap((item) => MITRE_TECHNIQUES[item]?.[1] || [])),
        );
  const findingForBlast = (zone: string) =>
    findingFor((finding) => finding.id === `BLAST-RADIUS-${zone}`);
  const findingForLateral = (zone: string) =>
    findingFor((finding) => finding.id === `LATERAL-${zone}`);
  const findingForTransitive = (source: string, destination: string) =>
    findingFor(
      (finding) =>
        finding.category === "transitive_access" &&
        finding.affected_zones?.[0] === source &&
        finding.affected_zones?.[1] === destination,
    );
  const findingForImplicit = (item: any) =>
    findingFor((finding) => {
      const details = (finding.details || {}) as Record<string, any>;
      if (item.zone && (finding.affected_zones || []).includes(item.zone)) return true;
      if (item.interface && (details.interface === item.interface || (details.interfaces || []).includes(item.interface))) return true;
      if (item.tunnel && details.tunnel === item.tunnel) return true;
      return false;
    });
  return (
    <>
      <section className="card">
        <div className="row">
          <h2>
            <span className="heading-with-mark">
              <Mark name="nextgen" size={22} />
              {t("İleri analiz", "Advanced analysis")}
            </span>
          </h2>
        </div>
        <Meter
          label={t("Segmentasyon etkinliği", "Segmentation effectiveness")}
          value={payload?.segmentation_effectiveness == null ? null : Number(payload.segmentation_effectiveness) * 100}
        />
        <div className="pair">
          <button
            type="button"
            className="pair-card clickable-card"
            onClick={() => setSelected(findingFor((finding) => finding.category === "transitive_access") || null)}
          >
            <strong>{transitive.length}</strong>
            <small>{t("Geçişli erişim", "Transitive access")}</small>
          </button>
          <button
            type="button"
            className="pair-card clickable-card"
            onClick={() => setSelected(findingFor((finding) => finding.category === "implicit_trust") || null)}
          >
            <strong>{implicit.length}</strong>
            <small>{t("Örtük güven", "Implicit trust")}</small>
          </button>
        </div>
      </section>
      <section className="card">
        <div className="row">
          <h2>{t("İleri analiz bulguları", "Advanced analysis findings")} · {nextgenFindings.length}</h2>
          <small>{t("Detay ve ilgili kurallar için bir bulguya tıklayın.", "Click a finding to inspect its related rules.")}</small>
        </div>
        {!nextgenFindings.length && <p>{t("İleri analiz bulgusu yok.", "No advanced analysis findings.")}</p>}
        <div className="ng-finding-list">
          {nextgenFindings.map((finding) => {
            const ids = policyIds(finding);
            return (
              <button
                type="button"
                key={finding.id}
                className="ng-finding clickable-card"
                onClick={() => setSelected(finding)}
              >
                <span className={"sev-badge " + finding.severity}>{finding.severity}</span>
                <strong>{finding.title}</strong>
                <small>
                  {labels?.[finding.category] || finding.category} · {t("risk", "risk")} {Number(finding.risk_score || 0).toFixed(1)}
                  {ids.length ? ` · ${ids.length} ${t("kural", "rules")}` : ""}
                </small>
              </button>
            );
          })}
        </div>
      </section>
      <div className="inspect-grid">
        <section className="card">
          <h2>{t("Etki alanı", "Blast radius")}</h2>
          {blast.length ? <Chart options={blastChart} /> : <p>{t("Etki alanı verisi yok.", "No blast radius data.")}</p>}
        </section>
        <section className="card">
          <h2>{t("Yanal hareket", "Lateral movement")}</h2>
          {lateral.length ? <Chart options={lateralChart} /> : <p>{t("Yanal hareket puanı yok.", "No lateral movement scores.")}</p>}
        </section>
      </div>
      <section className="card">
        <h3>{t("Etki alanı ayrıntısı", "Blast radius detail")}</h3>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[t("Bölge", "Zone"), t("Erişilen", "Reachable"), t("Hassas", "Sensitive"), t("Güven", "Trust")].map((heading) => (
                  <th key={heading}>{heading}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {blast.map(([zone, row]) => {
                const finding = findingForBlast(zone);
                return (
                  <tr
                    key={zone}
                    className={finding ? "clickable-row" : ""}
                    onClick={() => finding && setSelected(finding)}
                  >
                    <td>{zone}</td>
                    <td>{row.reachable_count}</td>
                    <td>{text(row.sensitive_service_exposure)}</td>
                    <td>{row.trust_level}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <h3>{t("Geçişli erişim", "Transitive access")}</h3>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[t("Kaynak", "Source"), t("Hedef", "Destination"), t("Derinlik", "Depth"), t("Politikalar", "Policies")].map((heading) => (
                  <th key={heading}>{heading}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {transitive.map((row: any, index: number) => {
                const finding = findingForTransitive(row.source, row.destination);
                return (
                  <tr
                    key={index}
                    className={finding ? "clickable-row" : ""}
                    onClick={() => finding && setSelected(finding)}
                  >
                    <td>{row.source}</td>
                    <td>{row.destination}</td>
                    <td>{row.path_depth}</td>
                    <td>{text(row.policies || [])}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <h3>{t("Örtük güven", "Implicit trust")}</h3>
        <div className="chip-row">
          {implicit.map((item: any, index: number) => {
            const finding = findingForImplicit(item);
            return (
              <button
                type="button"
                key={index}
                className={"chip" + (finding ? " clickable-chip" : "")}
                onClick={() => finding && setSelected(finding)}
              >
                {item.type || item.zone || text(item)}
              </button>
            );
          })}
          {!implicit.length && <p>{t("Örtük güven kaydı yok.", "No implicit trust records.")}</p>}
        </div>
      </section>
      <DetailDialog
        open={selected !== null}
        title={selected ? selected.title : ""}
        wide
        onClose={() => setSelected(null)}
      >
        {selected && (
          <>
            <div className="detail-grid compact">
              <div>
                <small>{t("Önem", "Severity")}</small>
                <strong>
                  <span className={"sev-badge " + selected.severity}>{selected.severity}</span>
                </strong>
              </div>
              <div>
                <small>{t("Risk", "Risk")}</small>
                <strong>{Number(selected.risk_score || 0).toFixed(1)}</strong>
              </div>
              <div>
                <small>{t("Kategori", "Category")}</small>
                <strong>{labels?.[selected.category] || selected.category}</strong>
              </div>
              <div>
                <small>{t("Bölgeler", "Zones")}</small>
                <strong>{text(selected.affected_zones)}</strong>
              </div>
              <div>
                <small>{t("Etkilenen kurallar", "Affected rules")}</small>
                <strong>{selectedPolicyIds.length}</strong>
              </div>
              <div>
                <small>ID</small>
                <strong>{selected.id}</strong>
              </div>
            </div>
            <p>{selected.description}</p>
            {selected.remediation && (
              <p className="notice">
                <b>{t("Önerilen işlem", "Recommended action")}:</b> {selected.remediation}
              </p>
            )}
            {((selected.mitre && selected.mitre.length > 0) || selectedTactics.length > 0) && (
              <div className="mitre-row">
                <small>MITRE ATT&CK</small>
                {selected.mitre?.map((item) => (
                  <a
                    key={item}
                    className="chip mitre-link"
                    href={techniqueUrl(item)}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    {item} {MITRE_TECHNIQUES[item]?.[0] || ""}
                  </a>
                ))}
                {selectedTactics.map((item) => (
                  <a
                    key={item}
                    className="chip tactic-link"
                    href={tacticUrl(item)}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    {item} {MITRE_TACTICS[item] || ""}
                  </a>
                ))}
              </div>
            )}
            {!!detailEntries.length && (
              <section>
                <h3>{t("Bulgu ayrıntıları", "Finding details")}</h3>
                <dl className="detail-list">
                  {detailEntries.map(([key, value]) => (
                    <React.Fragment key={key}>
                      <dt>{key}</dt>
                      <dd>{text(value)}</dd>
                    </React.Fragment>
                  ))}
                </dl>
              </section>
            )}
            <section>
              <h3>
                {t("İlgili kurallar", "Related rules")} · {selectedPolicyIds.length}
              </h3>
              {!selectedPolicyIds.length && (
                <p>
                  {t(
                    "Bu bulgu için doğrudan politika bağlantısı kayıtlı değil; ayrıntılar ve bölgeler yukarıda listelenir.",
                    "No direct policy link is recorded for this finding; details and zones are listed above.",
                  )}
                </p>
              )}
              {selectedPolicyIds.map((policyId) => {
                const rule = ruleRecords.get(policyId) || ruleRecords.get(`root/${policyId}`);
                const policy = policyRecords.get(policyId) || policyRecords.get(`root/${policyId}`);
                const paths = ((selected.details || {}) as Record<string, any>).path_policies || [];
                const path = paths.find((item: any) => String(item.policy_id) === policyId);
                return (
                  <article key={policyId} className="rule-detail">
                    <div className="rule-detail-head">
                      <strong>
                        {rule?.vdom || policy?.vdom || "root"} / #{policyId} {rule?.name || policy?.name || path?.policy_name || ""}
                      </strong>
                      {rule?.action && <span className="tag">{rule.action}</span>}
                      {rule && (
                        <span className={"tag " + (rule.enabled ? "green" : "")}>
                          {rule.enabled ? t("Etkin", "Enabled") : t("Devre dışı", "Disabled")}
                        </span>
                      )}
                      {policy?.owner && <span className="chip">{policy.owner}</span>}
                    </div>
                    {rule ? (
                      <>
                        <p className="muted">
                          {t("Sıra", "Position")} {rule.position} · {t("Zamanlama", "Schedule")} {rule.schedule || "—"} ·
                          logtraffic {rule.logging || "—"}
                        </p>
                        <div className="selector-list">
                          {Object.entries(rule.selectors || {}).map(([key, values]: [string, any]) => (
                            <span key={key} className="selector-chip">
                              <small>{selectorLabels[key] || key}</small>
                              <strong>
                                {(rule.negated || []).includes(key) ? "NOT " : ""}
                                {text(values)}
                              </strong>
                            </span>
                          ))}
                        </div>
                        {!!(rule.qualifiers || []).length && (
                          <small>{t("Ek alanlar", "Other fields")}: {text(rule.qualifiers)}</small>
                        )}
                        {!!(rule.checks || []).length && (
                          <div className="chip-row">
                            {(rule.checks || []).map((code: string) => (
                              <span key={code} className="tag orange">
                                {code}
                              </span>
                            ))}
                          </div>
                        )}
                      </>
                    ) : (
                      path && (
                        <p>
                          {path.source} → {path.destination} · {t("Servisler", "Services")}: {text(path.services)}
                        </p>
                      )
                    )}
                    {!rule && !path && (
                      <p className="muted">
                        {t("Kural ayrıntısı bu raporda saklanmamış.", "Rule details are not stored in this report.")}
                      </p>
                    )}
                    {policy && (
                      <small>
                        {t("Sahip", "Owner")}: {policy.owner || "—"} · {t("Onay", "Approval")}: {policy.approved_by || "—"}
                      </small>
                    )}
                  </article>
                );
              })}
            </section>
            {onOpenFinding && (
              <div>
                <button
                  type="button"
                  onClick={() => {
                    const id = selected.id;
                    setSelected(null);
                    onOpenFinding(id);
                  }}
                >
                  {t("Bulgu bölümünde aç", "Open in findings")}
                </button>
              </div>
            )}
          </>
        )}
      </DetailDialog>
    </>
  );
}

export function ManageBoard({ t, labels, management }: { t: Translate; labels: Labels; management: any }) {
  const checks = (management?.policies || []).flatMap((policy: any) => policy.checks || []);
  const grouped = [...new Set(checks)].map((code) => ({
    code: String(code),
    count: checks.filter((item: string) => item === code).length,
  }));
  const certs = management?.certificates || [];
  const certChart = useMemo(
    () => ({
      tooltip: { trigger: "item" },
      series: [
        {
          type: "pie",
          radius: ["48%", "70%"],
          data: [...new Set(certs.map((cert: any) => cert.status || "unknown"))].map((status) => ({
            name: labels[String(status)] || String(status),
            value: certs.filter((cert: any) => (cert.status || "unknown") === status).length,
          })),
        },
      ],
    }),
    [certs, labels],
  );
  const checkChart = useMemo(
    () => ({
      grid: { top: 8, left: 8, right: 20, bottom: 8, containLabel: true },
      xAxis: { type: "value", splitLine: { lineStyle: { color: "#e7edf6" } } },
      yAxis: {
        type: "category",
        inverse: true,
        data: grouped.map((row) => labels[row.code] || row.code),
        axisLine: { show: false },
        axisTick: { show: false },
      },
      series: [{ type: "bar", data: grouped.map((row) => row.count), itemStyle: { color: "#275ddc" } }],
    }),
    [grouped, labels],
  );
  if (!management) return <section className="card">{t("Yönetim verisi yok", "No management data")}</section>;
  return (
    <>
      <div className="inspect-stats">
        {[
          [t("Kapsama", "Coverage"), pct(management.coverage)],
          [t("Yönetişim", "Governance"), pct(management.compliance)],
          ["VDOM", management.domains?.length],
          [t("Bekleyen", "Pending"), management.pending],
          [t("İşlenen", "Processed"), management.processed],
          [t("Atlanan", "Skipped"), management.skipped],
        ].map(([label, value]) => (
          <div key={String(label)} className="card inspect-stat">
            <small>{label}</small>
            <strong>{text(value)}</strong>
          </div>
        ))}
      </div>
      <section className="card">
        <CardHeading mark="coverage">{t("Yönetim metrikleri", "Management metrics")}</CardHeading>
        <Meter label={t("Politika kapsaması", "Policy coverage")} value={management.coverage} />
        <Meter label={t("Yönetişim", "Governance")} value={management.compliance} tone="blue" />
        <p>
          SHA-256 {text(management.backup?.sha256)} · {t("Bütünlük", "Integrity")} {text(management.backup?.checksum)}
        </p>
      </section>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="hardening">{t("Kontrol dağılımı", "Check distribution")}</CardHeading>
          {grouped.length ? <Chart className="bars" options={checkChart} /> : <p>{t("Açık kontrol yok.", "No open checks.")}</p>}
        </section>
        <section className="card">
          <CardHeading mark="expiry">{t("Sertifika durumu", "Certificate status")}</CardHeading>
          {certs.length ? <Chart className="donut" options={certChart} /> : <p>{t("Sertifika yok.", "No certificates.")}</p>}
        </section>
      </div>
    </>
  );
}

export function DiffBoard({ t, payload }: { t: Translate; payload: any }) {
  const added = payload?.added?.length || 0;
  const removed = payload?.removed?.length || 0;
  const changed = payload?.changed?.length || 0;
  const chart = useMemo(
    () => ({
      tooltip: { trigger: "item" },
      series: [
        {
          type: "pie",
          radius: ["50%", "72%"],
          data: [
            { name: t("Eklenen", "Added"), value: added, itemStyle: { color: "#0ca78b" } },
            { name: t("Silinen", "Removed"), value: removed, itemStyle: { color: "#e9485e" } },
            { name: t("Değişen", "Changed"), value: changed, itemStyle: { color: "#efa63e" } },
          ],
        },
      ],
    }),
    [added, removed, changed, t],
  );
  const fields = (payload?.changed || []).flatMap((item: any) => item.changed_fields || []);
  const fieldRows = [...new Set(fields)].map((field) => ({
    field: String(field),
    count: fields.filter((item: string) => item === field).length,
  }));
  const bars = useMemo(
    () => ({
      grid: { top: 8, left: 8, right: 20, bottom: 8, containLabel: true },
      xAxis: { type: "value", splitLine: { lineStyle: { color: "#e7edf6" } } },
      yAxis: {
        type: "category",
        inverse: true,
        data: fieldRows.map((row) => row.field),
        axisLine: { show: false },
        axisTick: { show: false },
      },
      series: [{ type: "bar", data: fieldRows.map((row) => row.count), itemStyle: { color: "#275ddc" } }],
    }),
    [fieldRows],
  );
  return (
    <>
      <div className="inspect-stats">
        <div className="card inspect-stat">
          <small>{t("Eklenen", "Added")}</small>
          <strong>{added}</strong>
        </div>
        <div className="card inspect-stat">
          <small>{t("Silinen", "Removed")}</small>
          <strong>{removed}</strong>
        </div>
        <div className="card inspect-stat">
          <small>{t("Değişen", "Changed")}</small>
          <strong>{changed}</strong>
        </div>
      </div>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="trend">{t("Değişiklik karışımı", "Change mix")}</CardHeading>
          <Chart className="donut" options={chart} />
        </section>
        <section className="card">
          <CardHeading mark="trend">{t("Değişen alanlar", "Changed fields")}</CardHeading>
          {fieldRows.length ? <Chart className="bars" options={bars} /> : <p>{t("Alan değişikliği yok.", "No field changes.")}</p>}
        </section>
      </div>
    </>
  );
}

function SimpleTable({
  headings,
  rows,
}: {
  headings: string[];
  rows: Array<Array<string | number>>;
}) {
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            {headings.map((heading) => (
              <th key={heading}>{heading}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr key={index}>
              {row.map((cell, cellIndex) => (
                <td key={cellIndex}>{cell}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function TargetBoard({ t, payload }: { t: Translate; payload: any }) {
  const rows = payload?.target_analyses || [];
  const internet = rows.filter((item: any) => item.internet_accessible).length;
  const chart = useMemo(
    () => ({
      tooltip: { trigger: "item" },
      series: [
        {
          type: "pie",
          radius: ["46%", "70%"],
          data: [
            { name: t("İnternetten erişilir", "Internet reachable"), value: internet },
            { name: t("İç erişim", "Internal only"), value: Math.max(0, rows.length - internet) },
          ],
        },
      ],
    }),
    [internet, rows.length, t],
  );
  return (
    <>
      <section className="card">
        <CardHeading mark="targets">{t("Hedef IP analizi", "Target IP analysis")}</CardHeading>
        {rows.length ? <Chart className="donut" options={chart} /> : <p>{t("Hedef verilmedi.", "No targets were supplied.")}</p>}
      </section>
      {rows.map((item: any) => (
        <section className="card" key={item.target}>
          <h3>
            {item.target} · {item.highest_risk}
          </h3>
          <p>{(item.risk_summary || []).join(" ")}</p>
          <SimpleTable
            headings={[
              t("Yön", "Direction"),
              t("Politika", "Policy"),
              t("Kaynak", "Source"),
              t("Hedef", "Destination"),
              t("Servis", "Service"),
            ]}
            rows={[...(item.inbound || []), ...(item.outbound || [])].map((entry: any) => [
              entry.direction,
              `${entry.policy_id} · ${entry.policy_name}`,
              text(entry.source_addresses),
              text(entry.destination_addresses),
              text(entry.services),
            ])}
          />
        </section>
      ))}
    </>
  );
}

export function InventoryBoard({ t, payload }: { t: Translate; payload: any }) {
  const services = payload?.internet_services || [];
  const vips = payload?.vip_mappings || [];
  const isolation = payload?.zone_isolation?.violations || [];
  const isolationZones = payload?.zone_isolation || {};
  const isolationMatrix = isolationZones.matrix || {};
  const flows = payload?.traffic_flows?.zone_connectivity || [];
  const complexity = payload?.policy_complexity || [];
  const accepted = payload?.accepted_findings || [];
  const talkers = payload?.traffic_flows?.top_talkers || [];
  const unused = payload?.traffic_flows?.unused_policies || [];
  const traffic = payload?.traffic_flows || {};
  const routes = payload?.coverage?.routes?.static || [];
  const complexityChart = useMemo(
    () => ({
      grid: { top: 8, left: 8, right: 24, bottom: 8, containLabel: true },
      tooltip: { trigger: "axis" },
      xAxis: { type: "value" },
      yAxis: {
        type: "category",
        inverse: true,
        data: complexity.slice(0, 12).map((item: any) => String(item.policy_id)),
      },
      series: [{ type: "bar", data: complexity.slice(0, 12).map((item: any) => item.score), itemStyle: { color: "#4384ed" } }],
    }),
    [complexity],
  );
  return (
    <>
      <section className="card">
        <CardHeading mark="network">{t("İnternet maruziyeti", "Internet exposure")}</CardHeading>
        {services.length ? (
          <SimpleTable
            headings={[
              t("Politika", "Policy"),
              t("Kaynak bölgeler", "Source zones"),
              t("İç IP", "Internal IP"),
              t("Servis", "Service"),
              t("Portlar", "Ports"),
              "VIP",
              t("Yönetim", "Management"),
              t("Günlük", "Logging"),
            ]}
            rows={services.map((item: any) => [
              `${item.policy_id} · ${item.policy_name}`,
              text(item.source_zones),
              item.internal_ip,
              text(item.services),
              text(item.ports),
              item.vip_forwarded ? t("Evet", "Yes") : t("Hayır", "No"),
              item.management ? t("Evet", "Yes") : t("Hayır", "No"),
              item.logging ? t("Açık", "On") : t("Kapalı", "Off"),
            ])}
          />
        ) : (
          <p>{t("İnternete açık servis yok.", "No Internet-facing services.")}</p>
        )}
      </section>
      <section className="card">
        <CardHeading mark="nat">VIP / DNAT</CardHeading>
        {vips.length ? (
          <SimpleTable
            headings={[
              t("Ad", "Name"),
              t("Dış IP", "External IP"),
              t("Eşlenen IP", "Mapped IP"),
              t("Arayüz", "Interface"),
              t("Protokol", "Protocol"),
              t("Port", "Port"),
              t("Port yönlendirme", "Port forward"),
            ]}
            rows={vips.map((item: any) => [
              item.name,
              item.external_ip || "—",
              item.mapped_ip || "—",
              item.external_interface || "—",
              item.protocol || "—",
              `${item.external_port || "—"} → ${item.mapped_port || "—"}`,
              item.port_forward ? t("Evet", "Yes") : t("Hayır", "No"),
            ])}
          />
        ) : (
          <p>{t("VIP eşlemesi yok.", "No VIP mappings.")}</p>
        )}
      </section>
      <section className="card">
        <CardHeading mark="coverage">{t("Bölge izolasyonu", "Zone isolation")}</CardHeading>
        <SimpleTable
          headings={[t("Sınıf", "Class"), t("Bölgeler", "Zones")]}
          rows={[
            [t("WAN bölgeleri", "WAN zones"), text(isolationZones.wan_zones)],
            [t("Yönetim bölgeleri", "Management zones"), text(isolationZones.management_zones)],
            ["DMZ", text(isolationZones.dmz_zones)],
          ]}
        />
        {isolation.length ? (
          <SimpleTable
            headings={[
              t("Kaynak", "Source"),
              t("Hedef", "Destination"),
              t("Risk", "Risk"),
              t("Politikalar", "Policies"),
              t("Açıklama", "Description"),
            ]}
            rows={isolation.map((item: any) => [
              item.source,
              item.destination,
              item.risk,
              text(item.policies),
              item.description,
            ])}
          />
        ) : (
          <p>{t("İzolasyon ihlali yok.", "No isolation violations.")}</p>
        )}
        {Object.keys(isolationMatrix).length > 0 && (
          <>
            <h3>{t("İzolasyon matrisi", "Isolation matrix")}</h3>
            <SimpleTable
              headings={[t("Kaynak", "Source"), t("Hedef", "Destination"), t("Politikalar", "Policies"), t("Risk", "Risk"), t("İhlal", "Violation"), t("Açıklama", "Description")]}
              rows={Object.entries(isolationMatrix).flatMap(([source, row]: [string, any]) =>
                Object.entries(row || {}).map(([destination, cell]: [string, any]) => [
                  source,
                  destination,
                  text(cell.policies),
                  cell.risk,
                  cell.violation ? t("Evet", "Yes") : t("Hayır", "No"),
                  cell.description || "—",
                ]),
              )}
            />
          </>
        )}
      </section>
      <section className="card">
        <CardHeading mark="network">{t("Trafik akışları", "Traffic flows")}</CardHeading>
        <div className="inspect-stats compact">
          <div className="inspect-stat">
            <small>{t("Bölge", "Zones")}</small>
            <strong>{traffic.zone_count ?? 0}</strong>
          </div>
          <div className="inspect-stat">
            <small>{t("Akış", "Flows")}</small>
            <strong>{traffic.flow_count ?? 0}</strong>
          </div>
          <div className="inspect-stat">
            <small>{t("Kullanılmayan politika", "Unused policies")}</small>
            <strong>{unused.length}</strong>
          </div>
        </div>
        {flows.length ? (
          <SimpleTable
            headings={[t("Kaynak", "Source"), t("Hedef", "Destination"), t("Ağırlık", "Weight"), t("Politikalar", "Policies")]}
            rows={flows.map((item: any) => [item.source, item.destination, item.weight ?? "—", text(item.policies)])}
          />
        ) : (
          <p>{t("Akış yok.", "No flows.")}</p>
        )}
      </section>
      <section className="card">
        <CardHeading mark="network">{t("En yoğun konuşmacılar", "Top talkers")}</CardHeading>
        {talkers.length ? (
          <SimpleTable
            headings={[t("Bölge", "Zone"), t("Bağlantı", "Connections")]}
            rows={talkers.map((item: any) => [item.zone, item.connections])}
          />
        ) : (
          <p>{t("Konuşmacı verisi yok.", "No talker data.")}</p>
        )}
      </section>
      <section className="card">
        <CardHeading mark="rules">{t("Kullanılmayan politikalar", "Unused policies")}</CardHeading>
        {unused.length ? (
          <SimpleTable
            headings={[t("Politika", "Policy"), t("Ad", "Name")]}
            rows={unused.map((item: any) => [typeof item === "object" ? item.policy_id || item.id : item, typeof item === "object" ? item.name || "—" : "—"])}
          />
        ) : (
          <p>{t("Kullanılmayan politika yok.", "No unused policies.")}</p>
        )}
      </section>
      <section className="card">
        <CardHeading mark="network">{t("Statik rotalar", "Static routes")}</CardHeading>
        {routes.length ? (
          <SimpleTable
            headings={["ID", t("Hedef", "Destination"), t("Ağ geçidi", "Gateway"), t("Arayüz", "Interface")]}
            rows={routes.map((item: any) => [item.id, item.destination, item.gateway || "—", item.interface || "—"])}
          />
        ) : (
          <p>{t("Rota yok.", "No routes.")}</p>
        )}
      </section>
      <section className="card">
        <CardHeading mark="nextgen">{t("Politika karmaşıklığı", "Policy complexity")}</CardHeading>
        {complexity.length ? <Chart options={complexityChart} /> : null}
        {complexity.length ? (
          <SimpleTable
            headings={[t("Politika", "Policy"), t("Puan", "Score"), t("Nesneler", "Objects"), t("Grup", "Groups")]}
            rows={complexity.slice(0, 20).map((item: any) => [
              `${item.policy_id} · ${item.policy_name}`,
              item.score,
              `${item.source_count}/${item.destination_count}/${item.service_count}`,
              item.group_count ?? 0,
            ])}
          />
        ) : (
          <p>{t("Karmaşıklık verisi yok.", "No complexity data.")}</p>
        )}
      </section>
      {accepted.length > 0 && (
        <section className="card">
          <CardHeading mark="findings">{t("Kabul edilen riskler", "Accepted risks")}</CardHeading>
          <SimpleTable
            headings={[t("Bulgu", "Finding"), t("Kategori", "Category"), t("Gerekçe", "Justification")]}
            rows={accepted.map((item: any) => [item.title, item.category, item.justification || "—"])}
          />
        </section>
      )}
      {payload?.remediation_script && (
        <section className="card">
          <div className="row">
            <CardHeading mark="reports">{t("Düzeltme betiği", "Remediation script")}</CardHeading>
            <button
              type="button"
              className="plain"
              onClick={() => {
                const blob = new Blob([payload.remediation_script], { type: "text/plain" });
                const url = URL.createObjectURL(blob);
                const link = document.createElement("a");
                link.href = url;
                link.download = "forticheck-remediation.conf";
                link.click();
                URL.revokeObjectURL(url);
              }}
            >
              {t("İndir", "Download")}
            </button>
          </div>
          <pre className="scroll">{payload.remediation_script}</pre>
        </section>
      )}
    </>
  );
}

export function WhatIfBoard({
  t,
  payload,
  reportId,
  readonly,
  canLive,
  onError,
}: {
  t: Translate;
  payload: any;
  reportId: number;
  readonly: boolean;
  canLive?: boolean;
  onError: (message: string) => void;
}) {
  const rows = payload?.what_if || [];
  const [live, setLive] = useState<any>(null);
  const [busy, setBusy] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  async function calculate(ids: string[]) {
    if (!ids.length) return;
    setBusy(ids.join(","));
    try {
      const body = new FormData();
      for (const id of ids) body.append("policy_id", id);
      setLive(await api("analyses/" + reportId + "/what-if", "POST", body));
    } catch (error) {
      onError((error as Error).message);
    } finally {
      setBusy("");
    }
  }
  const chart = useMemo(
    () => ({
      tooltip: { trigger: "axis" },
      legend: { bottom: 0 },
      grid: { top: 16, left: 36, right: 16, bottom: 48 },
      xAxis: { type: "category", data: rows.map((row: any) => String(row.policy_id)) },
      yAxis: { type: "value" },
      series: [
        { name: t("Kapanan yol", "Closed paths"), type: "bar", data: rows.map((row: any) => row.closed_paths), itemStyle: { color: "#13ab91" } },
        { name: t("Kalan yol", "Remaining paths"), type: "bar", data: rows.map((row: any) => row.remaining_paths), itemStyle: { color: "#e9485e" } },
      ],
    }),
    [rows, t],
  );
  return (
    <section className="card">
      <CardHeading mark="targets">{t("Kural kapatma senaryoları", "Policy disable scenarios")}</CardHeading>
      {!!rows.length && <Chart options={chart} />}
      <p>
        {t(
          "Her satır, ilgili kural kapatılırsa kalan saldırı yolu ve maruziyet çiftini gösterir.",
          "Each row shows remaining attack paths and exposure pairs if that policy is disabled.",
        )}
      </p>
      {!canLive && (
        <p className="notice">
          {t(
            "Canlı yeniden hesaplama için analiz sırasında yedeği şifreli saklayın.",
            "Keep an encrypted backup during analysis to recalculate a scenario live.",
          )}
        </p>
      )}
      {!rows.length && <p>{t("Senaryo yok.", "No scenarios.")}</p>}
      {!!rows.length && !readonly && canLive && (
        <div className="toolbar">
          <button
            type="button"
            disabled={!!busy || !selected.length}
            onClick={() => void calculate(selected)}
          >
            {t("Seçilenleri hesapla", "Recalculate selected")} ({selected.length})
          </button>
          <small>
            {t(
              "Birden fazla politikayı birlikte kapatarak etkiyi karşılaştırın.",
              "Combine multiple disabled policies to compare their effect.",
            )}
          </small>
        </div>
      )}
      {!!rows.length && (
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[
                  t("Politika", "Policy"),
                  t("Temel yol", "Baseline paths"),
                  t("Temel çift", "Baseline pairs"),
                  t("Kapanan yol", "Closed paths"),
                  t("Kalan yol", "Remaining paths"),
                  t("Kapanan çift", "Closed pairs"),
                  t("Kalan çift", "Remaining pairs"),
                  "",
                ].map((heading) => (
                  <th key={heading}>{heading}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((row: any) => (
                <tr key={row.policy_id}>
                  <td>
                    {!readonly && canLive && (
                      <input
                        type="checkbox"
                        aria-label={String(row.policy_id)}
                        checked={selected.includes(String(row.policy_id))}
                        onChange={(event) => {
                          const id = String(row.policy_id);
                          setSelected((current) =>
                            event.target.checked
                              ? [...current, id]
                              : current.filter((item) => item !== id),
                          );
                        }}
                      />
                    )}{" "}
                    {row.policy_id}
                  </td>
                  <td>{row.baseline_paths}</td>
                  <td>{row.baseline_pairs}</td>
                  <td>{row.closed_paths}</td>
                  <td>{row.remaining_paths}</td>
                  <td>{row.closed_pairs}</td>
                  <td>{row.remaining_pairs}</td>
                  <td>
                    {!readonly && canLive && (
                      <button
                        type="button"
                        className="plain"
                        disabled={!!busy}
                        onClick={() => void calculate([String(row.policy_id)])}
                      >
                        {t("Yeniden hesapla", "Recalculate")}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {live && (
        <p className="notice">
          {t("Canlı sonuç", "Live result")}: {live.disabled?.join(", ")} · {t("kalan yol", "remaining paths")}{" "}
          {live.attack_paths} · {t("kalan çift", "remaining pairs")} {live.exposure_pairs}{" "}
          <button
            type="button"
            className="plain"
            onClick={() => {
              const url = URL.createObjectURL(
                new Blob([JSON.stringify(live, null, 2)], { type: "application/json" }),
              );
              const link = document.createElement("a");
              link.href = url;
              link.download = "forticheck-what-if.json";
              link.click();
              URL.revokeObjectURL(url);
            }}
          >
            {t("JSON indir", "Download JSON")}
          </button>
        </p>
      )}
    </section>
  );
}

export function Ipv6Board({ t, payload }: { t: Translate; payload: any }) {
  const ipv6 = payload?.ipv6 || {};
  const policies = ipv6.policies || [];
  const addresses = ipv6.addresses || [];
  return (
    <>
      <div className="inspect-stats">
        <div className="card inspect-stat">
          <small>{t("IPv6 politika", "IPv6 policies")}</small>
          <strong>{ipv6.policy_count ?? policies.length}</strong>
        </div>
        <div className="card inspect-stat">
          <small>{t("IPv6 adres", "IPv6 addresses")}</small>
          <strong>{ipv6.address_count ?? addresses.length}</strong>
        </div>
        <div className="card inspect-stat">
          <small>{t("İnternet kabulü", "Internet accepts")}</small>
          <strong>{(ipv6.internet_accepts || []).length}</strong>
        </div>
      </div>
      <section className="card">
        <CardHeading mark="network">{t("IPv6 politikaları", "IPv6 policies")}</CardHeading>
        {!policies.length && <p>{t("IPv6 politika yok.", "No IPv6 policies.")}</p>}
        {!!policies.length && (
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  {["ID", t("Ad", "Name"), t("Karar", "Action"), t("Kaynak", "Source"), t("Hedef", "Destination"), t("Servis", "Service")].map(
                    (heading) => (
                      <th key={heading}>{heading}</th>
                    ),
                  )}
                </tr>
              </thead>
              <tbody>
                {policies.map((policy: any) => (
                  <tr key={policy.id}>
                    <td>{policy.id}</td>
                    <td>{policy.name || "—"}</td>
                    <td>{policy.action}</td>
                    <td>{text(policy.source_addresses)}</td>
                    <td>{text(policy.destination_addresses)}</td>
                    <td>{text(policy.services)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      <section className="card">
        <CardHeading mark="network">{t("IPv6 adresleri", "IPv6 addresses")}</CardHeading>
        {!addresses.length && <p>{t("IPv6 adres nesnesi yok.", "No IPv6 address objects.")}</p>}
        {!!addresses.length && (
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  {[t("Ad", "Name"), t("Önek", "Prefix")].map((heading) => (
                    <th key={heading}>{heading}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {addresses.map((item: any) => (
                  <tr key={item.name}>
                    <td>{item.name}</td>
                    <td>{item.prefix || text(item.resolved)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

export function DeltaBoard({ t, delta, previousId }: { t: Translate; delta: any; previousId?: number | null }) {
  if (!delta)
    return (
      <section className="card">
        {t("Karşılaştırılacak önceki analiz yok.", "No previous analysis to compare.")}
      </section>
    );
  return (
    <section className="card">
      <h2>
        {t("Önceki taramaya göre değişim", "Change from the previous scan")}
        {previousId ? " · #" + previousId : ""}
      </h2>
      <div className="inspect-stats">
        <div className="card inspect-stat">
          <small>{t("Risk farkı", "Risk delta")}</small>
          <strong>{delta.risk_delta ?? "—"}</strong>
        </div>
        <div className="card inspect-stat">
          <small>{t("CIS farkı", "CIS delta")}</small>
          <strong>{delta.cis_delta ?? "—"}</strong>
        </div>
        <div className="card inspect-stat">
          <small>{t("Yeni bulgu", "New findings")}</small>
          <strong>{(delta.opened_findings || []).length}</strong>
        </div>
        <div className="card inspect-stat">
          <small>{t("Kapanan bulgu", "Closed findings")}</small>
          <strong>{(delta.closed_findings || []).length}</strong>
        </div>
      </div>
      <Chart
        options={{
          tooltip: { trigger: "item" },
          series: [
            {
              type: "pie",
              radius: ["48%", "72%"],
              data: [
                { name: t("Yeni bulgu", "New findings"), value: (delta.opened_findings || []).length, itemStyle: { color: "#e9485e" } },
                { name: t("Kapanan bulgu", "Closed findings"), value: (delta.closed_findings || []).length, itemStyle: { color: "#13ab91" } },
                { name: t("Yeni yol", "New paths"), value: (delta.opened_paths || []).length, itemStyle: { color: "#fa8737" } },
                { name: t("Kapanan yol", "Closed paths"), value: (delta.closed_paths || []).length, itemStyle: { color: "#4384ed" } },
              ],
            },
          ],
        }}
      />
      {[
        [t("Yeni yollar", "New paths"), delta.opened_paths],
        [t("Kapanan yollar", "Closed paths"), delta.closed_paths],
        [t("Açılan bulgular", "Opened findings"), delta.opened_findings],
        [t("Kapanan bulgular", "Closed findings"), delta.closed_findings],
      ].map(([label, values]) => (
        <div key={String(label)}>
          <h3>{label}</h3>
          <div className="chip-row">
            {(values || []).length
              ? (values || []).map((item: any) => (
                  <span key={String(item)} className="chip">
                    {String(item)}
                  </span>
                ))
              : t("Yok", "None")}
          </div>
        </div>
      ))}
    </section>
  );
}

export function VdomBoard({ t, payload }: { t: Translate; payload: any }) {
  const rows = payload?.vdom_summaries || payload?.management?.vdom_summaries || [];
  if (!rows.length) return <section className="card">{t("VDOM özeti yok.", "No VDOM summary.")}</section>;
  const chart = {
    tooltip: { trigger: "axis" },
    legend: { bottom: 0 },
    grid: { top: 16, left: 36, right: 16, bottom: 48 },
    xAxis: { type: "category", data: rows.map((row: any) => row.vdom) },
    yAxis: { type: "value" },
    series: [
      { name: t("Risk", "Risk"), type: "bar", data: rows.map((row: any) => row.risk), itemStyle: { color: "#e9485e" } },
      { name: "CIS", type: "bar", data: rows.map((row: any) => row.cis), itemStyle: { color: "#4384ed" } },
    ],
  };
  return (
    <section className="card">
      <CardHeading mark="analyses">{t("VDOM özetleri", "VDOM summaries")}</CardHeading>
      <Chart options={chart} />
      <div className="scroll">
        <table>
          <thead>
            <tr>
              {["VDOM", t("Politika", "Policies"), t("Bulgu", "Findings"), t("Risk", "Risk"), "CIS", t("Yol", "Paths")].map(
                (heading) => (
                  <th key={heading}>{heading}</th>
                ),
              )}
            </tr>
          </thead>
          <tbody>
            {rows.map((row: any) => (
              <tr key={row.vdom}>
                <td>{row.vdom}</td>
                <td>{row.policies}</td>
                <td>{row.findings}</td>
                <td>{row.risk}</td>
                <td>{row.cis}</td>
                <td>{row.attack_paths}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export function HardeningBoard({ t, payload }: { t: Translate; payload: any }) {
  const inventory = payload?.hardening || {};
  const score = payload?.hardening_score == null ? null : Number(payload.hardening_score);
  const domainLabel: Record<string, string> = {
    administrators: t("Yöneticiler", "Administrators"),
    management: t("Yönetim", "Management"),
    logging: t("Günlükleme", "Logging"),
    snmp: "SNMP",
    ssl_vpn: "SSL-VPN",
    availability: t("Erişilebilirlik", "Availability"),
    edge: t("Kenar", "Edge"),
    vpn: "VPN",
    profiles: t("Profiller", "Profiles"),
    exposure: t("Maruziyet", "Exposure"),
    system: t("Sistem", "System"),
  };
  const domains = (inventory.domains || []).map((item: any) => ({
    ...item,
    label: domainLabel[item.name] || item.name,
  }));
  const controls = inventory.controls || [];
  const failed = controls.filter((item: any) => !item.passed);
  const interfaces = inventory.interfaces || [];
  const gauge = useMemo(
    () => ({
      series: [
        {
          type: "gauge",
          min: 0,
          max: 100,
          progress: { show: true, width: 14 },
          axisLine: { lineStyle: { width: 14 } },
          pointer: { show: false },
          axisTick: { show: false },
          splitLine: { show: false },
          axisLabel: { show: false },
          detail: { formatter: "{value}%", fontSize: 26, color: score != null && score < 50 ? "#b72e47" : "#007868" },
          data: [{ value: score ?? 0, itemStyle: { color: score != null && score < 50 ? "#e9485e" : "#13ab91" } }],
        },
      ],
    }),
    [score],
  );
  const domainChart = useMemo(
    () => ({
      grid: { top: 16, left: 36, right: 16, bottom: 48 },
      tooltip: { trigger: "axis" },
      legend: { bottom: 0 },
      xAxis: { type: "category", data: domains.map((item: any) => item.label), axisLabel: { rotate: 24 } },
      yAxis: { type: "value", splitLine: { lineStyle: { color: "#e7edf6" } } },
      series: [
        { name: t("Geçti", "Passed"), type: "bar", stack: "controls", data: domains.map((item: any) => item.passed), itemStyle: { color: "#13ab91" } },
        { name: t("Kaldı", "Failed"), type: "bar", stack: "controls", data: domains.map((item: any) => item.failed), itemStyle: { color: "#e9485e" } },
      ],
    }),
    [domains, t],
  );
  const logging = inventory.logging || {};
  const snmp = inventory.snmp || {};
  const sslVpn = inventory.ssl_vpn || {};
  const ha = inventory.ha || {};
  const edge = inventory.edge || {};
  const vpn = inventory.vpn || {};
  const profiles = inventory.profiles || {};
  const system = inventory.system || {};
  const definedProfiles = profiles.defined || {};
  const assignedProfiles = profiles.assigned || {};
  return (
    <>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="hardening">{t("Kontrol düzlemi puanı", "Control plane score")}</CardHeading>
          <Chart className="gauge" options={gauge} />
          <p>
            {t(
              "Yönetici güvenilir ana bilgisayarları, WAN yönetim açıklığı, uzak günlükleme, SNMP, SSL-VPN, DoS, local-in, IPsec ve denetim kapsamı.",
              "Score from administrator trusted hosts, WAN management exposure, remote logging, SNMP, SSL-VPN, DoS, local-in policy, IPsec strength and inspection coverage.",
            )}
          </p>
        </section>
        <section className="card">
          <div className="inspect-stats compact">
            <div className="inspect-stat">
              <small>{t("Geçen kontrol", "Passed controls")}</small>
              <strong>{inventory.passed ?? 0}</strong>
            </div>
            <div className="inspect-stat">
              <small>{t("Başarısız kontrol", "Failed controls")}</small>
              <strong>{inventory.failed ?? 0}</strong>
            </div>
          </div>
          <Meter label={t("Kontrol düzlemi", "Control plane")} value={score} tone={score != null && score < 50 ? "red" : "mint"} />
          <div className="pair">
            <div className="pair-card">
              <strong>{logging.remote ? t("Açık", "On") : t("Kapalı", "Off")}</strong>
              <small>{t("Uzak günlük", "Remote logging")}</small>
            </div>
            <div className="pair-card">
              <strong>{sslVpn.enabled ? t("Açık", "On") : t("Kapalı", "Off")}</strong>
              <small>SSL-VPN</small>
            </div>
            <div className="pair-card">
              <strong>{ha.mode || "standalone"}</strong>
              <small>HA</small>
            </div>
            <div className="pair-card">
              <strong>{edge.dos_policies ?? 0}</strong>
              <small>{t("DoS politikası", "DoS policies")}</small>
            </div>
          </div>
        </section>
      </div>
      <section className="card">
        <CardHeading mark="hardening">{t("Alana göre kontroller", "Controls by domain")}</CardHeading>
        {domains.length ? <Chart options={domainChart} /> : <p>{t("Kontrol verisi yok.", "No control data.")}</p>}
      </section>
      <section className="card">
        <CardHeading mark="hardening">{t("Başarısız kontroller", "Failed controls")}</CardHeading>
        {failed.map((item: any) => (
          <article key={item.id} className="cis-row">
            <div>
              <small>{item.domain}</small>
              <h3>{item.title}</h3>
              <p>{item.detail}</p>
            </div>
            <span className="tag red">FAIL</span>
            <span className={"sev-badge " + item.severity}>{item.severity}</span>
          </article>
        ))}
        {!failed.length && <p>{t("Başarısız kontrol yok.", "No failed controls.")}</p>}
      </section>
      <section className="card">
        <CardHeading mark="hardening">{t("Tüm kontroller", "All controls")}</CardHeading>
        <SimpleTable
          headings={["ID", t("Alan", "Domain"), t("Kontrol", "Control"), t("Sonuç", "Result"), t("Önem", "Severity"), t("Ağırlık", "Weight"), t("Ayrıntı", "Detail")]}
          rows={controls.map((item: any) => [
            item.id,
            domainLabel[item.domain] || item.domain,
            item.title,
            item.passed ? t("Geçti", "Passed") : t("Kaldı", "Failed"),
            item.severity,
            item.weight,
            item.detail,
          ])}
        />
      </section>
      <section className="card">
        <CardHeading mark="network">{t("Arayüz yönetim erişimi", "Interface management access")}</CardHeading>
        <SimpleTable
          headings={[t("Arayüz", "Interface"), "IP", t("Rol", "Role"), "WAN", t("Erişim", "Allow access"), t("Yönetim", "Management")]}
          rows={interfaces.map((item: any) => [
            item.name,
            item.ip || "—",
            item.role || "—",
            item.wan ? t("Evet", "Yes") : t("Hayır", "No"),
            (item.allowaccess || []).join(", ") || "—",
            (item.management || []).join(", ") || "—",
          ])}
        />
      </section>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="accounts">{t("Yöneticiler", "Administrators")}</CardHeading>
          <SimpleTable
            headings={[t("Ad", "Name"), "MFA", t("Profil", "Profile"), t("Güvenilir ana bilgisayarlar", "Trusted hosts"), "VDOM"]}
            rows={(inventory.admins || []).map((item: any) => [
              item.name,
              item.mfa ? t("Var", "Yes") : t("Yok", "No"),
              item.profile,
              text(item.trusted_hosts),
              item.vdom,
            ])}
          />
        </section>
        <section className="card">
          <CardHeading mark="audit">{t("Günlükleme", "Logging")}</CardHeading>
          <SimpleTable
            headings={[t("Hedef", "Target"), t("Durum", "Status")]}
            rows={[
              ["Syslog", logging.syslog ? t("Açık", "On") : t("Kapalı", "Off")],
              ["FortiAnalyzer", logging.fortianalyzer ? t("Açık", "On") : t("Kapalı", "Off")],
              ["FortiCloud", logging.forticloud ? t("Açık", "On") : t("Kapalı", "Off")],
              [t("Yerel disk", "Local disk"), logging.disk ? t("Açık", "On") : t("Kapalı", "Off")],
              [t("Olay günlüğü", "Event log"), logging.event ? t("Açık", "On") : t("Kapalı", "Off")],
              [t("Uzak toplam", "Remote total"), logging.remote ? t("Açık", "On") : t("Kapalı", "Off")],
            ]}
          />
        </section>
      </div>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="secrets">SNMP</CardHeading>
          <SimpleTable
            headings={[t("Alan", "Field"), t("Değer", "Value")]}
            rows={[
              [t("Açık", "Enabled"), snmp.enabled ? t("Evet", "Yes") : t("Hayır", "No")],
              [t("Topluluklar", "Communities"), text(snmp.communities)],
              ["SNMPv3", text(snmp.v3_users)],
              [t("Kısıtsız", "Unrestricted"), text(snmp.unrestricted)],
            ]}
          />
        </section>
        <section className="card">
          <CardHeading mark="password">SSL-VPN</CardHeading>
          <SimpleTable
            headings={[t("Alan", "Field"), t("Değer", "Value")]}
            rows={[
              [t("Açık", "Enabled"), sslVpn.enabled ? t("Evet", "Yes") : t("Hayır", "No")],
              ["Port", sslVpn.port],
              [t("Kaynak arayüzler", "Source interfaces"), text(sslVpn.source_interfaces)],
              [t("Asgari TLS", "Minimum TLS"), sslVpn.min_proto || "—"],
              [t("Boşta kalma", "Idle timeout"), sslVpn.idle_timeout || "—"],
              ["Portals", text(sslVpn.portals)],
            ]}
          />
        </section>
      </div>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="devices">HA</CardHeading>
          <SimpleTable
            headings={[t("Alan", "Field"), t("Değer", "Value")]}
            rows={[
              ["Mode", ha.mode],
              ["Group", ha.group || "—"],
              ["Monitor", text(ha.monitor)],
              ["HB dev", text(ha.hbdev)],
            ]}
          />
        </section>
        <section className="card">
          <CardHeading mark="password">{t("Kenar ve VPN", "Edge and VPN")}</CardHeading>
          <SimpleTable
            headings={[t("Alan", "Field"), t("Değer", "Value")]}
            rows={[
              [t("DoS politikası", "DoS policies"), edge.dos_policies ?? 0],
              [t("Local-in politikası", "Local-in policies"), edge.local_in_policies ?? 0],
              ["WAN", text(edge.wan)],
              [t("Zayıf DH", "Weak DH"), text(vpn.weak_dh)],
              [t("Agresif mod", "Aggressive mode"), text(vpn.aggressive)],
              [t("Tünel", "Tunnels"), vpn.tunnels ?? 0],
            ]}
          />
        </section>
      </div>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="coverage">{t("Profiller", "Profiles")}</CardHeading>
          <SimpleTable
            headings={[t("Profil", "Profile"), t("Tanımlı", "Defined"), t("Atanmış politika", "Assigned policies")]}
            rows={Object.keys({ ...definedProfiles, ...assignedProfiles }).map((key) => [
              key,
              text(definedProfiles[key]),
              assignedProfiles[key] ?? 0,
            ])}
          />
          <p>
            {t("SSL denetimi eksik politikalar:", "Policies without SSL inspection:")}{" "}
            {text(profiles.missing_ssl)}
          </p>
          <p>
            {t("Zayıf SSL profilleri:", "Weak SSL profiles:")} {text(profiles.weak_ssl)}
          </p>
        </section>
        <section className="card">
          <CardHeading mark="branding">{t("Sistem", "System")}</CardHeading>
          <SimpleTable
            headings={[t("Alan", "Field"), t("Değer", "Value")]}
            rows={[
              [t("Asgari TLS", "Minimum TLS"), system.ssl_min_proto || "—"],
              ["USB auto-install", system.usb_auto_install ? t("Açık", "On") : t("Kapalı", "Off")],
              ["HTTPS redirect", system.admin_https_redirect ? t("Açık", "On") : t("Kapalı", "Off")],
              ["Autoupdate", system.autoupdate ? t("Açık", "On") : t("Kapalı", "Off")],
              ["Strong crypto", system.strong_crypto ? t("Açık", "On") : t("Kapalı", "Off")],
            ]}
          />
        </section>
      </div>
      <section className="card">
        <CardHeading mark="nat">{t("VIP yönetim portları", "VIP management ports")}</CardHeading>
        <SimpleTable
          headings={[t("Ad", "Name"), t("Dış IP", "External IP"), t("Eşlenen IP", "Mapped IP"), t("Dış port", "External port"), t("Eşlenen port", "Mapped port"), t("Port yönlendirme", "Port forward")]}
          rows={(inventory.vips || []).map((item: any) => [
            item.name,
            item.extip || "—",
            item.mappedip || "—",
            item.extport || "—",
            item.mappedport || "—",
            item.portforward ? t("Evet", "Yes") : t("Hayır", "No"),
          ])}
        />
      </section>
    </>
  );
}

export function CoverageBoard({ t, payload }: { t: Translate; payload: any }) {
  const inventory = payload?.coverage || {};
  const score = payload?.coverage_score == null ? null : Number(payload.coverage_score);
  const areas = [
    ["identity", t("Kimlik", "Identity"), inventory.identity?.ok],
    ["utm", "UTM", inventory.utm?.ok],
    ["profiles", t("Profiller", "Profiles"), inventory.profiles?.ok],
    ["auth", t("Kimlik sunucuları", "Auth servers"), inventory.auth_servers?.ok],
    ["api", "API", inventory.api_users?.ok],
    ["ssl", "SSL-VPN", inventory.ssl_vpn?.ok],
    ["ha", "HA", inventory.ha?.ok],
    ["automation", t("Otomasyon", "Automation"), inventory.automation?.ok],
    ["proxy", t("Vekil", "Proxy"), inventory.proxy?.ok],
    ["wireless", t("Kablosuz", "Wireless"), inventory.wireless?.ok],
    ["certificates", t("Sertifikalar", "Certificates"), inventory.certificates?.ok],
    ["system", t("Sistem", "System"), inventory.system?.ok],
    ["platform-id", t("Ek kimlik", "Extra identity"), inventory.platform?.identity?.ok],
    ["platform-profiles", t("Ek profiller", "Extra profiles"), inventory.platform?.profiles?.ok],
    ["planes", t("Ek düzlemler", "Extra planes"), inventory.platform?.planes?.ok],
    ["routing", t("Yönlendirme", "Routing"), inventory.platform?.routing?.ok],
    ["fabric", "Fabric", inventory.platform?.fabric?.ok],
    ["services", t("Kenar servisleri", "Edge services"), inventory.platform?.services?.ok],
    ["tunnels", t("Tüneller", "Tunnels"), inventory.platform?.tunnels?.ok],
  ];
  const gauge = useMemo(
    () => ({
      series: [
        {
          type: "gauge",
          min: 0,
          max: 100,
          progress: { show: true, width: 14 },
          axisLine: { lineStyle: { width: 14 } },
          pointer: { show: false },
          axisTick: { show: false },
          splitLine: { show: false },
          axisLabel: { show: false },
          detail: { formatter: "{value}%", fontSize: 26, color: score != null && score < 50 ? "#b72e47" : "#007868" },
          data: [{ value: score ?? 0, itemStyle: { color: score != null && score < 50 ? "#e9485e" : "#13ab91" } }],
        },
      ],
    }),
    [score],
  );
  const bars = useMemo(
    () => ({
      tooltip: { trigger: "axis" },
      grid: { top: 12, left: 118, right: 24, bottom: 24 },
      xAxis: { type: "value", max: 1, splitNumber: 1 },
      yAxis: { type: "category", data: areas.map((item) => item[1]).reverse() },
      series: [
        {
          type: "bar",
          data: areas
            .map((item) => ({
              value: item[2] ? 1 : 0,
              itemStyle: { color: item[2] ? "#13ab91" : "#e9485e" },
            }))
            .reverse(),
          barWidth: 12,
        },
      ],
    }),
    [areas],
  );
  const platform = inventory.platform || {};
  const identity = inventory.identity || {};
  const utm = inventory.utm || {};
  const profiles = inventory.profiles || {};
  const auth = inventory.auth_servers || {};
  const api = inventory.api_users || {};
  const sslVpn = inventory.ssl_vpn || {};
  const ha = inventory.ha || {};
  const automation = inventory.automation || {};
  const proxy = inventory.proxy || {};
  const wireless = inventory.wireless || {};
  const certificates = inventory.certificates || {};
  const system = inventory.system || {};
  const routes = inventory.routes || {};
  const pIdentity = platform.identity || {};
  const pProfiles = platform.profiles || {};
  const pPlanes = platform.planes || {};
  const pRouting = platform.routing || {};
  const pFabric = platform.fabric || {};
  const pServices = platform.services || {};
  const pTunnels = platform.tunnels || {};
  return (
    <>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="coverage">{t("Kimlik ve platform kapsamı", "Identity and platform coverage")}</CardHeading>
          <Chart className="gauge" options={gauge} />
          <p>
            {t(
              "Kimlik politikaları, UTM durumu, profil içeriği, LDAP/RADIUS/TACACS, API kullanıcıları, SSL-VPN, HA, otomasyon, vekil, kablosuz, sertifikalar, yönlendirme, fabric ve tüneller.",
              "Identity policies, UTM state, profile content, LDAP/RADIUS/TACACS, API users, SSL-VPN, HA, automation, proxy, wireless, certificates, routing, fabric and tunnels.",
            )}
          </p>
        </section>
        <section className="card">
          <div className="inspect-stats compact">
            <div className="inspect-stat">
              <small>{t("Geçen alan", "Passed areas")}</small>
              <strong>{inventory.passed ?? 0}</strong>
            </div>
            <div className="inspect-stat">
              <small>{t("Açık alan", "Failed areas")}</small>
              <strong>{inventory.failed ?? 0}</strong>
            </div>
          </div>
          <div className="chip-row">
            {areas.map(([key, label, ok]) => (
              <span key={String(key)} className={"tag " + (ok ? "green" : "red")}>
                {label}
              </span>
            ))}
          </div>
        </section>
      </div>
      <section className="card">
        <CardHeading mark="coverage">{t("Alan sonucu", "Area result")}</CardHeading>
        <Chart className="coverage-areas" options={bars} />
      </section>
      <section className="card">
        <CardHeading mark="accounts">{t("Kimlik politikaları ve grupları", "Identity policies and groups")}</CardHeading>
        <SimpleTable
          headings={[t("Politika", "Policy"), t("Kullanıcılar", "Users"), t("Gruplar", "Groups"), "FSSO", "ISDB"]}
          rows={(identity.policies || []).map((item: any) => [
            item.id,
            text(item.users),
            text(item.groups),
            text(item.fsso_groups),
            text(item.internet_service),
          ])}
        />
        <h3>{t("Kullanıcı grupları", "User groups")}</h3>
        <SimpleTable
          headings={[t("Ad", "Name"), t("Tür", "Type"), t("Üyeler", "Members"), t("Portal", "Portal")]}
          rows={(identity.groups || []).map((item: any) => [
            item.name,
            item.type,
            text(item.members),
            item.portal || "—",
          ])}
        />
        <h3>{t("Yerel kullanıcılar", "Local users")}</h3>
        <SimpleTable
          headings={[t("Ad", "Name"), "MFA", t("Durum", "Status")]}
          rows={(identity.local_users || []).map((item: any) => [
            item.name,
            item.mfa ? t("Var", "Yes") : t("Yok", "No"),
            item.status,
          ])}
        />
      </section>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="coverage">UTM</CardHeading>
          <SimpleTable
            headings={[t("Bulgu", "Finding"), t("Politikalar", "Policies")]}
            rows={[
              [t("UTM devre dışı", "UTM disabled"), text(utm.utm_disabled)],
              [t("DNS filtresi eksik", "DNS filter gap"), text(utm.dns_filter_gaps)],
            ]}
          />
        </section>
        <section className="card">
          <CardHeading mark="coverage">{t("Profil içeriği", "Profile content")}</CardHeading>
          <SimpleTable
            headings={[t("Profil", "Profile"), t("Tanımlı", "Defined"), t("Zayıf", "Weak")]}
            rows={[
              ["Antivirus", text(profiles.antivirus), text((profiles.weak || []).filter((item: string) => (profiles.antivirus || []).includes(item)))],
              ["IPS", text(profiles.ips), text((profiles.weak || []).filter((item: string) => (profiles.ips || []).includes(item)))],
              [t("Web filtresi", "Web filter"), text(profiles.webfilter), text((profiles.weak || []).filter((item: string) => (profiles.webfilter || []).includes(item)))],
              [t("DNS filtresi", "DNS filter"), text(profiles.dnsfilter), text((profiles.weak || []).filter((item: string) => (profiles.dnsfilter || []).includes(item)))],
            ]}
          />
          <p>
            {t("Tüm zayıf profiller:", "All weak profiles:")} {text(profiles.weak)}
          </p>
        </section>
      </div>
      <section className="card">
        <CardHeading mark="accounts">{t("Kimlik sunucuları ve API", "Authentication servers and API")}</CardHeading>
        <SimpleTable
          headings={[t("Tür", "Type"), t("Ad", "Name"), t("Sunucu", "Server"), t("Ayrıntı", "Detail")]}
          rows={[
            ...(auth.ldap || []).map((item: any) => ["LDAP", item.name, item.server, `${item.secure} / ${item.port}`]),
            ...(auth.radius || []).map((item: any) => ["RADIUS", item.name, item.server, item.auth_type]),
            ...(pIdentity.tacacs || []).map((item: any) => ["TACACS+", item.name, item.server, item.transport]),
            ...(pIdentity.fsso || []).map((item: any) => ["FSSO", item.name, item.server, item.secure ? "TLS" : "clear"]),
            ...(pIdentity.saml || []).map((item: any) => ["SAML", item.name, item.idp, item.cert ? "cert" : "no-cert"]),
          ]}
        />
        <h3>API</h3>
        <SimpleTable
          headings={[t("Ad", "Name"), t("Profil", "Profile"), t("Güvenilir ana bilgisayarlar", "Trusted hosts"), "CORS"]}
          rows={(api.users || []).map((item: any) => [
            item.name,
            item.profile || "—",
            text(item.trusted_hosts),
            item.cors ? t("Açık", "On") : t("Kapalı", "Off"),
          ])}
        />
      </section>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="password">SSL-VPN</CardHeading>
          <SimpleTable
            headings={[t("Alan", "Field"), t("Değer", "Value")]}
            rows={[
              [t("Açık", "Enabled"), sslVpn.enabled ? t("Evet", "Yes") : t("Hayır", "No")],
              [t("İki faktör zorunlu", "Force two-factor"), sslVpn.force_two_factor ? t("Evet", "Yes") : t("Hayır", "No")],
              [t("Bölünmüş tünel", "Split tunnel"), text(sslVpn.split)],
              [t("Ana bilgisayar denetimi eksik", "Host check missing"), text(sslVpn.host_check_missing)],
              [t("Tüneller", "Tunnels"), text(sslVpn.tunnels)],
            ]}
          />
          <SimpleTable
            headings={[t("Portal", "Portal"), t("Tünel", "Tunnel"), t("Web", "Web"), t("Bölünmüş", "Split"), t("Ana bilgisayar denetimi", "Host check")]}
            rows={(sslVpn.portals || []).map((item: any) => [
              item.name,
              item.tunnel_mode ? t("Açık", "On") : t("Kapalı", "Off"),
              item.web_mode ? t("Açık", "On") : t("Kapalı", "Off"),
              item.split_tunnel ? t("Açık", "On") : t("Kapalı", "Off"),
              item.host_check ? t("Açık", "On") : t("Kapalı", "Off"),
            ])}
          />
        </section>
        <section className="card">
          <CardHeading mark="devices">HA</CardHeading>
          <SimpleTable
            headings={[t("Alan", "Field"), t("Değer", "Value")]}
            rows={[
              ["Mode", ha.mode || "standalone"],
              [t("Şifreleme", "Encryption"), ha.encryption ? t("Açık", "On") : t("Kapalı", "Off")],
              [t("Oturum devri", "Session pickup"), ha.session_pickup ? t("Açık", "On") : t("Kapalı", "Off")],
              [t("Parola", "Password"), ha.password ? t("Var", "Set") : t("Yok", "Missing")],
              ["Monitor", text(ha.monitor)],
              ["HB dev", text(ha.hbdev)],
            ]}
          />
        </section>
      </div>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="nextgen">{t("Otomasyon", "Automation")}</CardHeading>
          <SimpleTable
            headings={[t("Ad", "Name"), t("Tetikleyici", "Trigger"), t("Eylemler", "Actions"), t("Durum", "Status")]}
            rows={(automation.stitches || []).map((item: any) => [
              item.name,
              item.trigger || "—",
              text(item.actions),
              item.status,
            ])}
          />
          <p>
            {t("Riskli dikişler:", "Risky stitches:")} {text(automation.risky)}
          </p>
        </section>
        <section className="card">
          <CardHeading mark="nextgen">{t("Açık vekil", "Explicit proxy")}</CardHeading>
          <SimpleTable
            headings={["ID", t("Karar", "Action"), t("Kaynak", "Source"), t("Hedef", "Destination"), t("Servis", "Service"), t("Profil", "Profile")]}
            rows={(proxy.policies || []).map((item: any) => [
              item.id,
              item.action,
              text(item.srcaddr),
              text(item.dstaddr),
              text(item.service),
              item.profile || "—",
            ])}
          />
          <p>
            {t("Açık vekil durumu:", "Explicit proxy status:")} {proxy.explicit ? t("Açık", "On") : t("Kapalı", "Off")}
          </p>
        </section>
      </div>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="network">{t("Kablosuz", "Wireless")}</CardHeading>
          <SimpleTable
            headings={["SSID", t("Ad", "Name"), t("Güvenlik", "Security"), t("Yerel köprü", "Local bridge")]}
            rows={(wireless.ssids || []).map((item: any) => [
              item.ssid,
              item.name,
              item.security,
              item.local_bridge ? t("Açık", "On") : t("Kapalı", "Off"),
            ])}
          />
        </section>
        <section className="card">
          <CardHeading mark="expiry">{t("Sertifikalar", "Certificates")}</CardHeading>
          <SimpleTable
            headings={[t("Ad", "Name"), t("Bitiş", "Expiry"), t("Gün", "Days"), t("Durum", "Status")]}
            rows={(certificates.certificates || []).map((item: any) => [
              item.name,
              item.expires || "—",
              item.days ?? "—",
              item.status,
            ])}
          />
          <p>
            {t("Süresi dolan:", "Expired:")} {text(certificates.expired)} · {t("Yenile:", "Renew:")} {text(certificates.renew)}
          </p>
        </section>
      </div>
      <section className="card">
        <CardHeading mark="branding">{t("Sistem", "System")}</CardHeading>
        <SimpleTable
          headings={[t("Alan", "Field"), t("Değer", "Value")]}
          rows={[
            ["private-data-encryption", system.private_data_encryption ? t("Açık", "On") : t("Kapalı", "Off")],
            [t("Parola politikası", "Password policy"), system.password_policy?.enabled ? t("Etkin", "Enabled") : t("Kapalı", "Disabled")],
            [t("Asgari parola uzunluğu", "Minimum password length"), system.password_policy?.min_length ?? 0],
            [t("Parola karmaşıklığı", "Password complexity"), system.password_complexity ? t("Var", "Yes") : t("Yok", "No")],
            [t("Parola geçerlilik günü", "Password expiry days"), system.password_expire_days ?? 0],
            ["admin-ssh-v1", system.admin_ssh_v1 ? t("Açık", "On") : t("Kapalı", "Off")],
            ["inspection-mode", system.inspection_mode || "—"],
          ]}
        />
      </section>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="network">{t("Statik rotalar", "Static routes")}</CardHeading>
          <SimpleTable
            headings={["ID", t("Hedef", "Destination"), t("Ağ geçidi", "Gateway"), t("Arayüz", "Interface")]}
            rows={(routes.static || []).map((item: any) => [
              item.id,
              item.destination,
              item.gateway || "—",
              item.interface || "—",
            ])}
          />
          <p>
            {t("Varsayılan rotalar:", "Default routes:")} {(routes.default_routes || []).length}
          </p>
        </section>
        <section className="card">
          <CardHeading mark="network">{t("Politika rotaları", "Policy routes")}</CardHeading>
          <SimpleTable
            headings={["ID", t("Giriş", "Input"), t("Ağ geçidi", "Gateway"), t("Çıkış", "Output")]}
            rows={(routes.policy || []).map((item: any) => [
              item.id,
              item.input,
              item.gateway || "—",
              item.output,
            ])}
          />
        </section>
      </div>
      <section className="card">
        <CardHeading mark="coverage">{t("Profil, düzlem ve hizmet ayrıntıları", "Profile, plane and service details")}</CardHeading>
        <SimpleTable
          headings={[t("Alan", "Field"), t("Değer", "Value")]}
          rows={[
            [t("Uygulama listeleri", "Application lists"), text(pProfiles.application)],
            ["DLP", text(pProfiles.dlp)],
            [t("E-posta filtreleri", "Email filters"), text(pProfiles.email)],
            [t("Dosya filtreleri", "File filters"), text(pProfiles.file)],
            ["WAF", text(pProfiles.waf)],
            [t("SSL muafiyetleri", "SSL exempt"), text(pProfiles.ssl_exempt)],
            [t("Zayıf profiller", "Weak profiles"), text(pProfiles.weak)],
            [t("Central SNAT", "Central SNAT"), (pPlanes.central_snat || []).length],
            ["Multicast", (pPlanes.multicast || []).length],
            [t("Sniffer", "Sniffers"), text(pPlanes.sniffers)],
            [t("Erişim vekili", "Access proxy"), (pPlanes.access_proxy || []).length],
            [t("BGP komşuları", "BGP neighbors"), (pRouting.bgp_neighbors || []).length],
            ["OSPF", pRouting.ospf ? t("Açık", "On") : t("Kapalı", "Off")],
            [t("OSPF kimlik doğrulama", "OSPF auth"), pRouting.ospf_auth ? t("Var", "Yes") : t("Yok", "No")],
            ["RIP", pRouting.rip ? t("Açık", "On") : t("Kapalı", "Off")],
            ["CSF", pFabric.csf ? t("Açık", "On") : t("Kapalı", "Off")],
            [t("CSF parola", "CSF password"), pFabric.csf_password ? t("Var", "Set") : t("Yok", "Missing")],
            [t("Yönetilen switch", "Managed switches"), (pFabric.switches || []).length],
            ["WTP", (pFabric.wtps || []).length],
            [t("WAN servisleri", "WAN services"), text(pServices.wan_services)],
            [t("WAN'da DHCP", "WAN DHCP"), (pServices.dhcp || []).filter((item: any) => item.status !== "disable").length],
            ["NTP", `${pServices.ntp?.enabled ? t("Açık", "On") : t("Kapalı", "Off")} / ${t("kimlik doğrulama", "auth")} ${pServices.ntp?.authentication ? t("Açık", "On") : t("Kapalı", "Off")}`],
            ["FortiAnalyzer", `${pServices.fortianalyzer?.enabled ? t("Açık", "On") : t("Kapalı", "Off")} / ${pServices.fortianalyzer?.encrypted ? t("şifreli", "encrypted") : t("şifresiz", "plain")}`],
            ["admintimeout", pServices.admintimeout ?? "—"],
            [t("Parola geçerliliği", "Password expiry"), pServices.password_expire ? t("Var", "Yes") : t("Yok", "No")],
            ["CORS", text(pServices.cors)],
            [t("Geniş accprofile", "Wide accprofiles"), text(pServices.accprofiles)],
            ["IKEv1", text(pTunnels.ikev1)],
            ["GRE", (pTunnels.gre || []).length],
            ["VXLAN", text(pTunnels.vxlan)],
          ]}
        />
      </section>
    </>
  );
}

export function VulnerabilityBoard({ t, payload }: { t: Translate; payload: any }) {
  const audit = payload?.vulnerability_audit || {};
  const rows = audit.matches || [];
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("");
  const [kevOnly, setKevOnly] = useState(false);
  const [selected, setSelected] = useState<any | null>(null);
  const allFindings = findingsOf(payload);
  const visible = useMemo(
    () =>
      rows.filter((item: any) => {
        const hay = [item.cve, item.title, item.description, ...(item.cwe || []), ...(item.affected_ranges || [])]
          .join(" ")
          .toLowerCase();
        return (
          (!severity || item.severity === severity) &&
          (!kevOnly || item.kev) &&
          hay.includes(query.trim().toLowerCase())
        );
      }),
    [rows, query, severity, kevOnly],
  );
  const selectedFinding = selected
    ? allFindings.find(
        (finding) =>
          finding.id === selected.cve && finding.category === "firmware_vulnerability",
      ) || allFindings.find((finding) => finding.id === selected.cve)
    : null;
  const feed = audit.feed || {};
  return (
    <>
      <div className="inspect-stats">
        <div className="card inspect-stat">
          <small>{t("FortiOS", "FortiOS")}</small>
          <strong>{audit.version || "—"}</strong>
        </div>
        <div className="card inspect-stat">
          <small>{t("Eşleşen CVE", "Matching CVEs")}</small>
          <strong>{audit.total ?? 0}</strong>
        </div>
        <div className="card inspect-stat">
          <small>{t("Kritik / Yüksek", "Critical / High")}</small>
          <strong>
            {audit.critical ?? 0} / {audit.high ?? 0}
          </strong>
        </div>
        <div className="card inspect-stat">
          <small>CISA KEV</small>
          <strong>{audit.kev ?? 0}</strong>
        </div>
      </div>
      <section className="card">
        <h2>
          <span className="heading-with-mark">
            <Mark name="cve" size={24} />
            {t("Yazılım sürümü zafiyetleri", "Firmware version vulnerabilities")}
          </span>
        </h2>
        <p>
          {audit.status === "unknown_version"
            ? t(
                "Yedek başlığında FortiOS sürümü bulunamadığı için CVE eşleştirmesi yapılamadı. Yedek başlığındaki #config-version satırını kontrol edin.",
                "FortiOS version was not found in the backup header, so CVE matching was skipped. Check the #config-version line in the backup header.",
              )
            : audit.status === "not_affected"
              ? t(
                  "Mevcut beslemedeki bilinen CVE'lerin hiçbiri bu FortiOS sürümüyle eşleşmiyor.",
                  "No known CVE in the current feed matches this FortiOS version.",
                )
              : t(
                  "FortiOS sürümüne etki eden CVE kayıtları NVD ve CISA KEV beslemesine göre listelenir. Ayrıntılar için bir CVE'ye tıklayın. Canlı cihazda doğrulama ve Fortinet danışmanlığı kontrolü gerekir.",
                  "CVEs affecting the FortiOS version are listed from the NVD and CISA KEV feed. Click a CVE for details. Verify against the live device and the Fortinet advisory.",
                )}
        </p>
        <p className="muted">
          {t("Model", "Model")}: {audit.model || "—"} · {t("Build", "Build")}: {audit.build || "—"} ·{" "}
          {t("Besleme", "Feed")}: {feed.source || "NVD / CISA KEV"} · {feed.generated || "—"} ·{" "}
          {feed.count ?? "—"} {t("kayıt", "entries")}
        </p>
        {!!rows.length && (
          <div className="toolbar">
            <input
              placeholder={t("CVE, başlık veya açıklama ara", "Search CVE, title or description")}
              value={query}
              onChange={(event) => setQuery(event.target.value)}
            />
            <select value={severity} onChange={(event) => setSeverity(event.target.value)}>
              <option value="">{t("Tüm önemler", "All severities")}</option>
              {["critical", "high", "medium", "low"].map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))}
            </select>
            <label className="check">
              <input
                type="checkbox"
                checked={kevOnly}
                onChange={(event) => setKevOnly(event.target.checked)}
              />
              CISA KEV
            </label>
          </div>
        )}
        {!!rows.length && (
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  {[
                    "CVE",
                    t("Önem", "Severity"),
                    "CVSS",
                    "KEV",
                    t("Yayın", "Published"),
                    t("Etkilenen sürümler", "Affected ranges"),
                    t("Özet", "Summary"),
                    t("Bağlantılar", "Links"),
                  ].map((heading) => (
                    <th key={heading}>{heading}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {!visible.length && (
                  <tr>
                    <td colSpan={8}>{t("Eşleşen CVE yok.", "No matching CVEs.")}</td>
                  </tr>
                )}
                {visible.map((item: any) => (
                  <tr key={item.cve} className="clickable-row" onClick={() => setSelected(item)}>
                    <td>
                      <button
                        type="button"
                        className="link"
                        onClick={(event) => {
                          event.stopPropagation();
                          setSelected(item);
                        }}
                      >
                        <strong>{item.cve}</strong>
                      </button>
                    </td>
                    <td>
                      <span className={"sev-badge " + item.severity}>{item.severity}</span>
                    </td>
                    <td>{item.cvss ?? "—"}</td>
                    <td>{item.kev ? <span className="tag red">KEV</span> : "—"}</td>
                    <td>{item.published || "—"}</td>
                    <td>{text(item.affected_ranges)}</td>
                    <td>
                      <strong>{item.title}</strong>
                      <p>{item.description}</p>
                      {!!(item.cwe || []).length && <small>{text(item.cwe)}</small>}
                    </td>
                    <td>
                      <div className="downloads">
                        <a
                          className="plain"
                          href={`https://nvd.nist.gov/vuln/detail/${item.cve}`}
                          target="_blank"
                          rel="noopener noreferrer"
                          onClick={(event) => event.stopPropagation()}
                        >
                          NVD
                        </a>
                        {item.vendor_advisory && (
                          <a
                            className="plain"
                            href={item.vendor_advisory}
                            target="_blank"
                            rel="noopener noreferrer"
                            onClick={(event) => event.stopPropagation()}
                          >
                            {t("Danışmanlık", "Advisory")}
                          </a>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      <DetailDialog
        open={selected !== null}
        title={selected ? `${selected.cve} · ${selected.title.replace(/^CVE-\d+-\d+\s*-\s*/, "")}` : ""}
        wide
        onClose={() => setSelected(null)}
      >
        {selected && (
          <>
            <div className="detail-grid compact">
              <div>
                <small>{t("Önem", "Severity")}</small>
                <strong>
                  <span className={"sev-badge " + selected.severity}>{selected.severity}</span>
                </strong>
              </div>
              <div>
                <small>CVSS</small>
                <strong>{selected.cvss ?? "—"}</strong>
              </div>
              <div>
                <small>CISA KEV</small>
                <strong>{selected.kev ? t("Evet", "Yes") : t("Hayır", "No")}</strong>
              </div>
              <div>
                <small>{t("Yayın", "Published")}</small>
                <strong>{selected.published || "—"}</strong>
              </div>
              <div>
                <small>{t("Son güncelleme", "Last modified")}</small>
                <strong>{selected.last_modified || "—"}</strong>
              </div>
              <div>
                <small>CWE</small>
                <strong>{text(selected.cwe)}</strong>
              </div>
              <div>
                <small>{t("Eşleşen sürüm", "Matched version")}</small>
                <strong>FortiOS {audit.version || "—"}</strong>
              </div>
              <div>
                <small>{t("Model / Build", "Model / Build")}</small>
                <strong>{audit.model || "—"} / {audit.build || "—"}</strong>
              </div>
            </div>
            <p>{selected.description}</p>
            {selected.cvss_vector && (
              <p className="muted">
                CVSS {t("vektörü", "vector")}: <code>{selected.cvss_vector}</code>
              </p>
            )}
            {selected.kev && (
              <p className="notice">
                <b>CISA KEV:</b> {t("Bilinen olarak sömürülen zafiyet", "Known exploited vulnerability")}
                {selected.kev_added ? ` · ${t("eklenme", "added")} ${selected.kev_added}` : ""}
                {selected.kev_due ? ` · ${t("son tarih", "due")} ${selected.kev_due}` : ""}
                {selected.ransomware ? ` · ${t("fidye yazılımı", "ransomware")} ${selected.ransomware}` : ""}
              </p>
            )}
            <section>
              <h3>{t("Etkilenen FortiOS sürümleri", "Affected FortiOS versions")}</h3>
              <div className="chip-row">
                {(selected.affected_ranges || []).map((range: string) => (
                  <span key={range} className="chip">{range}</span>
                ))}
              </div>
            </section>
            <section>
              <h3>{t("Önerilen işlem", "Recommended action")}</h3>
              <p>
                {selectedFinding?.remediation ||
                  t(
                    `FortiOS ${audit.version || ""} sürümünü etkilenen aralıkların dışındaki bir sürüme yükseltin ve Fortinet danışmanlığındaki düzeltilmiş sürümleri kontrol edin.`,
                    `Upgrade FortiOS ${audit.version || ""} to a release outside the affected ranges and check fixed releases in the Fortinet advisory.`,
                  )}
              </p>
            </section>
            <section>
              <h3>{t("Başvurular", "References")}</h3>
              <ul className="ref-list">
                <li>
                  <a href={`https://nvd.nist.gov/vuln/detail/${selected.cve}`} target="_blank" rel="noopener noreferrer">
                    NVD · {selected.cve}
                  </a>
                </li>
                {selected.vendor_advisory && (
                  <li>
                    <a href={selected.vendor_advisory} target="_blank" rel="noopener noreferrer">
                      {t("Fortinet danışmanlığı", "Fortinet advisory")}
                    </a>
                  </li>
                )}
                {(selected.references || [])
                  .filter((url: string) => url && url !== selected.vendor_advisory && !url.includes("nvd.nist.gov/vuln/detail/" + selected.cve))
                  .map((url: string) => (
                    <li key={url}>
                      <a href={url} target="_blank" rel="noopener noreferrer">{url}</a>
                    </li>
                  ))}
              </ul>
            </section>
          </>
        )}
      </DetailDialog>
    </>
  );
}

export function ScopeBoard({ t, payload }: { t: Translate; payload: any }) {
  const scope = payload?.analysis_scope || {};
  const inputs = scope.inputs || {};
  const topology = payload?.topology || {};
  const targets = scope.targets || inputs.targets || [];
  return (
    <>
      <section className="card">
        <CardHeading mark="analyses">{t("Cihaz ve değerlendirme kapsamı", "Device and assessment scope")}</CardHeading>
        <div className="detail-grid">
          {[
            [t("Ana makine", "Hostname"), payload?.device_hostname],
            [t("Üretici", "Vendor"), payload?.device_vendor],
            ["FortiOS", payload?.firmware_version],
            [t("Analiz zamanı", "Analysis timestamp"), payload?.analysis_timestamp],
            ["VDOM", scope.vdom || inputs.vdom],
            [t("Tüm VDOM'lar", "All VDOMs"), scope.all_vdoms || inputs.all_vdoms ? t("Evet", "Yes") : t("Hayır", "No")],
            [t("Yalnızca hedef", "Only target"), scope.only_target || inputs.only_target ? t("Evet", "Yes") : t("Hayır", "No")],
            [t("İstisnalar", "Exceptions"), scope.exceptions || inputs.exceptions ? t("Uygulandı", "Applied") : t("Yok", "None")],
            [t("Asgari önem", "Minimum severity"), inputs.min_severity || scope.minimum || "—"],
            ["IPv6", scope.ipv6 ? t("Var", "Yes") : t("Yok", "No")],
            [t("Taranan hedefler", "Targets"), targets.length],
          ].map(([label, value]) => (
            <div key={String(label)}>
              <small>{label}</small>
              <strong>{text(value)}</strong>
            </div>
          ))}
        </div>
        <SimpleTable
          headings={[t("Hedef", "Target")]}
          rows={targets.map((item: any) => [item])}
        />
        <SimpleTable
          headings={[t("Girdi", "Input"), t("Durum", "Status")]}
          rows={[
            [t("Bölge güven seviyeleri", "Zone trust levels"), Object.keys(inputs.trust_overrides || {}).length || "—"],
            [t("Özel kurallar", "Custom rules"), inputs.rules ? t("Yüklendi", "Loaded") : "—"],
            [t("Kabul edilen riskler", "Accepted risks"), inputs.exceptions ? t("Yüklendi", "Loaded") : "—"],
            [t("Yönetişim kaydı", "Governance register"), inputs.governance ? t("Yüklendi", "Loaded") : "—"],
            ["SHA-256", inputs.checksum || "—"],
          ]}
        />
      </section>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="coverage">{t("Aktif ve kullanılmayan bölgeler", "Active and unused zones")}</CardHeading>
          <SimpleTable
            headings={[t("Durum", "Status"), t("Bölgeler", "Zones")]}
            rows={[
              [t("Aktif", "Active"), text(payload?.active_zones)],
              [t("Kullanılmayan", "Unused"), text(payload?.unused_zones)],
            ]}
          />
        </section>
        <section className="card">
          <CardHeading mark="network">{t("Topoloji", "Topology")}</CardHeading>
          <SimpleTable
            headings={[t("Bölge", "Zone"), t("Güven", "Trust"), t("Aktif", "Active")]}
            rows={(topology.nodes || []).map((item: any) => [
              item.name,
              item.trust_level,
              item.active ? t("Evet", "Yes") : t("Hayır", "No"),
            ])}
          />
          <SimpleTable
            headings={[t("Kaynak", "Source"), t("Hedef", "Destination"), t("Politikalar", "Policies")]}
            rows={(topology.edges || []).map((item: any) => [
              item.source,
              item.target,
              text(item.policies),
            ])}
          />
        </section>
      </div>
      {(inputs.rules || inputs.exceptions) && (
        <section className="card">
          <CardHeading mark="reports">{t("Kapsam dosyaları", "Scope files")}</CardHeading>
          {inputs.rules && (
            <details>
              <summary>{t("Özel kurallar", "Custom rules")}</summary>
              <pre className="scroll">{inputs.rules}</pre>
            </details>
          )}
          {inputs.exceptions && (
            <details>
              <summary>{t("Kabul edilen riskler", "Accepted risks")}</summary>
              <pre className="scroll">{inputs.exceptions}</pre>
            </details>
          )}
        </section>
      )}
    </>
  );
}
