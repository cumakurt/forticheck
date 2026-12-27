import React, { useCallback, useMemo } from "react";
import { Chart, Translate, text, severityLabel } from "../shared";
import { CardHeading, Mark, type MarkName } from "../marks";
import {
  LEVELS,
  TONE,
  MITRE_TACTICS,
  MITRE_TECHNIQUES,
  techniqueUrl,
  tacticUrl,
  type Labels,
  type Finding,
  findingsOf,
  pathsOf,
  severityCounts,
  categoryRows,
  riskCopy,
  Meter,
} from "./common";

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
  const copy = riskCopy(t, payload?.finding_summary?.unfiltered_counts ?? counts);
  const cis = payload?.cis_score == null ? null : Number(payload.cis_score);
  const hardening = payload?.hardening_score == null ? null : Number(payload.hardening_score);
  const coverage = payload?.coverage_score == null ? null : Number(payload.coverage_score);
  const segmentation =
    payload?.segmentation_effectiveness == null ? null : Number(payload.segmentation_effectiveness) * 100;
  const paths = pathsOf(payload);

  const insights = (
    [
      {
        keys: ["intent_behavior_gap", "trust_boundary_mismatch"],
        message: t(
          "Güvenlik niyeti ile yapılandırma örtüşmeyebilir",
          "Firewall configuration may not align with security intent",
        ),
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
        message: t(
          "Ele geçirmede saldırının yayılma potansiyeli yüksek",
          "High attack spread potential from compromise",
        ),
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
            show: false,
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
            [
              t("Politikalar", "Policies"),
              payload?.total_policies,
              payload?.management?.rule_audit ? "rules" : "ruleset",
              "policies",
            ],
            [t("Arayüzler", "Interfaces"), payload?.total_interfaces, "interfaces", "interfaces"],
            [t("Güvenlik bölgeleri", "Security zones"), payload?.total_zones, "zones", "zones"],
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
              <Chart className="donut" options={donut} onPick={pickSeverity} />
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
                    <span>{severityLabel(t, level)}</span>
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
            <Chart className="bars" options={bars} onPick={pickCategory} />
          ) : (
            <p>{t("Kategori dağılımı yok.", "No category distribution.")}</p>
          )}
          <div className="chip-row">
            {LEVELS.map((level) => (
              <span key={level} className="chip">
                <i style={{ background: TONE[level] }} />
                {severityLabel(t, level)}
              </span>
            ))}
          </div>
        </section>
        <section className="card">
          <CardHeading mark="coverage">{t("Değerlendirme metrikleri", "Assessment metrics")}</CardHeading>
          <Meter
            label={t("CIS uyumu", "CIS compliance")}
            value={cis}
            tone={cis != null && cis < 50 ? "red" : "blue"}
          />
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
      : Array.from(new Set((finding.mitre || []).flatMap((item) => MITRE_TECHNIQUES[item]?.[1] || [])));
  return (
    <article className={"finding-card sev-" + finding.severity}>
      <div className="finding-top">
        <span className={"sev-badge " + finding.severity}>{severityLabel(t, finding.severity)}</span>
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
