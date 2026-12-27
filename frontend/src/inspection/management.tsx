import { useMemo } from "react";
import { Chart, Translate, pct, text } from "../shared";
import { CardHeading } from "../marks";
import { type Labels, Meter } from "./common";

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
          SHA-256 {text(management.backup?.sha256)} · {t("Bütünlük", "Integrity")}{" "}
          {text(management.backup?.checksum)}
        </p>
      </section>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="hardening">{t("Kontrol dağılımı", "Check distribution")}</CardHeading>
          {grouped.length ? (
            <Chart className="bars" options={checkChart} />
          ) : (
            <p>{t("Açık kontrol yok.", "No open checks.")}</p>
          )}
        </section>
        <section className="card">
          <CardHeading mark="expiry">{t("Sertifika durumu", "Certificate status")}</CardHeading>
          {certs.length ? (
            <Chart className="donut" options={certChart} />
          ) : (
            <p>{t("Sertifika yok.", "No certificates.")}</p>
          )}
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
          {fieldRows.length ? (
            <Chart className="bars" options={bars} />
          ) : (
            <p>{t("Alan değişikliği yok.", "No field changes.")}</p>
          )}
        </section>
      </div>
    </>
  );
}

export function DeltaBoard({
  t,
  delta,
  previousId,
}: {
  t: Translate;
  delta?: import("../analysis-types").ScanDelta | null;
  previousId?: number | null;
}) {
  if (!delta)
    return (
      <section className="card">
        {previousId
          ? t(
              "Analiz kapsamları farklı veya tam karşılaştırma verisi eksik. Kapanış hesaplanmadı.",
              "Scopes differ or complete data is unavailable. Closures were not calculated.",
            )
          : t("Karşılaştırılacak önceki analiz yok.", "No previous analysis to compare.")}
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
                {
                  name: t("Yeni bulgu", "New findings"),
                  value: (delta.opened_findings || []).length,
                  itemStyle: { color: "#e9485e" },
                },
                {
                  name: t("Kapanan bulgu", "Closed findings"),
                  value: (delta.closed_findings || []).length,
                  itemStyle: { color: "#13ab91" },
                },
                {
                  name: t("Yeni yol", "New paths"),
                  value: (delta.opened_paths || []).length,
                  itemStyle: { color: "#fa8737" },
                },
                {
                  name: t("Kapanan yol", "Closed paths"),
                  value: (delta.closed_paths || []).length,
                  itemStyle: { color: "#4384ed" },
                },
              ],
            },
          ],
        }}
      />
      {(
        [
          [t("Yeni yollar", "New paths"), delta.opened_paths],
          [t("Kapanan yollar", "Closed paths"), delta.closed_paths],
          [t("Açılan bulgular", "Opened findings"), delta.opened_findings],
          [t("Kapanan bulgular", "Closed findings"), delta.closed_findings],
        ] as const
      ).map(([label, values]) => (
        <div key={String(label)}>
          <h3>{label}</h3>
          <div className="chip-row">
            {(values || []).length
              ? values.map((item) => (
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
      {
        name: t("Risk", "Risk"),
        type: "bar",
        data: rows.map((row: any) => row.risk),
        itemStyle: { color: "#e9485e" },
      },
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
              {[
                "VDOM",
                t("Politika", "Policies"),
                t("Bulgu", "Findings"),
                t("Risk", "Risk"),
                "CIS",
                t("Yol", "Paths"),
              ].map((heading) => (
                <th key={heading}>{heading}</th>
              ))}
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
