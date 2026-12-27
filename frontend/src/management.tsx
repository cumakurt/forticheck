import React from "react";
import { Translate, pct, text } from "./shared";

type Labels = Record<string, string>;
export function Table({ columns, rows }: { columns: string[]; rows: React.ReactNode[][] }) {
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            {columns.map((column) => (
              <th key={column}>{column}</th>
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

export function ManagementView({
  t,
  labels,
  section,
  management,
}: {
  t: Translate;
  labels: Labels;
  section: string;
  management: any;
}) {
  if (!management) return <section className="card">{t("Yönetim verisi yok", "No management data")}</section>;
  if (section === "inventory" || section === "management")
    return (
      <>
        <section className="card">
          <div className="detail-grid">
            {[
              [t("Kapsama", "Coverage"), pct(management.coverage)],
              [t("Yönetişim", "Governance"), pct(management.compliance)],
              [t("Bildirilen", "Declared"), management.declared],
              [t("İşlenen", "Processed"), management.processed],
              [t("Kayıtlı", "Registered"), management.registered],
              ["VDOM", management.domains?.length],
              [t("Atlanan", "Skipped"), management.skipped],
              [t("SHA-256", "SHA-256"), management.backup?.sha256],
              [t("Bütünlük", "Integrity"), management.backup?.checksum],
              [
                t("Okunabilir", "Readable"),
                management.backup?.readable ? t("Evet", "Yes") : t("Hayır", "No"),
              ],
              [t("Güvenilir", "Reliable"), management.backup?.reliable ? t("Evet", "Yes") : t("Hayır", "No")],
              [t("Yenileme penceresi", "Renewal window"), management.renewal_days],
            ].map(([label, value]) => (
              <div key={String(label)}>
                <small>{label}</small>
                <strong>{text(value)}</strong>
              </div>
            ))}
          </div>
          {!!(management.backup?.errors || []).length && (
            <p className="notice">{text(management.backup.errors)}</p>
          )}
          {!!(management.unused_metadata || []).length && (
            <p>
              {t("Eşleşmeyen kayıt hedefleri:", "Unmatched register targets:")}{" "}
              {text(management.unused_metadata)}
            </p>
          )}
          <Table
            columns={[
              "VDOM",
              t("Politika", "Policies"),
              t("Bildirilen", "Declared"),
              t("Kapsama", "Coverage"),
              t("Yönetişim", "Governance"),
              t("Arayüz", "Interfaces"),
              t("Rota", "Routes"),
              t("Bölge", "Zones"),
              t("Adres", "Addresses"),
              t("Servis", "Services"),
            ]}
            rows={(management.domains || []).map((domain: any) => [
              domain.name,
              `${domain.processed} / ${domain.declared}`,
              domain.declared,
              pct(domain.coverage),
              pct(domain.compliance),
              domain.interfaces ?? "—",
              domain.routes ?? "—",
              domain.zones ?? "—",
              domain.addresses ?? "—",
              domain.services ?? "—",
            ])}
          />
        </section>
        <section className="card">
          <h2>{t("Aksiyonlar", "Actions")}</h2>
          <Table
            columns={[
              t("Kayıt", "Reference"),
              "VDOM",
              t("Öğe", "Item"),
              t("Kontrol", "Check"),
              t("Sahip", "Owner"),
              t("Durum", "Status"),
            ]}
            rows={(management.actions || []).map((item: any) => [
              item.id,
              item.vdom,
              item.item,
              labels[item.check] || item.check,
              item.owner || "—",
              labels[item.status] || item.status,
            ])}
          />
        </section>
      </>
    );
  if (section === "policies")
    return (
      <section className="card">
        <Table
          columns={[
            "VDOM",
            "ID",
            t("Ad", "Name"),
            t("Sahip", "Owner"),
            t("Onay", "Approver"),
            t("İnceleme", "Review"),
            t("Kontroller", "Checks"),
          ]}
          rows={(management.policies || []).map((policy: any) => [
            policy.vdom,
            policy.id,
            policy.name,
            policy.owner,
            policy.approved_by,
            `${policy.reviewed_on || "—"} / ${policy.review_due || "—"}`,
            text((policy.checks || []).map((code: string) => labels[code] || code)),
          ])}
        />
      </section>
    );
  if (section === "certificates")
    return (
      <section className="card">
        <Table
          columns={[
            "VDOM",
            t("Sertifika", "Certificate"),
            t("Bitiş", "Expiry"),
            t("Gün", "Days"),
            t("Durum", "Status"),
          ]}
          rows={(management.certificates || []).map((cert: any) => [
            cert.vdom,
            cert.name,
            cert.expires,
            cert.days,
            labels[cert.status] || cert.status,
          ])}
        />
      </section>
    );
  if (section === "compare") {
    const baseline = management.baseline || {};
    const peers = management.peers || [];
    const difference = (row: any) => {
      if (Array.isArray(row?.errors) && row.errors.length) return text(row.errors);
      const drift = row?.drift || row?.differences;
      if (drift && typeof drift === "object" && !Array.isArray(drift)) {
        const entries = Object.entries(drift).filter(([, values]) => Array.isArray(values) && values.length);
        if (entries.length)
          return entries.map(([kind, values]) => `${kind}: ${(values as unknown[]).length}`).join(" · ");
        return "—";
      }
      if (drift) return text(drift);
      return "—";
    };
    const rows = [
      baseline && Object.keys(baseline).length
        ? [
            t("Taban", "Baseline"),
            baseline.file || "—",
            baseline.status || (baseline.reliable === false ? "unreliable" : "—"),
            baseline.sha256 || "—",
            difference(baseline),
          ]
        : null,
      ...peers.map((peer: any, index: number) => [
        t("Eş", "Peer") + " " + (index + 1),
        peer.file || "—",
        peer.status || (peer.reliable === false ? "unreliable" : "—"),
        peer.sha256 || "—",
        difference(peer),
      ]),
    ].filter(Boolean);
    return (
      <section className="card">
        <h2>{t("Taban ve HA karşılaştırması", "Baseline and HA comparison")}</h2>
        {!rows.length && <p>{t("Karşılaştırma yok.", "No comparison data.")}</p>}
        {!!rows.length && (
          <table>
            <thead>
              <tr>
                {[
                  t("Kaynak", "Source"),
                  t("Dosya", "File"),
                  t("Durum", "Status"),
                  "SHA-256",
                  t("Fark", "Difference"),
                ].map((heading) => (
                  <th key={heading}>{heading}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((row: any) => (
                <tr key={row[0]}>
                  <td>{row[0]}</td>
                  <td>{row[1]}</td>
                  <td>{text(row[2])}</td>
                  <td>{row[3]}</td>
                  <td>{row[4]}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    );
  }
  if (section === "history") {
    const history = management.history || {};
    const months = history.months || history.trend || [];
    return (
      <section className="card">
        <h2>{t("Yönetim geçmişi", "Management history")}</h2>
        <div className="detail-grid">
          {[
            [t("Durum", "Status"), history.status],
            [t("Önceki kayıt", "Previous observation"), history.previous],
            [t("Açılan", "Opened"), (history.opened || []).length],
            [t("Kapanan", "Closed"), (history.closed || []).length],
            [t("Ortalama çözüm süresi (gün)", "Mean resolution days"), history.mean_resolution_days],
          ].map(([label, value]) => (
            <div key={String(label)}>
              <small>{label}</small>
              <strong>{text(value)}</strong>
            </div>
          ))}
        </div>
        {!!months.length && (
          <table>
            <thead>
              <tr>
                {[
                  t("Ay", "Month"),
                  t("Yönetişim", "Governance"),
                  "CIS",
                  t("Bulgu", "Findings"),
                  t("Açılan", "Opened"),
                  t("Kapanan", "Closed"),
                  t("Bekleyen", "Pending"),
                  t("Değişiklik", "Changes"),
                ].map((heading) => (
                  <th key={heading}>{heading}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {months.map((item: any) => (
                <tr key={item.month || item.observed}>
                  <td>{item.month || item.observed}</td>
                  <td>{text(item.governance ?? item.compliance)}</td>
                  <td>{text(item.cis)}</td>
                  <td>{text(item.findings)}</td>
                  <td>{text(item.opened)}</td>
                  <td>{text(item.closed)}</td>
                  <td>{text(item.pending)}</td>
                  <td>{text(item.changes)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {!!(history.opened || []).length && (
          <>
            <h3>{t("Açılan", "Opened")}</h3>
            <div className="chip-row">
              {(history.opened || []).map((item: any) => (
                <span key={String(item)} className="chip">
                  {String(item)}
                </span>
              ))}
            </div>
          </>
        )}
        {!!(history.closed || []).length && (
          <>
            <h3>{t("Kapanan", "Closed")}</h3>
            <div className="chip-row">
              {(history.closed || []).map((item: any) => (
                <span key={String(item)} className="chip">
                  {String(item)}
                </span>
              ))}
            </div>
          </>
        )}
        {history.status === "disabled" && (
          <p>
            {t(
              "Bu kayıt için yönetim geçmişi henüz yazılmadı.",
              "Management history has not been recorded for this report yet.",
            )}
          </p>
        )}
      </section>
    );
  }
  return (
    <section className="card">
      <Table
        columns={[
          t("Hedef", "Target"),
          t("Durum", "Status"),
          t("Onay", "Approver"),
          t("Bitiş", "Expiry"),
          t("Gerekçe", "Reason"),
        ]}
        rows={(management.exceptions || []).map((item: any) => [
          item.target,
          item.status,
          item.approved_by,
          item.expires,
          item.reason || "—",
        ])}
      />
      <h3>{t("Kayıt kimlikleri", "Record IDs")}</h3>
      <Table
        columns={["ID", t("Kontrol", "Check"), t("Sahip", "Owner"), t("Durum", "Status")]}
        rows={(management.actions || []).map((item: any) => [
          item.id,
          labels[item.check] || item.check,
          item.owner,
          item.status,
        ])}
      />
    </section>
  );
}
