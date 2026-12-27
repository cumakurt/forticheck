import { useState } from "react";
import { CardHeading } from "./marks";
import { Dashboard, Translate, downloadUrl } from "./shared";

export function ReportsPage({
  device,
  initialLang,
  data,
  t,
  errors,
  onError,
  readonly,
}: {
  device: string;
  initialLang: string;
  data: Dashboard;
  t: Translate;
  errors: Record<string, string>;
  onError: (message: string) => void;
  readonly: boolean;
}) {
  const scope = device ? data.devices[0]?.name : t("Tüm cihazlar", "All devices");
  const [lang, setLang] = useState(initialLang);
  const [audience, setAudience] = useState("executive");
  const [masked, setMasked] = useState(true);
  const [busy, setBusy] = useState("");

  async function download(format: string) {
    setBusy(format);
    try {
      const params = new URLSearchParams({
        lang,
        audience,
        masked: String(masked || readonly),
      });
      if (device) params.set("device", device);
      await downloadUrl(
        `reports/${format}?${params.toString()}`,
        `FortiCheck-${device || "fleet"}-${data.date}.${format}`,
      );
    } catch (error) {
      onError(errors[(error as Error).message] || t("İndirilemedi", "Download failed"));
    } finally {
      setBusy("");
    }
  }

  return (
    <>
      <section className="card">
        <CardHeading mark="reports">{t("Rapor dışa aktarma", "Report export")}</CardHeading>
        <p>
          {t(
            "Seçilen cihaz veya tüm filo için aynı veriden HTML, PDF, Excel ve Word raporu üretin.",
            "Generate HTML, PDF, Excel and Word reports from the same data for one device or the whole fleet.",
          )}
        </p>
        <div className="form-block">
          <div className="scope-summary">
            <small>{t("Rapor kapsamı", "Report scope")}</small>
            <strong>{scope}</strong>
            <small>{t("Üst menüden değiştirebilirsiniz.", "Change in the top bar.")}</small>
          </div>
          <label>
            {t("Dil", "Language")}
            <select value={lang} onChange={(event) => setLang(event.target.value)}>
              <option value="tr">TR</option>
              <option value="en">EN</option>
            </select>
          </label>
          <label>
            {t("Kitle", "Audience")}
            <select value={audience} onChange={(event) => setAudience(event.target.value)}>
              <option value="executive">{t("Yönetici", "Executive")}</option>
              <option value="technical">{t("Teknik", "Technical")}</option>
            </select>
          </label>
          <label className="check">
            <input
              type="checkbox"
              checked={masked || readonly}
              disabled={readonly}
              onChange={(event) => setMasked(event.target.checked)}
            />
            {t("Kimlik alanlarını maskele", "Mask identity fields")}
          </label>
        </div>
        <div className="downloads">
          {["html", "pdf", "xlsx", "docx"].map((format) => (
            <button
              key={format}
              type="button"
              disabled={busy === format}
              onClick={() => void download(format)}
            >
              {format.toUpperCase()}
            </button>
          ))}
        </div>
      </section>
      <section className="card">
        <CardHeading mark="analyses">{t("Son cihaz ölçümleri", "Latest device measurements")}</CardHeading>
        <p>
          {t(
            "Tek tek analizlerin dosyaları Analizler sayfasında indirilebilir.",
            "Individual analysis files remain available from the Analyses page.",
          )}
        </p>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[
                  t("Cihaz", "Device"),
                  t("Politika", "Policies"),
                  t("Yönetişim", "Governance"),
                  t("Son kayıt (UTC)", "Last import (UTC)"),
                ].map((heading) => (
                  <th key={heading}>{heading}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {data.devices.map((item) => (
                <tr key={item.id}>
                  <td>{item.name}</td>
                  <td>{item.latest.policies}</td>
                  <td>{item.latest.governance == null ? "—" : item.latest.governance + "%"}</td>
                  <td>{item.latest.observed.slice(0, 16).replace("T", " ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}
