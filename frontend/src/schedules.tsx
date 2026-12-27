import React, { useState } from "react";
import { Plus } from "lucide-react";
import { CardHeading } from "./marks";
import { ConfirmDialog, Dashboard, Translate, api, downloadUrl, stamp } from "./shared";

export function SchedulesPage({
  data,
  t,
  errors,
  onError,
  onSaved,
}: {
  data: Dashboard;
  t: Translate;
  errors: Record<string, string>;
  onError: (message: string) => void;
  onSaved: () => void;
}) {
  const [device, setDevice] = useState("");
  const [interval, setIntervalDays] = useState(30);
  const [nextRun, setNextRun] = useState(data.date);
  const [format, setFormat] = useState("html");
  const [lang, setLang] = useState("tr");
  const [audience, setAudience] = useState("executive");
  const [busy, setBusy] = useState(false);
  const [pendingDelete, setPendingDelete] = useState<number | null>(null);

  async function create(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    try {
      await api("schedules", "POST", {
        device: device ? Number(device) : null,
        interval_days: interval,
        next_run: nextRun,
        format,
        lang,
        audience,
      });
      onSaved();
      onError(t("Zamanlama oluşturuldu.", "Schedule created."));
    } catch (error) {
      onError(
        errors[(error as Error).message] || t("Zamanlama oluşturulamadı.", "Could not create schedule."),
      );
    } finally {
      setBusy(false);
    }
  }

  async function toggle(id: number) {
    try {
      await api("schedules/" + id + "/toggle", "POST", {});
      onSaved();
    } catch (error) {
      onError(errors[(error as Error).message] || t("İşlem tamamlanamadı.", "The action failed."));
    }
  }

  async function cancel() {
    const target = pendingDelete;
    setPendingDelete(null);
    if (target === null) return;
    try {
      await api("schedules/" + target, "DELETE");
      onSaved();
      onError(t("Zamanlama iptal edildi.", "Schedule cancelled."));
    } catch (error) {
      onError(errors[(error as Error).message] || t("İptal edilemedi", "Could not cancel"));
    }
  }

  async function runDue() {
    setBusy(true);
    try {
      const result = await api<{ count: number }>("schedules/run-due", "POST", {});
      onSaved();
      onError(t(`${result.count} rapor üretildi.`, `${result.count} report(s) generated.`));
    } catch (error) {
      onError(errors[(error as Error).message] || t("Çalıştırılamadı", "Could not run"));
    } finally {
      setBusy(false);
    }
  }

  const scheduleIds = new Set((data.schedules || []).map((item) => item.id));

  return (
    <>
      <section className="card">
        <CardHeading mark="schedules">{t("Yeni zamanlama", "New schedule")}</CardHeading>
        <p>
          {t(
            "Zamanlanmış raporlar maskelenmiş cihaz verisinden üretilir ve en son 12 dosyayı yerel olarak saklar.",
            "Scheduled reports use masked device data and keep the latest 12 files locally.",
          )}
        </p>
        <form className="analysis-form" onSubmit={create}>
          <div className="form-block">
            <label>
              {t("Cihaz", "Device")}
              <select name="device" value={device} onChange={(event) => setDevice(event.target.value)}>
                <option value="">{t("Tüm cihazlar", "All devices")}</option>
                {data.picker.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.name}
                  </option>
                ))}
              </select>
            </label>
            <label>
              {t("Aralık (gün)", "Interval (days)")}
              <input
                name="interval_days"
                type="number"
                min={1}
                max={365}
                required
                value={interval}
                onChange={(event) => setIntervalDays(Number(event.target.value))}
              />
            </label>
            <label>
              {t("Sonraki çalışma", "Next run")}
              <input
                name="next_run"
                type="date"
                required
                value={nextRun}
                onChange={(event) => setNextRun(event.target.value)}
              />
            </label>
            <label>
              {t("Biçim", "Format")}
              <select name="format" value={format} onChange={(event) => setFormat(event.target.value)}>
                {["html", "pdf", "xlsx", "docx"].map((item) => (
                  <option key={item} value={item}>
                    {item.toUpperCase()}
                  </option>
                ))}
              </select>
            </label>
            <label>
              {t("Dil", "Language")}
              <select name="lang" value={lang} onChange={(event) => setLang(event.target.value)}>
                <option value="tr">TR</option>
                <option value="en">EN</option>
              </select>
            </label>
            <label>
              {t("Kitle", "Audience")}
              <select name="audience" value={audience} onChange={(event) => setAudience(event.target.value)}>
                <option value="executive">{t("Yönetici", "Executive")}</option>
                <option value="technical">{t("Teknik", "Technical")}</option>
              </select>
            </label>
          </div>
          <button type="submit" disabled={busy}>
            <Plus />
            {t("Zamanlama ekle", "Add schedule")}
          </button>
        </form>
      </section>
      <section className="card">
        <div className="row">
          <CardHeading mark="schedules">
            {t("Zamanlamalar", "Schedules")} · {(data.schedules || []).length}
          </CardHeading>
          <button type="button" className="plain" disabled={busy} onClick={runDue}>
            {t("Vadesi gelenleri çalıştır", "Run due now")}
          </button>
        </div>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[
                  "#",
                  t("Cihaz", "Device"),
                  t("Sonraki", "Next run"),
                  t("Aralık", "Interval"),
                  t("Biçim", "Format"),
                  t("Dil / Kitle", "Language / Audience"),
                  t("Durum", "Status"),
                  "",
                ].map((heading) => (
                  <th key={heading}>{heading}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {!(data.schedules || []).length && (
                <tr>
                  <td colSpan={8}>{t("Zamanlama yok.", "No schedules.")}</td>
                </tr>
              )}
              {(data.schedules || []).map((item) => (
                <tr key={item.id}>
                  <td>{item.id}</td>
                  <td>{item.device_name || t("Tüm cihazlar", "All devices")}</td>
                  <td>{item.next_run} UTC</td>
                  <td>
                    {item.interval_days} {t("gün", "days")}
                  </td>
                  <td>{item.format.toUpperCase()}</td>
                  <td>
                    {(item.lang || "tr").toUpperCase()} / {item.audience || "executive"}
                  </td>
                  <td>
                    <span className={"tag " + (item.enabled ? "green" : "")}>
                      {item.enabled ? t("Etkin", "Enabled") : t("Kapalı", "Disabled")}
                    </span>
                  </td>
                  <td>
                    <div className="downloads">
                      <button type="button" className="plain" onClick={() => void toggle(item.id)}>
                        {item.enabled ? t("Durdur", "Pause") : t("Başlat", "Resume")}
                      </button>
                      <button type="button" className="plain" onClick={() => setPendingDelete(item.id)}>
                        {t("İptal", "Cancel")}
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
      <section className="card">
        <CardHeading mark="reports">{t("Üretilen raporlar", "Generated reports")}</CardHeading>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {["#", t("Zamanlama", "Schedule"), t("Tarih", "Created"), t("Biçim", "Format"), ""].map(
                  (heading) => (
                    <th key={heading}>{heading}</th>
                  ),
                )}
              </tr>
            </thead>
            <tbody>
              {!data.files?.length && (
                <tr>
                  <td colSpan={5}>{t("Henüz dosya yok.", "No files yet.")}</td>
                </tr>
              )}
              {data.files?.map((file) => (
                <tr key={file.id}>
                  <td>{file.id}</td>
                  <td>
                    {file.schedule}
                    {!scheduleIds.has(file.schedule) ? " (" + t("silinmiş", "removed") + ")" : ""}
                  </td>
                  <td>{stamp(file.created)}</td>
                  <td>{file.format.toUpperCase()}</td>
                  <td>
                    <button
                      type="button"
                      className="plain"
                      onClick={() =>
                        downloadUrl(
                          "files/" + file.id,
                          `FortiCheck-${file.schedule}-${file.id}.${file.format}`,
                        ).catch((error) =>
                          onError(errors[(error as Error).message] || t("İndirilemedi", "Download failed")),
                        )
                      }
                    >
                      {t("İndir", "Download")}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
      <ConfirmDialog
        open={pendingDelete !== null}
        title={t("Zamanlamayı iptal et", "Cancel schedule")}
        message={t(
          "Zamanlama ve üretilen dosyaları silinsin mi?",
          "Delete the schedule and its generated files?",
        )}
        confirmLabel={t("İptal et", "Cancel schedule")}
        cancelLabel={t("Vazgeç", "Keep")}
        onConfirm={() => void cancel()}
        onCancel={() => setPendingDelete(null)}
      />
    </>
  );
}
