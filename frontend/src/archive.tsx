import React, { useEffect, useRef, useState } from "react";
import { ChevronRight } from "lucide-react";
import { Mark } from "./marks";
import { Rules, type Audit } from "./rules";
import {
  Archive,
  ConfirmDialog,
  Translate,
  api,
  downloadAnalysis,
  downloadBundle,
  go,
  stamp,
  severityLabel,
} from "./shared";
import { formatMarks } from "./formats";

type Labels = Record<string, string>;
export function AnalysesPage({
  device,
  deviceName,
  t,
  labels,
  readonly,
  admin,
  errors,
  onError,
  onSaved,
}: {
  device: string;
  deviceName: string;
  t: Translate;
  labels: Labels;
  readonly: boolean;
  admin: boolean;
  errors: Record<string, string>;
  onError: (message: string) => void;
  onSaved: () => void;
}) {
  const [tool, setTool] = useState<"analyze" | "manage" | "diff" | "import" | "rules">("analyze");
  const [ruleAudit, setRuleAudit] = useState<Audit | null>(null);
  const [archive, setArchive] = useState<Archive>({ total: 0, page: 1, size: 20, rows: [] });
  const [kind, setKind] = useState("");
  const [archived, setArchived] = useState(false);
  const [query, setQuery] = useState("");
  const [busy, setBusy] = useState(false);
  const [pendingDelete, setPendingDelete] = useState<number | null>(null);
  const requestId = useRef(0);

  async function load(page = archive.page) {
    const request = ++requestId.current;
    const params = new URLSearchParams({
      page: String(page),
      q: query,
      kind,
      archived: String(archived),
    });
    if (device) params.set("device", device);
    try {
      const result = await api<Archive>("analyses?" + params.toString());
      if (request === requestId.current) setArchive(result);
    } catch {
      if (request === requestId.current) onError(t("Analizler yüklenemedi.", "Could not load analyses."));
    }
  }

  useEffect(() => {
    load(1);
    return () => {
      requestId.current++;
    };
  }, [device, kind, archived]);

  async function submit(form: React.FormEvent<HTMLFormElement>) {
    form.preventDefault();
    const fd = new FormData(form.currentTarget);
    setBusy(true);
    try {
      if (tool === "import") {
        const result = await api<{ reports: { id: number }[] }>("analyses/import", "POST", fd);
        const first = result.reports?.[0]?.id;
        await load(1);
        onSaved();
        if (first) go("analyses/" + first);
      } else if (tool === "rules") {
        setRuleAudit(await api("analyses/rules", "POST", fd));
      } else {
        const result = await api<{ id: number }>("analyses/" + tool, "POST", fd);
        await load(1);
        onSaved();
        go("analyses/" + result.id);
      }
    } catch (error) {
      onError(errors[(error as Error).message] || t("İşlem tamamlanamadı.", "The action failed."));
    } finally {
      setBusy(false);
    }
  }

  async function removeReport() {
    const target = pendingDelete;
    if (target === null) return;
    setPendingDelete(null);
    try {
      await api("analyses/" + target, "DELETE");
      const targetPage = archive.rows.length === 1 && archive.page > 1 ? archive.page - 1 : archive.page;
      await load(targetPage);
      onSaved();
      onError(t("Analiz silindi.", "Analysis deleted."));
    } catch (error) {
      onError(errors[(error as Error).message] || t("Silinemedi", "Delete failed"));
    }
  }

  return (
    <>
      {!readonly && (
        <section className="card">
          <div className="row">
            <h2>{t("Yeni çalışma", "New run")}</h2>
            <div className="tool-switch">
              {(["analyze", "manage", "diff", "import", "rules"] as const).map((item) => (
                <button
                  key={item}
                  type="button"
                  className={tool === item ? "" : "plain"}
                  onClick={() => setTool(item)}
                >
                  {item === "import"
                    ? t("Rapor içe aktar", "Import reports")
                    : item === "rules"
                      ? t("Kural incelemesi", "Rule review")
                      : labels[item]}
                </button>
              ))}
            </div>
          </div>
          <form onSubmit={submit} className="analysis-form">
            {tool === "import" ? (
              <div className="form-block">
                <h3>{t("Rapor dosyaları", "Report files")}</h3>
                <label className="wide">
                  {t("FortiCheck HTML veya JSON", "FortiCheck HTML or JSON")}
                  <input type="file" name="files" accept=".html,.json" multiple required />
                </label>
              </div>
            ) : tool === "rules" ? (
              <div className="form-block">
                <h3>{t("Yedek", "Backup")}</h3>
                <label>
                  FortiGate (.conf · 8 MB)
                  <input type="file" name="backup" required />
                </label>
                <label>
                  VDOM
                  <input name="vdom" maxLength={80} placeholder="root" />
                </label>
              </div>
            ) : tool === "diff" ? (
              <div className="form-block">
                <h3>{t("Karşılaştırılacak yedekler", "Backups to compare")}</h3>
                <label>
                  {t("Önceki yedek", "Previous backup")}
                  <input type="file" name="before" required />
                </label>
                <label>
                  {t("Sonraki yedek", "Next backup")}
                  <input type="file" name="after" required />
                </label>
                <label>
                  VDOM
                  <input name="vdom" maxLength={80} placeholder="root" />
                </label>
              </div>
            ) : (
              <>
                <div className="form-block">
                  <h3>{t("Yedek", "Backup")}</h3>
                  <label>
                    {t("Cihaz", "Device")}
                    <input name="name" defaultValue={deviceName} maxLength={80} />
                  </label>
                  <label>
                    FortiGate (.conf · 8 MB)
                    <input type="file" name="backup" required />
                  </label>
                  <label className="wide">
                    {t("İsteğe bağlı yönetişim kaydı", "Optional governance register")} (.yaml)
                    <input type="file" name="metadata_file" />
                  </label>
                </div>
                {tool === "analyze" && (
                  <>
                    <div className="form-block">
                      <h3>{t("Değerlendirme kapsamı", "Assessment scope")}</h3>
                      <label>
                        {t("Bölge güven seviyeleri", "Zone trust levels")} (.yaml)
                        <input type="file" name="zones_trust" />
                      </label>
                      <label>
                        {t("Özel kurallar", "Custom rules")} (.yaml)
                        <input type="file" name="rules" />
                      </label>
                      <label>
                        {t("En düşük önem", "Minimum severity")}
                        <select name="min_severity" defaultValue="">
                          <option value="">{t("Tümü", "All findings")}</option>
                          {["info", "low", "medium", "high", "critical"].map((level) => (
                            <option key={level} value={level}>
                              {severityLabel(t, level)}
                            </option>
                          ))}
                        </select>
                      </label>
                      <label>
                        VDOM
                        <input name="vdom" maxLength={80} placeholder="root" />
                      </label>
                      <label className="check wide">
                        <input type="checkbox" name="all_vdoms" value="true" />
                        {t("Tüm VDOM'ları tara", "Scan every VDOM")}
                      </label>
                      <label className="check wide">
                        <input type="checkbox" name="retain_backup" value="true" />
                        {t(
                          "Yedeği ve ek dosyaları şifreli sakla",
                          "Encrypt and retain the backup and attachments",
                        )}
                      </label>
                    </div>
                    <div className="form-block">
                      <h3>{t("Hedef ve istisnalar", "Targets and exceptions")}</h3>
                      <label>
                        {t("Hedef IP listesi", "Target IP list")} (.txt)
                        <input type="file" name="targets" accept=".txt,.csv" />
                      </label>
                      <label>
                        {t("Kabul edilen riskler", "Accepted risks")} (.yaml)
                        <input type="file" name="exceptions" accept=".yaml,.yml" />
                      </label>
                      <label className="wide">
                        {t("Hedef adresler", "Target addresses")}
                        <textarea
                          name="targets_text"
                          rows={3}
                          placeholder="10.1.1.10&#10;10.20.1.0/24"
                        />
                      </label>
                      <label className="check wide">
                        <input type="checkbox" name="only_target" value="true" />
                        {t("Yalnızca hedef kurallar", "Only target rules")}
                      </label>
                    </div>
                  </>
                )}
                <div className="form-block">
                  <h3>{t("Ek kanıtlar", "Additional evidence")}</h3>
                  <label>
                    {t("Onaylı taban yedek", "Approved baseline")}
                    <input type="file" name="baseline" />
                  </label>
                  <label>
                    {t("HA eş yedekleri", "HA peer backups")}
                    <input type="file" name="peers" multiple />
                  </label>
                  <label>
                    {t("Sertifikalar", "Certificates")} (PEM / DER)
                    <input type="file" name="certificates" multiple />
                  </label>
                  <label>
                    SHA-256
                    <input name="checksum" maxLength={64} pattern="[A-Fa-f0-9]{64}" />
                  </label>
                </div>
              </>
            )}
            <button disabled={busy}>
              {tool === "import"
                ? t("İçe aktar", "Import")
                : tool === "rules"
                  ? t("İncele", "Review")
                  : labels[tool]}
              <ChevronRight />
            </button>
          </form>
        </section>
      )}
      {ruleAudit && <Rules t={t} audit={ruleAudit} policies={[]} findings={[]} />}
      <section className="card">
        <div className="row">
          <h2>
            {t("Analiz arşivi", "Analysis archive")} · {archive.total}
          </h2>
          <button className="plain" onClick={() => load(archive.page)}>
            {t("Yenile", "Refresh")}
          </button>
        </div>
        <div className="toolbar">
          <input
            placeholder={t("Cihaz veya kayıt ara", "Find device or ID")}
            onKeyDown={(e) => {
              if (e.key === "Enter") load(1);
            }}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <select value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="">{t("Tüm türler", "All kinds")}</option>
            {["analyze", "manage", "diff"].map((item) => (
              <option key={item} value={item}>
                {labels[item]}
              </option>
            ))}
          </select>
          <label className="check">
            <input type="checkbox" checked={archived} onChange={(e) => setArchived(e.target.checked)} />
            {t("Arşivlenenler", "Archived")}
          </label>
          <button type="button" className="plain" onClick={() => load(1)}>
            {t("Filtrele", "Filter")}
          </button>
        </div>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[
                  "#",
                  t("Cihaz", "Device"),
                  t("Tür", "Kind"),
                  t("Kaynak", "Origin"),
                  t("Özet", "Summary"),
                  "UTC",
                  "",
                ].map((heading) => (
                  <th key={heading}>{heading}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {!archive.rows.length && (
                <tr>
                  <td colSpan={7}>
                    {t("Bu filtreyle kayıt bulunamadı.", "No records match these filters.")}
                  </td>
                </tr>
              )}
              {archive.rows.map((row) => (
                <tr key={row.id}>
                  <td>
                    <button className="link" onClick={() => go("analyses/" + row.id)}>
                      {row.id}
                    </button>
                  </td>
                  <td>
                    <button className="link" onClick={() => go("analyses/" + row.id)}>
                      {row.device}
                    </button>
                  </td>
                  <td>
                    <span className={"kind-pill " + (row.kind === "analyze" ? "" : row.kind)}>
                      {labels[row.kind] || row.kind}
                    </span>
                  </td>
                  <td>{labels[row.origin] || row.origin}</td>
                  <td>
                    {row.kind === "diff"
                      ? `+${row.summary.added} / -${row.summary.removed} / ~${row.summary.changed}`
                      : `${row.summary.policies ?? "—"} · ${row.summary.pending ?? "—"}${
                          row.summary.risk != null ? " · " + row.summary.risk : ""
                        }`}
                  </td>
                  <td>{stamp(row.observed)}</td>
                  <td>
                    <div className="downloads">
                      <button type="button" className="plain" onClick={() => go("analyses/" + row.id)}>
                        {t("Aç", "Open")}
                      </button>
                      {!readonly &&
                        row.formats.map((format) => (
                          <button
                            key={format}
                            type="button"
                            className="plain"
                            onClick={() =>
                              downloadAnalysis(row.id, format, "?lang=" + t("tr", "en")).catch((error) =>
                                onError(
                                  errors[(error as Error).message] || t("İndirilemedi", "Download failed"),
                                ),
                              )
                            }
                          >
                            <Mark name={formatMarks[format] || "reports"} size={17} />
                            {format.toUpperCase()}
                          </button>
                        ))}
                      {!readonly && !!row.formats.length && (
                        <button
                          type="button"
                          className="plain"
                          onClick={() =>
                            downloadBundle(row.id).catch((error) =>
                              onError(
                                errors[(error as Error).message] || t("İndirilemedi", "Download failed"),
                              ),
                            )
                          }
                        >
                          <Mark name="zip" size={17} />
                          ZIP
                        </button>
                      )}
                      {admin && (
                        <button
                          type="button"
                          className="plain"
                          onClick={async () => {
                            try {
                              await api(
                                "analyses/" + row.id + "/archive?archived=" + String(!archived),
                                "POST",
                                {},
                              );
                              await load(archive.page);
                            } catch (error) {
                              onError(
                                errors[(error as Error).message] ||
                                  t("İşlem tamamlanamadı.", "The action failed."),
                              );
                            }
                          }}
                        >
                          {archived ? t("Geri al", "Restore") : t("Arşivle", "Archive")}
                        </button>
                      )}
                      {!readonly && (
                        <button type="button" className="plain" onClick={() => setPendingDelete(row.id)}>
                          <Mark name="delete" size={17} />
                          {t("Sil", "Delete")}
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="toolbar">
          <button
            type="button"
            className="plain"
            disabled={archive.page <= 1}
            onClick={() => load(archive.page - 1)}
          >
            {t("Önceki", "Previous")}
          </button>
          <small>
            {archive.page} / {Math.max(1, Math.ceil(archive.total / archive.size))}
          </small>
          <button
            type="button"
            className="plain"
            disabled={archive.page * archive.size >= archive.total}
            onClick={() => load(archive.page + 1)}
          >
            {t("Sonraki", "Next")}
          </button>
        </div>
      </section>
      <ConfirmDialog
        open={pendingDelete !== null}
        title={t("Analizi sil", "Delete analysis")}
        message={t("Bu analiz silinsin mi?", "Delete this analysis?")}
        confirmLabel={t("Sil", "Delete")}
        cancelLabel={t("Vazgeç", "Cancel")}
        onConfirm={removeReport}
        onCancel={() => setPendingDelete(null)}
      />
    </>
  );
}
