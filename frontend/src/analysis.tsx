import React, { useEffect, useMemo, useRef, useState } from "react";
import { ChevronRight } from "lucide-react";
import { NetworkBoard, NatBoard, SecretsBoard } from "./hygiene";
import { Mark, type MarkName } from "./marks";
import { Rules } from "./rules";
import {
  Analysis,
  Archive,
  ConfirmDialog,
  Translate,
  api,
  downloadAnalysis,
  downloadBundle,
  go,
  pct,
  stamp,
  text,
} from "./shared";
import {
  AnalyzeBoard,
  CisBoard,
  HardeningBoard,
  CoverageBoard,
  DeltaBoard,
  DiffBoard,
  ExposureBoard,
  FindingCard,
  InterfaceBoard,
  InventoryBoard,
  Ipv6Board,
  ManageBoard,
  NextgenBoard,
  PathBoard,
  ScopeBoard,
  TargetBoard,
  UserBoard,
  VdomBoard,
  VpnBoard,
  VulnerabilityBoard,
  WhatIfBoard,
  ZoneBoard,
  findingsOf,
} from "./inspect";

type Labels = Record<string, string>;

const formatMarks: Record<string, MarkName> = {
  html: "html",
  json: "json",
  pdf: "pdf",
  xlsx: "xlsx",
  docx: "docx",
  conf: "remediation",
  zip: "zip",
};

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
  const [ruleAudit, setRuleAudit] = useState<any>(null);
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
      const result = await api("analyses?" + params.toString());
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
        const result = await api("analyses/import", "POST", fd);
        const first = result.reports?.[0]?.id;
        await load(1);
        onSaved();
        if (first) go("analyses/" + first);
      } else if (tool === "rules") {
        setRuleAudit(await api("analyses/rules", "POST", fd));
      } else {
        const result = await api("analyses/" + tool, "POST", fd);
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
                <button key={item} type="button" className={tool === item ? "" : "plain"} onClick={() => setTool(item)}>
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
                              {level}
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
                        {t("Yedeği şifreli sakla", "Keep an encrypted backup")}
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
                        <textarea name="targets_text" rows={3} placeholder="10.1.1.10&#10;10.20.1.0/24" />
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
              {tool === "import" ? t("İçe aktar", "Import") : tool === "rules" ? t("İncele", "Review") : labels[tool]}
              <ChevronRight />
            </button>
          </form>
        </section>
      )}
      {ruleAudit && (
        <Rules t={t} audit={ruleAudit} policies={[]} findings={[]} />
      )}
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
                  <td colSpan={7}>{t("Bu filtreyle kayıt bulunamadı.", "No records match these filters.")}</td>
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
                              downloadAnalysis(row.id, format).catch((error) =>
                                onError(errors[(error as Error).message] || t("İndirilemedi", "Download failed")),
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
                              onError(errors[(error as Error).message] || t("İndirilemedi", "Download failed")),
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
                              await api("analyses/" + row.id + "/archive?archived=" + String(!archived), "POST", {});
                              await load(archive.page);
                            } catch (error) {
                              onError(errors[(error as Error).message] || t("İşlem tamamlanamadı.", "The action failed."));
                            }
                          }}
                        >
                          {archived ? t("Geri al", "Restore") : t("Arşivle", "Archive")}
                        </button>
                      )}
                      {!readonly && (
                        <button
                          type="button"
                          className="plain"
                          onClick={() => setPendingDelete(row.id)}
                        >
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
          <button type="button" className="plain" disabled={archive.page <= 1} onClick={() => load(archive.page - 1)}>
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

function Table({ columns, rows }: { columns: string[]; rows: React.ReactNode[][] }) {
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

export function AnalysisDetail({
  id,
  initialSection,
  initialParams,
  t,
  labels,
  readonly,
  errors,
  onError,
  onSaved,
}: {
  id: number;
  initialSection?: string;
  initialParams?: Record<string, string>;
  t: Translate;
  labels: Labels;
  readonly: boolean;
  errors: Record<string, string>;
  onError: (message: string) => void;
  onSaved: () => void;
}) {
  const [record, setRecord] = useState<(Analysis & { payload: any; masked: boolean; tasks?: any[]; delta?: any; previous_id?: number | null; backup?: any }) | null>(null);
  const [section, setSection] = useState(initialSection || "overview");
  const [query, setQuery] = useState(initialParams?.finding || initialParams?.q || "");
  const [severity, setSeverity] = useState(initialParams?.severity || "");
  const [category, setCategory] = useState(initialParams?.category || "");
  const [zone, setZone] = useState(initialParams?.zone || "");
  const [sort, setSort] = useState("");
  const [openFinding, setOpenFinding] = useState(initialParams?.finding || "");
  const routeParamsKey = JSON.stringify(initialParams || {});
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [loadFailed, setLoadFailed] = useState(false);

  useEffect(() => {
    setLoadFailed(false);
    api("analyses/" + id)
      .then((value) => {
        setRecord(value);
        setLoadFailed(false);
      })
      .catch((error) => {
        setLoadFailed(true);
        onError(errors[(error as Error).message] || t("Kayıt bulunamadı", "Record not found"));
      });
  }, [id]);

  useEffect(() => {
    if (initialSection) setSection(initialSection);
    const params = initialParams || {};
    if (params.finding) {
      setQuery(params.finding);
      setOpenFinding(params.finding);
      setSeverity("");
      setCategory("");
      setZone("");
    } else if (params.q) {
      setQuery(params.q);
    }
    if (params.severity) setSeverity(params.severity);
    if (params.category) setCategory(params.category);
    if (params.zone) setZone(params.zone);
  }, [initialSection, routeParamsKey]);

  function selectSection(next: string) {
    setSection(next);
    window.history.replaceState(null, "", `#/analyses/${id}/${next}`);
  }

  const payload = record?.payload;
  const management = payload?.management || (record?.kind === "manage" ? payload : null);
  const findings = findingsOf(payload);
  const visible = useMemo(() => {
    const filtered = findings.filter((finding: any) => {
      const hay = [
        finding.id,
        finding.title,
        finding.description,
        ...(finding.affected_policies || []),
        ...(finding.affected_zones || []),
      ]
        .join(" ")
        .toLowerCase();
      return (
        (!severity || finding.severity === severity) &&
        (!category || finding.category === category) &&
        (!zone || (finding.affected_zones || []).includes(zone)) &&
        hay.includes(query.toLowerCase())
      );
    });
    if (sort === "risk")
      return [...filtered].sort((a: any, b: any) => Number(b.risk_score || 0) - Number(a.risk_score || 0));
    if (sort === "severity") {
      const rank: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
      return [...filtered].sort(
        (a: any, b: any) => (rank[b.severity] || 0) - (rank[a.severity] || 0),
      );
    }
    return filtered;
  }, [findings, query, severity, category, zone, sort]);
  const zonesInFindings = useMemo(
    () =>
      [...new Set(findings.flatMap((finding: any) => finding.affected_zones || []))].sort() as string[],
    [findings],
  );

  const openFindings = (nextSeverity = "", nextCategory = "") => {
    setQuery("");
    setZone("");
    setSort("");
    setSeverity(nextSeverity);
    setCategory(nextCategory);
    selectSection("findings");
  };
  const pickSeverity = (level: string) => openFindings(level, "");
  const pickCategory = (key: string) => openFindings("", key);
  const focusFinding = (findingId: string) => {
    setQuery(findingId);
    setZone("");
    setSort("");
    setSeverity("");
    setCategory("");
    setOpenFinding(findingId);
    selectSection("findings");
  };

  if (!record)
    return (
      <section className="card">
        {loadFailed ? (
          <>
            <h2>{t("Kayıt bulunamadı", "Record not found")}</h2>
            <p>{t("Bu analiz silinmiş veya erişilemiyor olabilir.", "This analysis may be deleted or unavailable.")}</p>
            <button type="button" className="plain" onClick={() => go("analyses")}>
              {t("Analizlere dön", "Back to analyses")}
            </button>
          </>
        ) : (
          t("Yükleniyor", "Loading")
        )}
      </section>
    );

  const sections =
    record.kind === "diff"
      ? [
          ["overview", t("Özet", "Overview")],
          ["added", t("Eklenen", "Added")],
          ["removed", t("Silinen", "Removed")],
          ["changed", t("Değişen", "Changed")],
        ]
      : record.kind === "manage" || payload?.management?.standalone
        ? [
            ["overview", t("Özet", "Overview")],
            ["inventory", t("Envanter", "Inventory")],
            ["policies", t("Politikalar", "Policies")],
            ["certificates", t("Sertifikalar", "Certificates")],
            ["compare", t("Karşılaştırma", "Comparison")],
            ["history", t("Geçmiş", "History")],
            ["exceptions", t("İstisnalar", "Exceptions")],
          ]
        : [
            ["overview", t("Özet", "Overview")],
            ["scope", t("Değerlendirme kapsamı", "Scope")],
            ["findings", t("Bulgular", "Findings")],
            ["delta", t("Değişim", "Change")],
            ["paths", t("Saldırı yolları", "Attack paths")],
            ["whatif", t("Senaryo", "What-if")],
            ["ipv6", "IPv6"],
            ["vdoms", "VDOM"],
            ["matrix", t("Maruziyet", "Exposure")],
            ["zones", t("Bölgeler", "Zones")],
            ["interfaces", t("Arayüzler", "Interfaces")],
            ["users", t("Kullanıcılar", "Users")],
            ["vpn", "VPN"],
            ["cis", "CIS"],
            ["vulnerabilities", t("Zafiyetler", "Vulnerabilities")],
            ["hardening", t("Sıkılaştırma", "Hardening")],
            ["coverage", t("Kapsam", "Coverage")],
            ["network", t("Ağ bütünlüğü", "Network integrity")],
            ["nat", t("NAT & VIP", "NAT & VIP")],
            ["secrets", t("Gizli bilgiler", "Secrets")],
            ["nextgen", t("İleri analiz", "Advanced")],
            ["targets", t("Hedefler", "Targets")],
            ["ruleset", t("Kural envanteri", "Rule inventory")],
            ["management", t("Yönetim", "Management")],
          ].filter(([key]) => key !== "management" || !!management);
  if (management?.rule_audit || management?.policies?.length)
    sections.splice(1, 0, ["rules", t("Kural denetimi", "Rule review")]);
  if (management?.deadlines?.length && !sections.some(([key]) => key === "deadlines"))
    sections.push(["deadlines", t("Bitiş tarihleri", "Deadlines")]);
  if (management?.sdwan?.length && !sections.some(([key]) => key === "sdwan"))
    sections.push(["sdwan", "SD-WAN"]);
  if (
    (payload?.vdom_summaries || management?.vdom_summaries || []).length &&
    !sections.some(([key]) => key === "vdoms")
  )
    sections.push(["vdoms", "VDOM"]);

  async function removeReport() {
    if (!record) return;
    setDeleting(true);
    try {
      await api("analyses/" + record.id, "DELETE");
      setConfirmDelete(false);
      onSaved();
      go("analyses");
    } catch (error) {
      setConfirmDelete(false);
      onError(errors[(error as Error).message] || t("Silinemedi", "Delete failed"));
    } finally {
      setDeleting(false);
    }
  }

  return (
    <>
      <section className="card">
        <div className="row">
          <div>
            <button className="plain" onClick={() => go("analyses")}>
              {t("Analizler", "Analyses")}
            </button>
            <h2>
              #{record.id} · {record.device}
            </h2>
            <p>
              <span className={"kind-pill " + (record.kind === "analyze" ? "" : record.kind)}>
                {labels[record.kind]}
              </span>{" "}
              · {labels[record.origin] || record.origin} · {stamp(record.observed)} UTC
              {payload?.device_vendor ? " · " + payload.device_vendor : ""}
              {payload?.firmware_version ? " · FortiOS " + payload.firmware_version : ""}
              {payload?.analysis_timestamp ? " · " + t("analiz", "analysis") + " " + payload.analysis_timestamp : ""}
              {payload?.analysis_scope?.vdom ? " · VDOM " + payload.analysis_scope.vdom : ""}
            </p>
          </div>
          <div className="downloads">
            {!readonly &&
              (record.formats.length ? record.formats : ["html", "json", "pdf"]).map((format) => (
                <button
                  key={format}
                  type="button"
                  className="plain"
                  onClick={() =>
                    downloadAnalysis(record.id, format).catch((error) =>
                      onError(errors[(error as Error).message] || t("İndirilemedi", "Download failed")),
                    )
                  }
                >
                  <Mark name={formatMarks[format] || "reports"} size={17} />
                  {format.toUpperCase()}
                </button>
              ))}
            {!readonly && !!record.formats.length && (
              <button
                type="button"
                className="plain"
                onClick={() =>
                  downloadBundle(record.id).catch((error) =>
                    onError(errors[(error as Error).message] || t("İndirilemedi", "Download failed")),
                  )
                }
              >
                <Mark name="zip" size={17} />
                ZIP
              </button>
            )}
            {!readonly && payload?.remediation_script && (
              <button
                type="button"
                className="plain"
                onClick={() =>
                  downloadAnalysis(record.id, "conf").catch((error) =>
                    onError(errors[(error as Error).message] || t("İndirilemedi", "Download failed")),
                  )
                }
              >
                <Mark name="remediation" size={17} />
                {t("Düzeltme betiği", "Remediation CLI")}
              </button>
            )}
            {!readonly && record.backup && (
              <>
                <button
                  type="button"
                  className="plain"
                  onClick={async () => {
                    try {
                      const result = await api("analyses/" + record.id + "/rerun", "POST", {});
                      onSaved();
                      go("analyses/" + result.id);
                    } catch (error) {
                      onError(errors[(error as Error).message] || t("Yeniden çalıştırılamadı", "Could not rerun"));
                    }
                  }}
                >
                  <Mark name="rescan" size={17} />
                  {t("Yeniden tara", "Rescan")}
                </button>
                <button
                  type="button"
                  className="plain"
                  onClick={async () => {
                    try {
                      await api("analyses/" + record.id + "/backup", "DELETE");
                      setRecord(await api("analyses/" + id));
                    } catch (error) {
                      onError(errors[(error as Error).message] || t("Yedek silinemedi", "Could not delete backup"));
                    }
                  }}
                >
                  <Mark name="backup-delete" size={17} />
                  {t("Saklanan yedeği sil", "Delete stored backup")}
                </button>
              </>
            )}
            {!readonly && (
              <button
                type="button"
                className="plain"
                disabled={deleting}
                onClick={() => setConfirmDelete(true)}
              >
                <Mark name="delete" size={17} />
                {t("Sil", "Delete")}
              </button>
            )}
          </div>
        </div>
        {!payload && (
          <p>
            {t(
              "Yapılandırılmış JSON yok. Özet gösteriliyor; varsa dosyayı indirin.",
              "Structured JSON is unavailable. The summary is shown; download a file when present.",
            )}
          </p>
        )}
      </section>
      <div className="section-nav">
        {(payload ? sections : sections.slice(0, 1)).map(([key, label], index, list) => {
          const group =
            key === "overview"
              ? t("Özet", "Summary")
              : key === "findings" || (key === "rules" && list[index - 1]?.[0] === "overview")
                ? t("İnceleme", "Review")
                : key === "paths"
                  ? t("Erişim", "Access")
                  : key === "users"
                    ? t("Kimlik", "Identity")
                    : key === "cis"
                      ? t("Duruş", "Posture")
                      : key === "targets"
                        ? t("Envanter", "Inventory")
                        : "";
          return (
            <span key={key} className="nav-item">
              {group && <small>{group}</small>}
              <button type="button" className={section === key ? "" : "plain"} onClick={() => selectSection(key)}>
                {label}
              </button>
            </span>
          );
        })}
      </div>
      {section === "overview" && !payload && (
        <section className="card">
          <h2>{t("Değerlendirme özeti", "Assessment summary")}</h2>
          <div className="detail-grid">
            {Object.entries(record.summary)
              .filter(([, value]) => value == null || typeof value !== "object")
              .map(([key, value]) => (
                <div key={key}>
                  <small>{key}</small>
                  <strong>{text(value)}</strong>
                </div>
              ))}
          </div>
        </section>
      )}
      {section === "overview" && payload && record.kind === "diff" && <DiffBoard t={t} payload={payload} />}
      {section === "overview" &&
        payload &&
        record.kind !== "diff" &&
        (record.kind === "manage" || payload.management?.standalone) && (
          <ManageBoard t={t} labels={labels} management={management} />
        )}
      {section === "overview" && payload && record.kind === "analyze" && !payload.management?.standalone && (
        <>
          <AnalyzeBoard
            t={t}
            labels={labels}
            payload={payload}
            onSection={selectSection}
            onSeverity={pickSeverity}
            onCategory={pickCategory}
          />
          {management && <ManageBoard t={t} labels={labels} management={management} />}
        </>
      )}
      {section === "scope" && <ScopeBoard t={t} payload={payload} />}
      {section === "findings" && (
        <section className="card">
          <div className="toolbar">
            <input
              placeholder={t("Bulgu, politika veya bölge ara", "Search finding, policy or zone")}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
              <option value="">{t("Tüm önemler", "All severities")}</option>
              {["critical", "high", "medium", "low", "info"].map((level) => (
                <option key={level}>{level}</option>
              ))}
            </select>
            <select value={category} onChange={(e) => setCategory(e.target.value)}>
              <option value="">{t("Tüm kategoriler", "All categories")}</option>
              {[...new Set(findings.map((finding: any) => finding.category))].map((item) => (
                <option key={String(item)} value={String(item)}>
                  {labels[String(item)] || String(item)}
                </option>
              ))}
            </select>
            <select value={zone} onChange={(e) => setZone(e.target.value)}>
              <option value="">{t("Tüm bölgeler", "All zones")}</option>
              {zonesInFindings.map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))}
            </select>
            <select value={sort} onChange={(e) => setSort(e.target.value)}>
              <option value="">{t("Varsayılan sıra", "Default order")}</option>
              <option value="risk">{t("Riski yüksek önce", "Highest risk first")}</option>
              <option value="severity">{t("Önem derecesine göre", "Sort by severity")}</option>
            </select>
            <button
              type="button"
              className="plain"
              onClick={() => {
                setQuery("");
                setSeverity("");
                setCategory("");
                setZone("");
                setSort("");
              }}
            >
              {t("Sıfırla", "Reset")}
            </button>
          </div>
          <p>
            {visible.length} / {findings.length} {t("bulgu", "findings")}
            {severity ? " · " + severity : ""}
          </p>
          {visible.map((finding: any) => (
            <FindingCard
              key={finding.id}
              t={t}
              labels={labels}
              finding={finding}
              open={openFinding === finding.id}
              onToggle={() => setOpenFinding(openFinding === finding.id ? "" : finding.id)}
              task={(record.tasks || []).find((item: any) => {
                const ref = String(item.ref || "");
                return (
                  ref === "finding/" + finding.id ||
                  ref === "finding/" + finding.category + "/" + finding.id ||
                  (ref.startsWith("finding/") && ref.endsWith("/" + finding.id))
                );
              })}
              readonly={readonly}
              onSave={async (task) => {
                try {
                  await api("tasks/" + task.id, "PUT", {
                    owner: task.owner,
                    status: task.status,
                    due: task.due || null,
                    version: task.version,
                  });
                  setRecord(await api("analyses/" + id));
                } catch (error) {
                  onError(errors[(error as Error).message] || t("Kaydedilemedi", "Could not save"));
                }
              }}
            />
          ))}
        </section>
      )}
      {section === "rules" && (
        <Rules t={t} audit={management.rule_audit} policies={management.policies} findings={findings} />
      )}
      {section === "deadlines" && (
        <section className="card">
          <h2>
            {t("Bitiş tarihleri", "Deadlines")} · {management.observed}
          </h2>
          <p>
            {management.expiry_warning_days}{" "}
            {t(
              "günlük uyarı aralığı. Yerel tarihler dönüştürülmez.",
              "day reminder window. Local dates are kept as configured.",
            )}
          </p>
          <Table
            columns={[
              "VDOM",
              "ID",
              t("Kaynak", "Source"),
              t("Bitiş", "Expiry"),
              t("Kalan gün", "Days left"),
              t("Durum", "Status"),
            ]}
            rows={management.deadlines.map((d: any) => [
              d.vdom,
              d.id,
              d.schedule || t("Politika", "Policy"),
              (d.expires || "—") + " " + (d.basis || ""),
              d.days ?? "—",
              labels[d.status] || d.status,
            ])}
          />
        </section>
      )}
      {section === "sdwan" &&
        management.sdwan.map((group: any) => (
          <section key={group.vdom} className="card">
            <h2>
              SD-WAN · {group.vdom} · {group.assigned}/{group.active}
            </h2>
            <p>
              {t(
                "Etkin üyelerde açıkça atanmış sağlık kontrolleri. Canlı ölçüm yapılmaz.",
                "Explicit health checks on enabled members. No live measurements.",
              )}
            </p>
            <Table
              columns={[
                "ID",
                t("Arayüz", "Interface"),
                t("Bölge", "Zone"),
                t("Sağlık kontrolleri", "Health checks"),
                t("Durum", "Status"),
              ]}
              rows={group.members.map((r: any) => [
                r.id,
                r.interface,
                r.zone || "—",
                text(r.checks),
                labels[r.status] || r.status,
              ])}
            />
            {group.unresolved.map((r: any) => (
              <p key={r.check + "/" + r.member}>
                {r.check} · {t("Tanımsız üye", "Unknown member")} {r.member}
              </p>
            ))}
          </section>
        ))}
      {section === "delta" && <DeltaBoard t={t} delta={record.delta} previousId={record.previous_id} />}
      {section === "whatif" && (
        <WhatIfBoard
          t={t}
          payload={payload}
          reportId={record.id}
          readonly={readonly}
          canLive={!!record.backup}
          onError={(message) =>
            onError(errors[message] || t("Senaryo hesaplanamadı.", "Could not calculate the scenario."))
          }
        />
      )}
      {section === "ipv6" && <Ipv6Board t={t} payload={payload} />}
      {section === "vdoms" && <VdomBoard t={t} payload={payload} />}
      {section === "paths" && <PathBoard t={t} payload={payload} />}
      {section === "matrix" && <ExposureBoard t={t} payload={payload} />}
      {section === "zones" && (
        <ZoneBoard
          t={t}
          payload={payload}
          onFindings={(zone) => {
            setQuery(zone);
            setSeverity("");
            setCategory("");
            selectSection("findings");
          }}
        />
      )}
      {section === "interfaces" && <InterfaceBoard t={t} payload={payload} />}
      {section === "users" && <UserBoard t={t} payload={payload} />}
      {section === "vpn" && <VpnBoard t={t} payload={payload} />}
      {section === "cis" && <CisBoard t={t} payload={payload} />}
      {section === "vulnerabilities" && <VulnerabilityBoard t={t} payload={payload} />}
      {section === "hardening" && <HardeningBoard t={t} payload={payload} />}
      {section === "coverage" && <CoverageBoard t={t} payload={payload} />}
      {section === "network" && <NetworkBoard t={t} payload={payload} />}
      {section === "nat" && <NatBoard t={t} payload={payload} />}
      {section === "secrets" && <SecretsBoard t={t} payload={payload} />}
      {section === "nextgen" && (
        <NextgenBoard
          t={t}
          labels={labels}
          payload={payload}
          findings={findings}
          management={management}
          onOpenFinding={focusFinding}
        />
      )}
      {section === "targets" && <TargetBoard t={t} payload={payload} />}
      {section === "ruleset" && <InventoryBoard t={t} payload={payload} />}
      {(section === "management" ||
        ["inventory", "policies", "certificates", "compare", "history", "exceptions"].includes(section)) && (
        <>
          {(section === "inventory" || section === "management") && (
            <ManageBoard t={t} labels={labels} management={management} />
          )}
          <ManagementView
            t={t}
            labels={labels}
            section={section === "management" ? "inventory" : section}
            management={management}
          />
        </>
      )}
      {record.kind === "diff" && section !== "overview" && (
        <section className="card">
          {!(payload?.[section] || []).length && <p>{t("Bu bölümde kayıt yok.", "No records in this section.")}</p>}
          {(payload?.[section] || []).map((item: any) => (
            <details key={item.vdom + item.policy_id} className="finding" open>
              <summary>
                {item.vdom} / {item.policy_id} · {text(item.changed_fields)}
              </summary>
              <Table
                columns={[t("Alan", "Field"), t("Önce", "Before"), t("Sonra", "After")]}
                rows={(item.changed_fields?.length
                  ? item.changed_fields
                  : Object.keys(item.after || item.before || {})
                ).map((field: string) => [field, text(item.before?.[field]), text(item.after?.[field])])}
              />
            </details>
          ))}
        </section>
      )}
      <ConfirmDialog
        open={confirmDelete}
        title={t("Analizi sil", "Delete analysis")}
        message={t("Bu analiz silinsin mi?", "Delete this analysis?")}
        confirmLabel={t("Sil", "Delete")}
        cancelLabel={t("Vazgeç", "Cancel")}
        busy={deleting}
        onConfirm={removeReport}
        onCancel={() => setConfirmDelete(false)}
      />
    </>
  );
}

function ManagementView({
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
              [t("Okunabilir", "Readable"), management.backup?.readable ? t("Evet", "Yes") : t("Hayır", "No")],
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
            columns={[t("Kayıt", "Reference"), "VDOM", t("Öğe", "Item"), t("Kontrol", "Check"), t("Sahip", "Owner"), t("Durum", "Status")]}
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
          <p>{t("Bu kayıt için yönetim geçmişi henüz yazılmadı.", "Management history has not been recorded for this report yet.")}</p>
        )}
      </section>
    );
  }
  return (
    <section className="card">
      <Table
        columns={[t("Hedef", "Target"), t("Durum", "Status"), t("Onay", "Approver"), t("Bitiş", "Expiry"), t("Gerekçe", "Reason")]}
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
