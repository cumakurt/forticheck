import type { AnalysisRecord } from "./analysis-types";
import { useEffect, useMemo, useState } from "react";
import { NetworkBoard, NatBoard, SecretsBoard } from "./hygiene";
import { Mark } from "./marks";
import { Rules } from "./rules";
import {
  ConfirmDialog,
  Translate,
  api,
  downloadAnalysis,
  downloadBundle,
  go,
  stamp,
  severityLabel,
  Task,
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
import { formatMarks } from "./formats";
import { Table, ManagementView } from "./management";

type Labels = Record<string, string>;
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
  const [profile, setProfile] = useState("archive");
  const [record, setRecord] = useState<AnalysisRecord | null>(null);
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
    let active = true;
    setLoadFailed(false);
    setRecord(null);
    setProfile("archive");
    api<AnalysisRecord>("analyses/" + id)
      .then((value) => {
        if (!active) return;
        setRecord(value);
        setLoadFailed(false);
      })
      .catch((error) => {
        if (!active) return;
        setLoadFailed(true);
        onError(errors[(error as Error).message] || t("Kayıt bulunamadı", "Record not found"));
      });
    return () => {
      active = false;
    };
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
    requestAnimationFrame(() =>
      document.getElementById("analysis-start")?.scrollIntoView({ block: "start" }),
    );
    window.history.replaceState(null, "", `#/analyses/${id}/${next}`);
  }

  const payload = record?.payload;
  const management = payload?.management || (record?.kind === "manage" ? payload : null);
  const changes =
    section === "added" || section === "removed" || section === "changed" ? (payload?.[section] ?? []) : [];
  const findings = findingsOf(payload);
  const visible = useMemo(() => {
    const filtered = findings.filter((finding) => {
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
      return [...filtered].sort((a, b) => Number(b.risk_score || 0) - Number(a.risk_score || 0));
    if (sort === "severity") {
      const rank: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
      return [...filtered].sort((a, b) => (rank[b.severity] || 0) - (rank[a.severity] || 0));
    }
    return filtered;
  }, [findings, query, severity, category, zone, sort]);
  const [offset, setOffset] = useState(0);
  useEffect(() => setOffset(0), [query, zone, severity, category, sort]);
  const tasksByRef = useMemo(() => {
    const index = new Map<string, Task>();
    for (const task of record?.tasks || []) index.set(task.ref, task);
    return index;
  }, [record?.tasks]);
  const taskScope = payload?.analysis_scope?.task_scope;
  const taskKey = (category: string, findingId: string) =>
    ["finding", ...(taskScope ? [taskScope] : []), category, findingId]
      .map((v) =>
        encodeURIComponent(v).replace(/[!'()*]/g, (ch) => "%" + ch.charCodeAt(0).toString(16).toUpperCase()),
      )
      .join("/");
  const zonesInFindings = useMemo(
    () => [...new Set(findings.flatMap((finding) => finding.affected_zones || []))].sort() as string[],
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
            <p>
              {t(
                "Bu analiz silinmiş veya erişilemiyor olabilir.",
                "This analysis may be deleted or unavailable.",
              )}
            </p>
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

  function showPage(next: number) {
    setOffset(next);
    document.getElementById("analysis-start")?.scrollIntoView();
  }
  const pager = visible.length > 50 && (
    <div className="pager">
      <button className="plain" disabled={!offset} onClick={() => showPage(offset - 50)}>
        {t("Önceki", "Previous")}
      </button>
      <span>
        {offset + 1}–{Math.min(offset + 50, visible.length)} / {visible.length}
      </span>
      <button
        className="plain"
        disabled={offset + 50 >= visible.length}
        onClick={() => showPage(offset + 50)}
      >
        {t("Sonraki", "Next")}
      </button>
    </div>
  );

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
              {payload?.analysis_timestamp &&
              !payload.analysis_timestamp.endsWith("Z") &&
              !payload.analysis_timestamp.includes("+")
                ? " · " + t("Yerel analiz saati", "Local analysis time") + " " + payload.analysis_timestamp
                : ""}
              {payload?.analysis_scope?.vdom ? " · VDOM " + payload.analysis_scope.vdom : ""}
            </p>
          </div>
          <div className="downloads">
            {!readonly && record.kind !== "diff" && record.formats.includes("json") && (
              <label>
                {t("Rapor biçimi", "Report profile")}
                <select value={profile} onChange={(e) => setProfile(e.target.value)}>
                  <option value="archive">
                    {t("Özgün HTML/PDF · Teknik Office", "Original HTML/PDF · Technical Office")}
                  </option>
                  <option value="executive">{t("Yönetici özeti", "Executive summary")}</option>
                  <option value="technical">{t("Teknik rapor", "Technical report")}</option>
                </select>
                {profile !== "archive" && (
                  <small>
                    {t("JSON ve ZIP özgün içeriği korur.", "JSON and ZIP retain the original content.")}
                  </small>
                )}
              </label>
            )}
            {!readonly &&
              (record.formats.length ? record.formats : ["html", "json", "pdf"]).map((format) => (
                <button
                  key={format}
                  type="button"
                  className="plain"
                  onClick={() =>
                    downloadAnalysis(
                      record.id,
                      format,
                      record.kind === "diff" ? "" : "?lang=" + t("tr", "en") + "&profile=" + profile,
                    ).catch((error) =>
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
                      const result = await api<{ id: number }>(
                        "analyses/" + record.id + "/rerun",
                        "POST",
                        {},
                      );
                      onSaved();
                      go("analyses/" + result.id);
                    } catch (error) {
                      onError(
                        errors[(error as Error).message] || t("Yeniden çalıştırılamadı", "Could not rerun"),
                      );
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
                      onError(
                        errors[(error as Error).message] || t("Yedek silinemedi", "Could not delete backup"),
                      );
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
      <SectionNav
        sections={payload ? sections : sections.slice(0, 1)}
        active={section}
        choose={selectSection}
        t={t}
      />
      <div id="analysis-start" className="analysis-start" />
      {payload?.finding_summary?.minimum_severity && (
        <p className="scope-banner">
          {t("Dışa aktarım filtresi", "Export filter")} ·{" "}
          {severityLabel(t, payload.finding_summary.minimum_severity)} · {findings.length} /{" "}
          {payload.finding_summary.total ?? record.summary.findings?.toString()}{" "}
          {t(
            "bulgu gösteriliyor. Puanlar tam analize aittir.",
            "findings shown. Scores reflect the full assessment.",
          )}
        </p>
      )}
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
                <option key={level} value={level}>
                  {severityLabel(t, level)}
                </option>
              ))}
            </select>
            <select value={category} onChange={(e) => setCategory(e.target.value)}>
              <option value="">{t("Tüm kategoriler", "All categories")}</option>
              {[...new Set(findings.map((finding) => finding.category))].map((item) => (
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
            {severity ? " · " + severityLabel(t, severity) : ""}
          </p>
          {pager}
          {visible.slice(offset, offset + 50).map((finding) => (
            <FindingCard
              key={finding.id}
              t={t}
              labels={labels}
              finding={finding}
              open={openFinding === finding.id}
              onToggle={() => setOpenFinding(openFinding === finding.id ? "" : finding.id)}
              task={tasksByRef.get(taskKey(finding.category, finding.id))}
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
          {pager}
        </section>
      )}
      {section === "rules" && management && (
        <Rules t={t} audit={management.rule_audit} policies={management.policies ?? []} findings={findings} />
      )}
      {section === "deadlines" && management?.deadlines && (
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
            rows={management.deadlines.map((d) => [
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
        management?.sdwan &&
        management.sdwan.map((group) => (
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
              rows={group.members.map((r) => [
                r.id,
                r.interface,
                r.zone || "—",
                text(r.checks),
                labels[r.status] || r.status,
              ])}
            />
            {group.unresolved.map((r) => (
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
          {!changes.length && <p>{t("Bu bölümde kayıt yok.", "No records in this section.")}</p>}
          {changes.map((item) => (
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

function SectionNav({
  sections,
  active,
  choose,
  t,
}: {
  sections: string[][];
  active: string;
  choose: (section: string) => void;
  t: Translate;
}) {
  const categories: [string, string[]][] = [
    [t("Genel", "General"), ["overview", "scope", "delta"]],
    [t("İnceleme", "Review"), ["findings", "rules", "nextgen", "ruleset"]],
    [t("Ağ", "Network"), ["zones", "interfaces", "ipv6", "vdoms", "sdwan", "nat", "network"]],
    [t("Erişim", "Access"), ["matrix", "paths", "targets", "whatif"]],
    [t("Kimlik", "Identity"), ["users", "vpn"]],
    [t("Denetim", "Audit"), ["vulnerabilities", "cis", "coverage", "hardening", "secrets"]],
  ];
  const groups = new Map<string, string[][]>();
  for (const item of sections) {
    const title = categories.find(([, keys]) => keys.includes(item[0]))?.[0] ?? t("Yönetim", "Management");
    if (!groups.has(title)) groups.set(title, []);
    groups.get(title)!.push(item);
  }
  return (
    <nav className="section-nav" aria-label={t("Analiz bölümleri", "Analysis sections")}>
      <select
        aria-label={t("Bölüm seç", "Select section")}
        value={active}
        onChange={(e) => choose(e.target.value)}
      >
        {[...groups].map(([title, items]) => (
          <optgroup label={title} key={title}>
            {items.map(([key, label]) => (
              <option key={key} value={key}>
                {label}
              </option>
            ))}
          </optgroup>
        ))}
      </select>
      {[...groups].map(([title, items]) => (
        <div key={title} className="section-group">
          <small>{title}</small>
          {items.map(([key, label]) => (
            <button
              type="button"
              key={key}
              className={active === key ? "" : "plain"}
              aria-current={active === key ? "page" : undefined}
              onClick={() => choose(key)}
            >
              {label}
            </button>
          ))}
        </div>
      ))}
    </nav>
  );
}
