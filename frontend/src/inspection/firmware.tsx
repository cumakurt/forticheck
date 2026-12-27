import { useMemo, useState } from "react";
import { DetailDialog, Translate, text, severityLabel } from "../shared";
import { CardHeading, Mark } from "../marks";
import { findingsOf, SimpleTable } from "./common";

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
        const hay = [
          item.cve,
          item.title,
          item.description,
          ...(item.cwe || []),
          ...(item.affected_ranges || []),
        ]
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
        (finding) => finding.id === selected.cve && finding.category === "firmware_vulnerability",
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
                      <span className={"sev-badge " + item.severity}>{severityLabel(t, item.severity)}</span>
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
                  <span className={"sev-badge " + selected.severity}>
                    {severityLabel(t, selected.severity)}
                  </span>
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
                <strong>
                  {audit.model || "—"} / {audit.build || "—"}
                </strong>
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
                  <span key={range} className="chip">
                    {range}
                  </span>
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
                  <a
                    href={`https://nvd.nist.gov/vuln/detail/${selected.cve}`}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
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
                  .filter(
                    (url: string) =>
                      url &&
                      url !== selected.vendor_advisory &&
                      !url.includes("nvd.nist.gov/vuln/detail/" + selected.cve),
                  )
                  .map((url: string) => (
                    <li key={url}>
                      <a href={url} target="_blank" rel="noopener noreferrer">
                        {url}
                      </a>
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
        <CardHeading mark="analyses">
          {t("Cihaz ve değerlendirme kapsamı", "Device and assessment scope")}
        </CardHeading>
        <div className="detail-grid">
          {[
            [t("Ana makine", "Hostname"), payload?.device_hostname],
            [t("Üretici", "Vendor"), payload?.device_vendor],
            ["FortiOS", payload?.firmware_version],
            [t("Analiz zamanı", "Analysis timestamp"), payload?.analysis_timestamp],
            ["VDOM", scope.vdom || inputs.vdom],
            [
              t("Tüm VDOM'lar", "All VDOMs"),
              scope.all_vdoms || inputs.all_vdoms ? t("Evet", "Yes") : t("Hayır", "No"),
            ],
            [
              t("Yalnızca hedef", "Only target"),
              scope.only_target || inputs.only_target ? t("Evet", "Yes") : t("Hayır", "No"),
            ],
            [
              t("İstisnalar", "Exceptions"),
              scope.exceptions || inputs.exceptions ? t("Uygulandı", "Applied") : t("Yok", "None"),
            ],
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
        <SimpleTable headings={[t("Hedef", "Target")]} rows={targets.map((item: any) => [item])} />
        <SimpleTable
          headings={[t("Girdi", "Input"), t("Durum", "Status")]}
          rows={[
            [
              t("Bölge güven seviyeleri", "Zone trust levels"),
              Object.keys(inputs.trust_overrides || {}).length || "—",
            ],
            [t("Özel kurallar", "Custom rules"), inputs.rules ? t("Yüklendi", "Loaded") : "—"],
            [t("Kabul edilen riskler", "Accepted risks"), inputs.exceptions ? t("Yüklendi", "Loaded") : "—"],
            [t("Yönetişim kaydı", "Governance register"), inputs.governance ? t("Yüklendi", "Loaded") : "—"],
            ["SHA-256", inputs.checksum || "—"],
          ]}
        />
      </section>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="coverage">
            {t("Aktif ve kullanılmayan bölgeler", "Active and unused zones")}
          </CardHeading>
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
            rows={(topology.edges || []).map((item: any) => [item.source, item.target, text(item.policies)])}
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
