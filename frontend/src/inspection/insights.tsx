import React, { useMemo, useState } from "react";
import { Chart, DetailDialog, Translate, text, severityLabel } from "../shared";
import { Mark } from "../marks";
import {
  MITRE_TACTICS,
  MITRE_TECHNIQUES,
  techniqueUrl,
  tacticUrl,
  type Labels,
  type Finding,
  findingsOf,
  Meter,
} from "./common";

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
      series: [
        { type: "bar", data: blast.map(([, row]) => row.reachable_count), itemStyle: { color: "#fa8737" } },
      ],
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
  const selectedTactics = selected?.mitre_tactics?.length
    ? selected.mitre_tactics
    : Array.from(new Set((selected?.mitre || []).flatMap((item) => MITRE_TECHNIQUES[item]?.[1] || [])));
  const findingForBlast = (zone: string) => findingFor((finding) => finding.id === `BLAST-RADIUS-${zone}`);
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
      if (
        item.interface &&
        (details.interface === item.interface || (details.interfaces || []).includes(item.interface))
      )
        return true;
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
          value={
            payload?.segmentation_effectiveness == null
              ? null
              : Number(payload.segmentation_effectiveness) * 100
          }
        />
        <div className="pair">
          <button
            type="button"
            className="pair-card clickable-card"
            onClick={() =>
              setSelected(findingFor((finding) => finding.category === "transitive_access") || null)
            }
          >
            <strong>{transitive.length}</strong>
            <small>{t("Geçişli erişim", "Transitive access")}</small>
          </button>
          <button
            type="button"
            className="pair-card clickable-card"
            onClick={() =>
              setSelected(findingFor((finding) => finding.category === "implicit_trust") || null)
            }
          >
            <strong>{implicit.length}</strong>
            <small>{t("Örtük güven", "Implicit trust")}</small>
          </button>
        </div>
      </section>
      <section className="card">
        <div className="row">
          <h2>
            {t("İleri analiz bulguları", "Advanced analysis findings")} · {nextgenFindings.length}
          </h2>
          <small>
            {t(
              "Detay ve ilgili kurallar için bir bulguya tıklayın.",
              "Click a finding to inspect its related rules.",
            )}
          </small>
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
                <span className={"sev-badge " + finding.severity}>{severityLabel(t, finding.severity)}</span>
                <strong>{finding.title}</strong>
                <small>
                  {labels?.[finding.category] || finding.category} · {t("risk", "risk")}{" "}
                  {Number(finding.risk_score || 0).toFixed(1)}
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
          {blast.length ? (
            <Chart options={blastChart} />
          ) : (
            <p>{t("Etki alanı verisi yok.", "No blast radius data.")}</p>
          )}
        </section>
        <section className="card">
          <h2>{t("Yanal hareket", "Lateral movement")}</h2>
          {lateral.length ? (
            <Chart options={lateralChart} />
          ) : (
            <p>{t("Yanal hareket puanı yok.", "No lateral movement scores.")}</p>
          )}
        </section>
      </div>
      <section className="card">
        <h3>{t("Etki alanı ayrıntısı", "Blast radius detail")}</h3>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[
                  t("Bölge", "Zone"),
                  t("Erişilen", "Reachable"),
                  t("Hassas", "Sensitive"),
                  t("Güven", "Trust"),
                ].map((heading) => (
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
                {[
                  t("Kaynak", "Source"),
                  t("Hedef", "Destination"),
                  t("Derinlik", "Depth"),
                  t("Politikalar", "Policies"),
                ].map((heading) => (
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
                  <span className={"sev-badge " + selected.severity}>
                    {severityLabel(t, selected.severity)}
                  </span>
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
                        {rule?.vdom || policy?.vdom || "root"} / #{policyId}{" "}
                        {rule?.name || policy?.name || path?.policy_name || ""}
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
                          {t("Sıra", "Position")} {rule.position} · {t("Zamanlama", "Schedule")}{" "}
                          {rule.schedule || "—"} · logtraffic {rule.logging || "—"}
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
                          <small>
                            {t("Ek alanlar", "Other fields")}: {text(rule.qualifiers)}
                          </small>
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
                          {path.source} → {path.destination} · {t("Servisler", "Services")}:{" "}
                          {text(path.services)}
                        </p>
                      )
                    )}
                    {!rule && !path && (
                      <p className="muted">
                        {t(
                          "Kural ayrıntısı bu raporda saklanmamış.",
                          "Rule details are not stored in this report.",
                        )}
                      </p>
                    )}
                    {policy && (
                      <small>
                        {t("Sahip", "Owner")}: {policy.owner || "—"} · {t("Onay", "Approval")}:{" "}
                        {policy.approved_by || "—"}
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
