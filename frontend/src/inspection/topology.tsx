import React, { useEffect, useMemo, useRef, useState } from "react";
import { Chart, Translate, text, severityLabel } from "../shared";
import { CardHeading } from "../marks";
import { TONE, findingsOf, pathsOf, Meter } from "./common";

export function PathBoard({ t, payload }: { t: Translate; payload: any }) {
  const paths = pathsOf(payload);
  const derived = paths.some((path: any) => path.derived);
  const internet = paths.filter((path: any) => path.is_internet_originating).length;
  const scores = useMemo(
    () => ({
      grid: { top: 16, left: 36, right: 16, bottom: 28 },
      tooltip: { trigger: "axis" },
      xAxis: {
        type: "category",
        data: paths.slice(0, 16).map((path: any) => path.id),
        axisLabel: { rotate: 35, fontSize: 10 },
      },
      yAxis: { type: "value", max: 100, splitLine: { lineStyle: { color: "#e7edf6" } } },
      series: [
        {
          type: "bar",
          data: paths.slice(0, 16).map((path: any) => ({
            value: path.risk_score,
            itemStyle: {
              color: path.risk_score >= 70 ? TONE.critical : path.risk_score >= 40 ? TONE.high : TONE.medium,
            },
          })),
        },
      ],
    }),
    [paths],
  );
  const topology = payload?.topology || {};
  const graph = useMemo(() => {
    const nodes = (topology.nodes || payload?.zones || []).map((node: any) => ({
      name: node.name,
      symbolSize: 18 + Math.round(Number(node.trust_level || 0) / 8),
      itemStyle: { color: Number(node.trust_level || 0) <= 20 ? TONE.high : "#275ddc" },
      value: node.trust_level,
    }));
    const links = (topology.edges || []).map((edge: any) => ({
      source: edge.source,
      target: edge.target,
    }));
    return {
      tooltip: { formatter: (item: any) => item.data?.name || `${item.data?.source} → ${item.data?.target}` },
      series: [
        {
          type: "graph",
          layout: "force",
          roam: true,
          draggable: true,
          label: { show: true, fontSize: 10 },
          force: { repulsion: 180, edgeLength: 80 },
          data: nodes,
          links,
          lineStyle: { color: "#9bb0cc" },
        },
      ],
    };
  }, [payload, topology]);
  if (!paths.length && !(topology.nodes || []).length)
    return <section className="card">{t("Saldırı yolu yok.", "No attack paths.")}</section>;
  return (
    <>
      {!!(topology.nodes || payload?.zones || []).length && (
        <section className="card">
          <CardHeading mark="network">{t("Ağ topolojisi", "Network topology")}</CardHeading>
          <p>
            {t(
              "Düğümler bölgeleri, çizgiler politika geçişlerini gösterir. Yakınlaştırıp sürükleyebilirsiniz.",
              "Nodes are zones and lines are policy transitions. Zoom and drag to inspect.",
            )}
          </p>
          <Chart className="topology" options={graph} />
        </section>
      )}
      {!paths.length && <section className="card">{t("Saldırı yolu yok.", "No attack paths.")}</section>}
      {!!paths.length && derived && (
        <p className="notice">
          {t(
            "Kayıtlı saldırı yolu yok. Bölgeler arası bağlantılar, güven ihlalleri ve geçişli erişim gösteriliyor.",
            "No stored attack paths. Zone connections, trust violations, and transitive access are shown.",
          )}
        </p>
      )}
      {!!paths.length && (
        <>
          <div className="inspect-stats">
            <div className="card inspect-stat">
              <small>{t("Yol", "Paths")}</small>
              <strong>{paths.length}</strong>
            </div>
            <div className="card inspect-stat">
              <small>{t("İnternet kaynaklı", "Internet originating")}</small>
              <strong>{internet}</strong>
            </div>
            <div className="card inspect-stat">
              <small>{t("En yüksek risk", "Highest risk")}</small>
              <strong>
                {Math.max(...paths.map((path: any) => Number(path.risk_score || 0))).toFixed(1)}
              </strong>
            </div>
          </div>
          <section className="card">
            <CardHeading mark="nextgen">{t("Yol risk puanları", "Path risk scores")}</CardHeading>
            <Chart options={scores} />
          </section>
          {paths.map((path: any) => (
            <article key={path.id} className="card path-card">
              <div className="row">
                <h3>
                  {path.id} · {path.start_zone} → {path.end_zone}
                </h3>
                <span className={"tag " + (path.risk_score >= 70 ? "red" : "")}>{path.risk_score}</span>
              </div>
              <p>
                {t("Güven kazancı", "Trust gain")}: {path.total_trust_gain} ·{" "}
                {path.is_internet_originating
                  ? t("İnternet kaynaklı", "Internet originating")
                  : t("İç kaynaklı", "Internal")}
              </p>
              <div className="path-flow">
                {(path.hops || []).map((hop: any, index: number) => (
                  <React.Fragment key={index}>
                    <span className="zone-chip">{hop.source_zone}</span>
                    <span className="path-arrow">→</span>
                  </React.Fragment>
                ))}
                <span className="zone-chip">{path.end_zone}</span>
              </div>
              <details>
                <summary>{t("Politika zinciri", "Policy chain")}</summary>
                <div className="scroll">
                  <table>
                    <thead>
                      <tr>
                        {[
                          t("Kaynak", "Source"),
                          t("Hedef", "Destination"),
                          t("Politika", "Policy"),
                          t("Servis", "Services"),
                          "Δ",
                        ].map((heading) => (
                          <th key={heading}>{heading}</th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {(path.hops || []).map((hop: any, index: number) => (
                        <tr key={index}>
                          <td>{hop.source_zone}</td>
                          <td>{hop.destination_zone}</td>
                          <td>{hop.policy_id}</td>
                          <td>{text(hop.services)}</td>
                          <td>{hop.trust_delta}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </details>
            </article>
          ))}
        </>
      )}
    </>
  );
}

export function ExposureBoard({ t, payload }: { t: Translate; payload: any }) {
  const matrix = payload?.zone_exposure_matrix || {};
  const unused = new Set(payload?.unused_zones || []);
  const [showUnused, setShowUnused] = useState(false);
  const names = [
    ...new Set([
      ...Object.keys(matrix),
      ...Object.values(matrix).flatMap((row: any) => Object.keys(row || {})),
    ]),
  ]
    .filter((name) => showUnused || !unused.has(name))
    .sort();
  const [picked, setPicked] = useState<{ from: string; to: string; services: string[] } | null>(null);
  const pairs = names.flatMap((from) =>
    names.flatMap((to) => {
      const services = Array.isArray(matrix[from]?.[to]) ? matrix[from][to] : [];
      return services.length ? [{ from, to, services }] : [];
    }),
  );
  if (!names.length)
    return <section className="card">{t("Maruziyet matrisi yok.", "No exposure matrix.")}</section>;
  const pick = (from: string, to: string) => {
    const services = Array.isArray(matrix[from]?.[to]) ? matrix[from][to] : [];
    setPicked({ from, to, services });
  };
  return (
    <section className="card">
      <CardHeading mark="targets">
        {t("Bölgeler arası maruziyet matrisi", "Zone-to-zone exposure matrix")}
      </CardHeading>
      <p>
        {t("Aktif bölgeler:", "Active zones:")} {text(payload?.active_zones)}
      </p>
      <p>
        {t(
          "Hücreye veya listedeki çifte tıklayın. Sayı kayıtlı servis adedidir. Yeşil 1–3, turuncu 4–8, kırmızı 9 ve üzeri.",
          "Click a cell or a listed pair. Values are recorded service counts. Green 1–3, orange 4–8, red 9 or more.",
        )}
      </p>
      {!!unused.size && (
        <label className="check">
          <input type="checkbox" checked={showUnused} onChange={(e) => setShowUnused(e.target.checked)} />
          {t("Kullanılmayan bölgeleri göster", "Show unused zones")} ({unused.size})
        </label>
      )}
      {picked && (
        <p className="notice">
          {picked.from} → {picked.to}:{" "}
          {picked.services.length
            ? picked.services.join(", ")
            : t("Kayıtlı servis yok", "No services recorded")}
        </p>
      )}
      {!!pairs.length && (
        <div className="pair-list">
          {pairs.map((pair) => (
            <button
              key={pair.from + ">" + pair.to}
              type="button"
              className={
                "pair-pick" + (picked?.from === pair.from && picked?.to === pair.to ? " selected" : "")
              }
              onClick={() => pick(pair.from, pair.to)}
            >
              <strong>
                {pair.from} → {pair.to}
              </strong>
              <small>
                {pair.services.length} · {pair.services.slice(0, 4).join(", ")}
              </small>
            </button>
          ))}
        </div>
      )}
      <div className="heatmap-wrap">
        <table className="heatmap">
          <thead>
            <tr>
              <th>{t("Kaynak \\ Hedef", "From \\ To")}</th>
              {names.map((name) => (
                <th key={name}>
                  <button
                    type="button"
                    className="heat-head"
                    onClick={() => pick(picked?.from || names[0], name)}
                  >
                    {name}
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {names.map((source) => (
              <tr key={source}>
                <th>
                  <button
                    type="button"
                    className="heat-head"
                    onClick={() => pick(source, picked?.to || names[0])}
                  >
                    {source}
                  </button>
                </th>
                {names.map((target) => {
                  const services = Array.isArray(matrix[source]?.[target]) ? matrix[source][target] : [];
                  const count = services.length;
                  const tone = count === 0 ? "zero" : count <= 3 ? "low" : count <= 8 ? "med" : "high";
                  const selected = picked?.from === source && picked?.to === target;
                  return (
                    <td key={target}>
                      <button
                        type="button"
                        className={"heat " + tone + (selected ? " picked" : "")}
                        title={count ? services.join(", ") : t("Kayıtlı servis yok", "No services recorded")}
                        onClick={() => pick(source, target)}
                      >
                        {count}
                      </button>
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export function ZoneBoard({
  t,
  payload,
  onFindings,
}: {
  t: Translate;
  payload: any;
  onFindings?: (zone: string) => void;
}) {
  const zones = payload?.zones || [];
  const [picked, setPicked] = useState("");
  const detailRef = useRef<HTMLElement>(null);
  useEffect(() => {
    if (picked) detailRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  }, [picked]);
  const chart = useMemo(
    () => ({
      grid: { top: 16, left: 36, right: 16, bottom: 40 },
      tooltip: { trigger: "axis" },
      xAxis: { type: "category", data: zones.map((zone: any) => zone.name), axisLabel: { rotate: 30 } },
      yAxis: { type: "value", max: 100, splitLine: { lineStyle: { color: "#e7edf6" } } },
      series: [
        { type: "bar", data: zones.map((zone: any) => zone.trust_level), itemStyle: { color: "#275ddc" } },
      ],
    }),
    [zones],
  );
  const zone = zones.find((item: any) => item.name === picked);
  const matrix = payload?.zone_exposure_matrix || {};
  const outbound = Object.entries(matrix[picked] || {}).filter(
    ([, services]) => Array.isArray(services) && services.length,
  );
  const inbound = Object.entries(matrix).flatMap(([source, row]: [string, any]) => {
    const services = row?.[picked];
    return Array.isArray(services) && services.length ? [[source, services] as const] : [];
  });
  const related = findingsOf(payload).filter((finding) => (finding.affected_zones || []).includes(picked));
  const relatedPaths = pathsOf(payload).filter(
    (path: any) => path.start_zone === picked || path.end_zone === picked,
  );
  return (
    <>
      <section className="card">
        <CardHeading mark="coverage">{t("Bölge güven seviyeleri", "Zone trust levels")}</CardHeading>
        {zones.length ? (
          <Chart options={chart} onPick={(params) => setPicked(String(params.name || ""))} />
        ) : (
          <p>{t("Bölge yok.", "No zones.")}</p>
        )}
      </section>
      {zone && (
        <section className="card zone-detail" ref={detailRef}>
          <div className="row">
            <h2>
              {zone.name} · {zone.trust_level}
            </h2>
            {onFindings && (
              <button type="button" className="plain" onClick={() => onFindings(zone.name)}>
                {t("Bulguları aç", "Open findings")}
              </button>
            )}
          </div>
          <div className="detail-grid">
            <div>
              <small>{t("Arayüzler", "Interfaces")}</small>
              <strong>{text(zone.interfaces)}</strong>
            </div>
            <div>
              <small>{t("Giden bağlantı", "Outbound")}</small>
              <strong>{outbound.length}</strong>
            </div>
            <div>
              <small>{t("Gelen bağlantı", "Inbound")}</small>
              <strong>{inbound.length}</strong>
            </div>
            <div>
              <small>{t("Bulgu", "Findings")}</small>
              <strong>{related.length}</strong>
            </div>
          </div>
          {!!outbound.length && (
            <>
              <h3>{t("Giden maruziyet", "Outbound exposure")}</h3>
              <ul className="insights">
                {outbound.map(([target, services]) => (
                  <li key={String(target)}>
                    <span>
                      {zone.name} → {target}
                    </span>
                    <b>{text(services)}</b>
                  </li>
                ))}
              </ul>
            </>
          )}
          {!!inbound.length && (
            <>
              <h3>{t("Gelen maruziyet", "Inbound exposure")}</h3>
              <ul className="insights">
                {inbound.map(([source, services]) => (
                  <li key={String(source)}>
                    <span>
                      {source} → {zone.name}
                    </span>
                    <b>{text(services)}</b>
                  </li>
                ))}
              </ul>
            </>
          )}
          {!!relatedPaths.length && (
            <>
              <h3>{t("İlgili yollar", "Related paths")}</h3>
              <ul className="insights">
                {relatedPaths.slice(0, 12).map((path: any) => (
                  <li key={path.id}>
                    <span>
                      {path.id} · {path.start_zone} → {path.end_zone}
                    </span>
                    <b>{Number(path.risk_score || 0).toFixed(1)}</b>
                  </li>
                ))}
              </ul>
            </>
          )}
          {!!related.length && (
            <>
              <h3>{t("İlgili bulgular", "Related findings")}</h3>
              <ul className="insights">
                {related.slice(0, 12).map((finding) => (
                  <li key={finding.id}>
                    <span>{finding.title}</span>
                    <b>{severityLabel(t, finding.severity)}</b>
                  </li>
                ))}
              </ul>
            </>
          )}
        </section>
      )}
      <section className="card">
        <div className="zone-grid">
          {zones.map((item: any) => (
            <button
              key={item.name}
              type="button"
              className={"zone-card" + (picked === item.name ? " selected" : "")}
              onClick={() => setPicked(item.name)}
            >
              <div className="row">
                <h3>{item.name}</h3>
                <span className="tag">{item.trust_level}</span>
              </div>
              <Meter label={t("Güven", "Trust")} value={Number(item.trust_level)} tone="blue" />
              <p>{text(item.interfaces)}</p>
            </button>
          ))}
        </div>
      </section>
    </>
  );
}

export function InterfaceBoard({ t, payload }: { t: Translate; payload: any }) {
  const rows = payload?.interfaces || [];
  const types = [...new Set(rows.map((item: any) => item.type || "—"))];
  const chart = useMemo(
    () => ({
      tooltip: { trigger: "item" },
      series: [
        {
          type: "pie",
          radius: ["46%", "70%"],
          data: types.map((type) => ({
            name: String(type),
            value: rows.filter((item: any) => (item.type || "—") === type).length,
          })),
        },
      ],
    }),
    [rows, types],
  );
  return (
    <>
      <section className="card">
        <CardHeading mark="network">{t("Arayüz türleri", "Interface types")}</CardHeading>
        {rows.length ? (
          <Chart className="donut" options={chart} />
        ) : (
          <p>{t("Arayüz yok.", "No interfaces.")}</p>
        )}
      </section>
      <section className="card">
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[
                  t("Ad", "Name"),
                  t("Bölge", "Zone"),
                  "IP",
                  t("Tür", "Type"),
                  t("Açıklama", "Description"),
                ].map((heading) => (
                  <th key={heading}>{heading}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((item: any) => (
                <tr key={item.name}>
                  <td>{item.name}</td>
                  <td>
                    <span className="chip">{item.zone}</span>
                  </td>
                  <td>{item.ip}</td>
                  <td>{item.type}</td>
                  <td>{item.description || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}
