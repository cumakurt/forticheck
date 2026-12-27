import { useMemo, useState } from "react";
import { Chart, Translate, api, text } from "../shared";
import { CardHeading } from "../marks";
import { SimpleTable } from "./common";

export function TargetBoard({ t, payload }: { t: Translate; payload: any }) {
  const rows = payload?.target_analyses || [];
  const internet = rows.filter((item: any) => item.internet_accessible).length;
  const chart = useMemo(
    () => ({
      tooltip: { trigger: "item" },
      series: [
        {
          type: "pie",
          radius: ["46%", "70%"],
          data: [
            { name: t("İnternetten erişilir", "Internet reachable"), value: internet },
            { name: t("İç erişim", "Internal only"), value: Math.max(0, rows.length - internet) },
          ],
        },
      ],
    }),
    [internet, rows.length, t],
  );
  return (
    <>
      <section className="card">
        <CardHeading mark="targets">{t("Hedef IP analizi", "Target IP analysis")}</CardHeading>
        {rows.length ? (
          <Chart className="donut" options={chart} />
        ) : (
          <p>{t("Hedef verilmedi.", "No targets were supplied.")}</p>
        )}
      </section>
      {rows.map((item: any) => (
        <section className="card" key={item.target}>
          <h3>
            {item.target} · {item.highest_risk}
          </h3>
          <p>{(item.risk_summary || []).join(" ")}</p>
          <SimpleTable
            headings={[
              t("Yön", "Direction"),
              t("Politika", "Policy"),
              t("Kaynak", "Source"),
              t("Hedef", "Destination"),
              t("Servis", "Service"),
            ]}
            rows={[...(item.inbound || []), ...(item.outbound || [])].map((entry: any) => [
              entry.direction,
              `${entry.policy_id} · ${entry.policy_name}`,
              text(entry.source_addresses),
              text(entry.destination_addresses),
              text(entry.services),
            ])}
          />
        </section>
      ))}
    </>
  );
}

export function InventoryBoard({ t, payload }: { t: Translate; payload: any }) {
  const services = payload?.internet_services || [];
  const vips = payload?.vip_mappings || [];
  const isolation = payload?.zone_isolation?.violations || [];
  const isolationZones = payload?.zone_isolation || {};
  const isolationMatrix = isolationZones.matrix || {};
  const flows = payload?.traffic_flows?.zone_connectivity || [];
  const complexity = payload?.policy_complexity || [];
  const accepted = payload?.accepted_findings || [];
  const talkers = payload?.traffic_flows?.top_talkers || [];
  const unused = payload?.traffic_flows?.unused_policies || [];
  const traffic = payload?.traffic_flows || {};
  const routes = payload?.coverage?.routes?.static || [];
  const complexityChart = useMemo(
    () => ({
      grid: { top: 8, left: 8, right: 24, bottom: 8, containLabel: true },
      tooltip: { trigger: "axis" },
      xAxis: { type: "value" },
      yAxis: {
        type: "category",
        inverse: true,
        data: complexity.slice(0, 12).map((item: any) => String(item.policy_id)),
      },
      series: [
        {
          type: "bar",
          data: complexity.slice(0, 12).map((item: any) => item.score),
          itemStyle: { color: "#4384ed" },
        },
      ],
    }),
    [complexity],
  );
  return (
    <>
      <section className="card">
        <CardHeading mark="network">{t("İnternet maruziyeti", "Internet exposure")}</CardHeading>
        {services.length ? (
          <SimpleTable
            headings={[
              t("Politika", "Policy"),
              t("Kaynak bölgeler", "Source zones"),
              t("İç IP", "Internal IP"),
              t("Servis", "Service"),
              t("Portlar", "Ports"),
              "VIP",
              t("Yönetim", "Management"),
              t("Günlük", "Logging"),
            ]}
            rows={services.map((item: any) => [
              `${item.policy_id} · ${item.policy_name}`,
              text(item.source_zones),
              item.internal_ip,
              text(item.services),
              text(item.ports),
              item.vip_forwarded ? t("Evet", "Yes") : t("Hayır", "No"),
              item.management ? t("Evet", "Yes") : t("Hayır", "No"),
              item.logging ? t("Açık", "On") : t("Kapalı", "Off"),
            ])}
          />
        ) : (
          <p>{t("İnternete açık servis yok.", "No Internet-facing services.")}</p>
        )}
      </section>
      <section className="card">
        <CardHeading mark="nat">VIP / DNAT</CardHeading>
        {vips.length ? (
          <SimpleTable
            headings={[
              t("Ad", "Name"),
              t("Dış IP", "External IP"),
              t("Eşlenen IP", "Mapped IP"),
              t("Arayüz", "Interface"),
              t("Protokol", "Protocol"),
              t("Port", "Port"),
              t("Port yönlendirme", "Port forward"),
            ]}
            rows={vips.map((item: any) => [
              item.name,
              item.external_ip || "—",
              item.mapped_ip || "—",
              item.external_interface || "—",
              item.protocol || "—",
              `${item.external_port || "—"} → ${item.mapped_port || "—"}`,
              item.port_forward ? t("Evet", "Yes") : t("Hayır", "No"),
            ])}
          />
        ) : (
          <p>{t("VIP eşlemesi yok.", "No VIP mappings.")}</p>
        )}
      </section>
      <section className="card">
        <CardHeading mark="coverage">{t("Bölge izolasyonu", "Zone isolation")}</CardHeading>
        <SimpleTable
          headings={[t("Sınıf", "Class"), t("Bölgeler", "Zones")]}
          rows={[
            [t("WAN bölgeleri", "WAN zones"), text(isolationZones.wan_zones)],
            [t("Yönetim bölgeleri", "Management zones"), text(isolationZones.management_zones)],
            ["DMZ", text(isolationZones.dmz_zones)],
          ]}
        />
        {isolation.length ? (
          <SimpleTable
            headings={[
              t("Kaynak", "Source"),
              t("Hedef", "Destination"),
              t("Risk", "Risk"),
              t("Politikalar", "Policies"),
              t("Açıklama", "Description"),
            ]}
            rows={isolation.map((item: any) => [
              item.source,
              item.destination,
              item.risk,
              text(item.policies),
              item.description,
            ])}
          />
        ) : (
          <p>{t("İzolasyon ihlali yok.", "No isolation violations.")}</p>
        )}
        {Object.keys(isolationMatrix).length > 0 && (
          <>
            <h3>{t("İzolasyon matrisi", "Isolation matrix")}</h3>
            <SimpleTable
              headings={[
                t("Kaynak", "Source"),
                t("Hedef", "Destination"),
                t("Politikalar", "Policies"),
                t("Risk", "Risk"),
                t("İhlal", "Violation"),
                t("Açıklama", "Description"),
              ]}
              rows={Object.entries(isolationMatrix).flatMap(([source, row]: [string, any]) =>
                Object.entries(row || {}).map(([destination, cell]: [string, any]) => [
                  source,
                  destination,
                  text(cell.policies),
                  cell.risk,
                  cell.violation ? t("Evet", "Yes") : t("Hayır", "No"),
                  cell.description || "—",
                ]),
              )}
            />
          </>
        )}
      </section>
      <section className="card">
        <CardHeading mark="network">{t("Trafik akışları", "Traffic flows")}</CardHeading>
        <div className="inspect-stats compact">
          <div className="inspect-stat">
            <small>{t("Bölge", "Zones")}</small>
            <strong>{traffic.zone_count ?? 0}</strong>
          </div>
          <div className="inspect-stat">
            <small>{t("Akış", "Flows")}</small>
            <strong>{traffic.flow_count ?? 0}</strong>
          </div>
          <div className="inspect-stat">
            <small>{t("Kullanılmayan politika", "Unused policies")}</small>
            <strong>{unused.length}</strong>
          </div>
        </div>
        {flows.length ? (
          <SimpleTable
            headings={[
              t("Kaynak", "Source"),
              t("Hedef", "Destination"),
              t("Ağırlık", "Weight"),
              t("Politikalar", "Policies"),
            ]}
            rows={flows.map((item: any) => [
              item.source,
              item.destination,
              item.weight ?? "—",
              text(item.policies),
            ])}
          />
        ) : (
          <p>{t("Akış yok.", "No flows.")}</p>
        )}
      </section>
      <section className="card">
        <CardHeading mark="network">{t("En yoğun konuşmacılar", "Top talkers")}</CardHeading>
        {talkers.length ? (
          <SimpleTable
            headings={[t("Bölge", "Zone"), t("Bağlantı", "Connections")]}
            rows={talkers.map((item: any) => [item.zone, item.connections])}
          />
        ) : (
          <p>{t("Konuşmacı verisi yok.", "No talker data.")}</p>
        )}
      </section>
      <section className="card">
        <CardHeading mark="rules">{t("Kullanılmayan politikalar", "Unused policies")}</CardHeading>
        {unused.length ? (
          <SimpleTable
            headings={[t("Politika", "Policy"), t("Ad", "Name")]}
            rows={unused.map((item: any) => [
              typeof item === "object" ? item.policy_id || item.id : item,
              typeof item === "object" ? item.name || "—" : "—",
            ])}
          />
        ) : (
          <p>{t("Kullanılmayan politika yok.", "No unused policies.")}</p>
        )}
      </section>
      <section className="card">
        <CardHeading mark="network">{t("Statik rotalar", "Static routes")}</CardHeading>
        {routes.length ? (
          <SimpleTable
            headings={["ID", t("Hedef", "Destination"), t("Ağ geçidi", "Gateway"), t("Arayüz", "Interface")]}
            rows={routes.map((item: any) => [
              item.id,
              item.destination,
              item.gateway || "—",
              item.interface || "—",
            ])}
          />
        ) : (
          <p>{t("Rota yok.", "No routes.")}</p>
        )}
      </section>
      <section className="card">
        <CardHeading mark="nextgen">{t("Politika karmaşıklığı", "Policy complexity")}</CardHeading>
        {complexity.length ? <Chart options={complexityChart} /> : null}
        {complexity.length ? (
          <SimpleTable
            headings={[
              t("Politika", "Policy"),
              t("Puan", "Score"),
              t("Nesneler", "Objects"),
              t("Grup", "Groups"),
            ]}
            rows={complexity
              .slice(0, 20)
              .map((item: any) => [
                `${item.policy_id} · ${item.policy_name}`,
                item.score,
                `${item.source_count}/${item.destination_count}/${item.service_count}`,
                item.group_count ?? 0,
              ])}
          />
        ) : (
          <p>{t("Karmaşıklık verisi yok.", "No complexity data.")}</p>
        )}
      </section>
      {accepted.length > 0 && (
        <section className="card">
          <CardHeading mark="findings">{t("Kabul edilen riskler", "Accepted risks")}</CardHeading>
          <SimpleTable
            headings={[t("Bulgu", "Finding"), t("Kategori", "Category"), t("Gerekçe", "Justification")]}
            rows={accepted.map((item: any) => [item.title, item.category, item.justification || "—"])}
          />
        </section>
      )}
      {payload?.remediation_script && (
        <section className="card">
          <div className="row">
            <CardHeading mark="reports">{t("Düzeltme betiği", "Remediation script")}</CardHeading>
            <button
              type="button"
              className="plain"
              onClick={() => {
                const blob = new Blob([payload.remediation_script], { type: "text/plain" });
                const url = URL.createObjectURL(blob);
                const link = document.createElement("a");
                link.href = url;
                link.download = "forticheck-remediation.conf";
                link.click();
                URL.revokeObjectURL(url);
              }}
            >
              {t("İndir", "Download")}
            </button>
          </div>
          <pre className="scroll">{payload.remediation_script}</pre>
        </section>
      )}
    </>
  );
}

export function WhatIfBoard({
  t,
  payload,
  reportId,
  readonly,
  canLive,
  onError,
}: {
  t: Translate;
  payload: any;
  reportId: number;
  readonly: boolean;
  canLive?: boolean;
  onError: (message: string) => void;
}) {
  const rows = payload?.what_if || [];
  const [live, setLive] = useState<{
    disabled: string[];
    attack_paths: number;
    exposure_pairs: number;
  } | null>(null);
  const [busy, setBusy] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  async function calculate(ids: string[]) {
    if (!ids.length) return;
    setBusy(ids.join(","));
    try {
      const body = new FormData();
      for (const id of ids) body.append("policy_id", id);
      setLive(await api("analyses/" + reportId + "/what-if", "POST", body));
    } catch (error) {
      onError((error as Error).message);
    } finally {
      setBusy("");
    }
  }
  const chart = useMemo(
    () => ({
      tooltip: { trigger: "axis" },
      legend: { bottom: 0 },
      grid: { top: 16, left: 36, right: 16, bottom: 48 },
      xAxis: { type: "category", data: rows.map((row: any) => String(row.policy_id)) },
      yAxis: { type: "value" },
      series: [
        {
          name: t("Kapanan yol", "Closed paths"),
          type: "bar",
          data: rows.map((row: any) => row.closed_paths),
          itemStyle: { color: "#13ab91" },
        },
        {
          name: t("Kalan yol", "Remaining paths"),
          type: "bar",
          data: rows.map((row: any) => row.remaining_paths),
          itemStyle: { color: "#e9485e" },
        },
      ],
    }),
    [rows, t],
  );
  return (
    <section className="card">
      <CardHeading mark="targets">{t("Kural kapatma senaryoları", "Policy disable scenarios")}</CardHeading>
      {!!rows.length && <Chart options={chart} />}
      <p>
        {t(
          "Her satır, ilgili kural kapatılırsa kalan saldırı yolu ve maruziyet çiftini gösterir.",
          "Each row shows remaining attack paths and exposure pairs if that policy is disabled.",
        )}
      </p>
      {!canLive && (
        <p className="notice">
          {t(
            "Canlı yeniden hesaplama için analiz sırasında yedeği şifreli saklayın.",
            "Keep an encrypted backup during analysis to recalculate a scenario live.",
          )}
        </p>
      )}
      {!rows.length && <p>{t("Senaryo yok.", "No scenarios.")}</p>}
      {!!rows.length && !readonly && canLive && (
        <div className="toolbar">
          <button
            type="button"
            disabled={!!busy || !selected.length}
            onClick={() => void calculate(selected)}
          >
            {t("Seçilenleri hesapla", "Recalculate selected")} ({selected.length})
          </button>
          <small>
            {t(
              "Birden fazla politikayı birlikte kapatarak etkiyi karşılaştırın.",
              "Combine multiple disabled policies to compare their effect.",
            )}
          </small>
        </div>
      )}
      {!!rows.length && (
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[
                  t("Politika", "Policy"),
                  t("Temel yol", "Baseline paths"),
                  t("Temel çift", "Baseline pairs"),
                  t("Kapanan yol", "Closed paths"),
                  t("Kalan yol", "Remaining paths"),
                  t("Kapanan çift", "Closed pairs"),
                  t("Kalan çift", "Remaining pairs"),
                  "",
                ].map((heading) => (
                  <th key={heading}>{heading}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((row: any) => (
                <tr key={row.policy_id}>
                  <td>
                    {!readonly && canLive && (
                      <input
                        type="checkbox"
                        aria-label={String(row.policy_id)}
                        checked={selected.includes(String(row.policy_id))}
                        onChange={(event) => {
                          const id = String(row.policy_id);
                          setSelected((current) =>
                            event.target.checked ? [...current, id] : current.filter((item) => item !== id),
                          );
                        }}
                      />
                    )}{" "}
                    {row.policy_id}
                  </td>
                  <td>{row.baseline_paths}</td>
                  <td>{row.baseline_pairs}</td>
                  <td>{row.closed_paths}</td>
                  <td>{row.remaining_paths}</td>
                  <td>{row.closed_pairs}</td>
                  <td>{row.remaining_pairs}</td>
                  <td>
                    {!readonly && canLive && (
                      <button
                        type="button"
                        className="plain"
                        disabled={!!busy}
                        onClick={() => void calculate([String(row.policy_id)])}
                      >
                        {t("Yeniden hesapla", "Recalculate")}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {live && (
        <p className="notice">
          {t("Canlı sonuç", "Live result")}: {live.disabled?.join(", ")} · {t("kalan yol", "remaining paths")}{" "}
          {live.attack_paths} · {t("kalan çift", "remaining pairs")} {live.exposure_pairs}{" "}
          <button
            type="button"
            className="plain"
            onClick={() => {
              const url = URL.createObjectURL(
                new Blob([JSON.stringify(live, null, 2)], { type: "application/json" }),
              );
              const link = document.createElement("a");
              link.href = url;
              link.download = "forticheck-what-if.json";
              link.click();
              URL.revokeObjectURL(url);
            }}
          >
            {t("JSON indir", "Download JSON")}
          </button>
        </p>
      )}
    </section>
  );
}

export function Ipv6Board({ t, payload }: { t: Translate; payload: any }) {
  const ipv6 = payload?.ipv6 || {};
  const policies = ipv6.policies || [];
  const addresses = ipv6.addresses || [];
  return (
    <>
      <div className="inspect-stats">
        <div className="card inspect-stat">
          <small>{t("IPv6 politika", "IPv6 policies")}</small>
          <strong>{ipv6.policy_count ?? policies.length}</strong>
        </div>
        <div className="card inspect-stat">
          <small>{t("IPv6 adres", "IPv6 addresses")}</small>
          <strong>{ipv6.address_count ?? addresses.length}</strong>
        </div>
        <div className="card inspect-stat">
          <small>{t("İnternet kabulü", "Internet accepts")}</small>
          <strong>{(ipv6.internet_accepts || []).length}</strong>
        </div>
      </div>
      <section className="card">
        <CardHeading mark="network">{t("IPv6 politikaları", "IPv6 policies")}</CardHeading>
        {!policies.length && <p>{t("IPv6 politika yok.", "No IPv6 policies.")}</p>}
        {!!policies.length && (
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  {[
                    "ID",
                    t("Ad", "Name"),
                    t("Karar", "Action"),
                    t("Kaynak", "Source"),
                    t("Hedef", "Destination"),
                    t("Servis", "Service"),
                  ].map((heading) => (
                    <th key={heading}>{heading}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {policies.map((policy: any) => (
                  <tr key={policy.id}>
                    <td>{policy.id}</td>
                    <td>{policy.name || "—"}</td>
                    <td>{policy.action}</td>
                    <td>{text(policy.source_addresses)}</td>
                    <td>{text(policy.destination_addresses)}</td>
                    <td>{text(policy.services)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      <section className="card">
        <CardHeading mark="network">{t("IPv6 adresleri", "IPv6 addresses")}</CardHeading>
        {!addresses.length && <p>{t("IPv6 adres nesnesi yok.", "No IPv6 address objects.")}</p>}
        {!!addresses.length && (
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  {[t("Ad", "Name"), t("Önek", "Prefix")].map((heading) => (
                    <th key={heading}>{heading}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {addresses.map((item: any) => (
                  <tr key={item.name}>
                    <td>{item.name}</td>
                    <td>{item.prefix || text(item.resolved)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
