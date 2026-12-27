import React, { useMemo } from "react";
import { Chart, Translate, text } from "./shared";
import { CardHeading } from "./marks";
import { Meter } from "./inspect";

function MiniTable({ headings, rows }: { headings: string[]; rows: React.ReactNode[][] }) {
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            {headings.map((heading) => (
              <th key={heading}>{heading}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.length ? (
            rows.map((row, index) => (
              <tr key={index}>
                {row.map((cell, cellIndex) => (
                  <td key={cellIndex}>{cell}</td>
                ))}
              </tr>
            ))
          ) : (
            <tr>
              <td colSpan={headings.length}>—</td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}

export function NetworkBoard({ t, payload }: { t: Translate; payload: any }) {
  const audit = payload?.network_audit || {};
  const interfaces = audit.interfaces || [];
  const references = audit.references?.missing || {};
  const routes = audit.routes || {};
  const overlaps = audit.overlaps || [];
  const cleartext = audit.cleartext_management || [];
  const vlanConflicts = audit.vlan_conflicts || [];
  const zones = audit.zones || [];
  const duplicateMembers = audit.duplicate_zone_members || [];
  const emptyZones = audit.empty_zones || [];
  const equalCostDefaults = routes.equal_cost_defaults || [];
  const score = audit.score == null ? null : Number(audit.score);
  const missingRows = Object.entries(references).flatMap(([kind, values]: [string, any]) =>
    (Array.isArray(values) ? values : []).map((item: any) => [kind, item]),
  );
  const chart = useMemo(
    () => ({
      grid: { top: 16, left: 120, right: 24, bottom: 24 },
      tooltip: { trigger: "axis" },
      xAxis: { type: "value", minInterval: 1, splitLine: { lineStyle: { color: "#e7edf6" } } },
      yAxis: {
        type: "category",
        data: Object.keys(references),
      },
      series: [
        {
          type: "bar",
          data: Object.values(references).map((items: any) => (Array.isArray(items) ? items.length : 0)),
          itemStyle: { color: "#e9485e", borderRadius: [0, 4, 4, 0] },
        },
      ],
    }),
    [references],
  );
  return (
    <>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="network">{t("Ağ bütünlüğü puanı", "Network integrity score")}</CardHeading>
          <Meter label={t("Ağ bütünlüğü", "Network integrity")} value={score} tone={score != null && score < 50 ? "red" : "mint"} />
          <p>
            {t(
              "Arayüz alt ağ çakışmaları, VLAN çakışmaları, yönetim protokolleri, referans bütünlüğü ve statik rota tutarlılığı.",
              "Interface subnet overlaps, VLAN conflicts, management protocols, reference integrity and static route consistency.",
            )}
          </p>
        </section>
        <section className="card">
          <div className="inspect-stats compact">
            <div className="inspect-stat">
              <small>{t("Arayüz", "Interfaces")}</small>
              <strong>{interfaces.length}</strong>
            </div>
            <div className="inspect-stat">
              <small>{t("Çakışma", "Overlaps")}</small>
              <strong>{overlaps.length}</strong>
            </div>
            <div className="inspect-stat">
              <small>{t("Eksik referans", "Missing refs")}</small>
              <strong>{missingRows.length}</strong>
            </div>
            <div className="inspect-stat">
              <small>{t("Statik rota", "Static routes")}</small>
              <strong>{(routes.static || []).length}</strong>
            </div>
          </div>
          <div className="pair">
            <div className="pair-card">
              <strong>{(routes.defaults || []).length}</strong>
              <small>{t("Varsayılan rota", "Default routes")}</small>
            </div>
            <div className="pair-card">
              <strong>{(routes.gateway_issues || []).length}</strong>
              <small>{t("Ağ geçidi sorunu", "Gateway issues")}</small>
            </div>
            <div className="pair-card">
              <strong>{cleartext.length}</strong>
              <small>{t("Açık yönetim", "Clear management")}</small>
            </div>
            <div className="pair-card">
              <strong>{vlanConflicts.length}</strong>
              <small>VLAN</small>
            </div>
            <div className="pair-card">
              <strong>{duplicateMembers.length}</strong>
              <small>{t("Çoklu bölge üyesi", "Multi-zone members")}</small>
            </div>
            <div className="pair-card">
              <strong>{emptyZones.length}</strong>
              <small>{t("Boş bölge", "Empty zones")}</small>
            </div>
          </div>
        </section>
      </div>
      <section className="card">
        <CardHeading mark="network">{t("Arayüz envanteri", "Interface inventory")}</CardHeading>
        <MiniTable
          headings={[
            t("Ad", "Name"),
            "IP",
            t("Rol", "Role"),
            t("Tür", "Type"),
            "VLAN",
            t("Üst", "Parent"),
            t("Durum", "Status"),
            t("Yönetim erişimi", "Allow access"),
          ]}
          rows={interfaces.map((item: any) => [
            item.name,
            item.ip || "—",
            item.role || "—",
            item.type || "—",
            item.vlan_id || "—",
            item.parent || "—",
            item.status || "—",
            (item.allowaccess || []).join(", ") || "—",
          ])}
        />
      </section>
      <section className="card">
        <CardHeading mark="coverage">{t("Bölge üyeliği", "Zone membership")}</CardHeading>
        <MiniTable
          headings={[t("Bölge", "Zone"), t("Arayüzler", "Interfaces"), "Intrazone"]}
          rows={zones.map((item: any) => [item.name, text(item.interfaces), item.intrazone || "—"])}
        />
        {duplicateMembers.length > 0 && (
          <p>
            {t("Birden fazla bölgede:", "In multiple zones:")}{" "}
            {duplicateMembers
              .map((item: any) => `${item.interface} (${(item.zones || []).join(", ")})`)
              .join(" · ")}
          </p>
        )}
        {emptyZones.length > 0 && (
          <p>
            {t("Boş bölgeler:", "Empty zones:")} {emptyZones.join(", ")}
          </p>
        )}
      </section>
      <section className="card">
        <CardHeading mark="findings">{t("Eksik referans dağılımı", "Missing reference breakdown")}</CardHeading>
        {missingRows.length ? <Chart options={chart} /> : <p>{t("Eksik referans yok.", "No missing references.")}</p>}
      </section>
      <section className="card">
        <CardHeading mark="findings">{t("Arayüz alt ağ çakışmaları", "Interface subnet overlaps")}</CardHeading>
        <MiniTable
          headings={[t("Arayüz A", "Interface A"), t("Arayüz B", "Interface B"), t("Ağ", "Network"), t("Tür", "Kind")]}
          rows={overlaps.map((item: any) => [item.a, item.b, item.network, item.kind])}
        />
        {cleartext.length > 0 && (
          <p>
            {t("HTTP/Telnet yönetimi:", "HTTP/Telnet management:")} {cleartext.join(", ")}
          </p>
        )}
        {vlanConflicts.length > 0 && (
          <p>
            VLAN: {vlanConflicts.map((item: any) => `${item.parent}/${item.vlan_id} (${item.interfaces.join(", ")})`).join(" · ")}
          </p>
        )}
      </section>
      <section className="card">
        <CardHeading mark="network">{t("Statik rotalar", "Static routes")}</CardHeading>
        <MiniTable
          headings={[
            t("ID", "ID"),
            t("Hedef", "Destination"),
            t("Ağ geçidi", "Gateway"),
            t("Arayüz", "Interface"),
            t("Mesafe", "Distance"),
            t("Öncelik", "Priority"),
            t("Durum", "Status"),
          ]}
          rows={(routes.static || []).map((item: any) => [
            item.id,
            item.destination,
            item.gateway || "—",
            item.device || "—",
            item.distance || "—",
            item.priority || "—",
            item.status,
          ])}
        />
        {(routes.missing_devices || []).length > 0 && (
          <p>
            {t("Tanımsız arayüz:", "Missing interface:")} {(routes.missing_devices || []).join(", ")}
          </p>
        )}
        {equalCostDefaults.length > 0 && (
          <p>
            {t("Eşit mesafeli varsayılan rotalar:", "Equal-distance default routes:")}{" "}
            {equalCostDefaults
              .map((item: any) => `${item.distance}: ${(item.gateways || []).join(", ")}`)
              .join(" · ")}
          </p>
        )}
      </section>
      <section className="card">
        <CardHeading mark="findings">{t("Eksik referanslar", "Missing references")}</CardHeading>
        <MiniTable
          headings={[t("Tür", "Kind"), t("Kayıt", "Entry")]}
          rows={missingRows.slice(0, 100)}
        />
        {missingRows.length > 100 && <p>{t("İlk 100 kayıt gösteriliyor.", "Showing the first 100 entries.")}</p>}
      </section>
    </>
  );
}

export function NatBoard({ t, payload }: { t: Translate; payload: any }) {
  const audit = payload?.nat_audit || {};
  const vips = audit.vips || [];
  const rows = audit.policy_nat || [];
  const conflicts = audit.conflicts || [];
  const widePorts = audit.wide_ports || [];
  const unreferenced = audit.unreferenced || [];
  const forwarded = vips.filter((item: any) => item.port_forward).length;
  const score = audit.score == null ? null : Number(audit.score);
  const chart = useMemo(
    () => ({
      tooltip: { trigger: "item" },
      legend: { bottom: 0 },
      series: [
        {
          type: "pie",
          radius: ["45%", "72%"],
          itemStyle: { borderColor: "#fff", borderWidth: 2 },
          data: [
            { name: t("Port yönlendirme", "Port forwarding"), value: forwarded, itemStyle: { color: "#275ddc" } },
            { name: t("Statik NAT", "Static NAT"), value: vips.length - forwarded, itemStyle: { color: "#0ca78b" } },
          ],
        },
      ],
    }),
    [forwarded, vips.length, t],
  );
  return (
    <>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="nat">{t("NAT ve VIP dağılımı", "NAT and VIP mix")}</CardHeading>
          {vips.length ? <Chart className="donut" options={chart} /> : <p>{t("VIP yok.", "No VIPs.")}</p>}
        </section>
        <section className="card">
          <CardHeading mark="nat">{t("NAT denetim puanı", "NAT audit score")}</CardHeading>
          <Meter label={t("NAT denetimi", "NAT audit")} value={score} tone={score != null && score < 50 ? "red" : "mint"} />
          <div className="inspect-stats compact">
            <div className="inspect-stat">
              <small>VIP</small>
              <strong>{vips.length}</strong>
            </div>
            <div className="inspect-stat">
              <small>{t("Çakışma", "Conflicts")}</small>
              <strong>{conflicts.length}</strong>
            </div>
            <div className="inspect-stat">
              <small>{t("Geniş port", "Wide port")}</small>
              <strong>{widePorts.length}</strong>
            </div>
            <div className="inspect-stat">
              <small>{t("Kullanılmayan", "Unreferenced")}</small>
              <strong>{unreferenced.length}</strong>
            </div>
            <div className="inspect-stat">
              <small>{t("Politika NAT", "Policy NAT")}</small>
              <strong>{rows.length}</strong>
            </div>
          </div>
          <p>
            {t("Tanımlı IP havuzları:", "Defined IP pools:")} {(audit.pools || []).join(", ") || "—"}
          </p>
        </section>
      </div>
      <section className="card">
        <CardHeading mark="nat">{t("VIP ve DNAT eşlemeleri", "VIP and DNAT mappings")}</CardHeading>
        <MiniTable
          headings={[
            t("Ad", "Name"),
            t("Dış IP", "External IP"),
            t("Arayüz", "Interface"),
            t("Port", "Port"),
            t("İç hedef", "Internal target"),
            t("Tür", "Type"),
            t("Politika / kaynak filtresi", "Policy / source filter"),
          ]}
          rows={vips.map((item: any) => [
            item.name,
            item.external_ip || "—",
            item.external_interface || "—",
            `${item.external_port || "0"} → ${item.mapped_port || "0"}`,
            item.mapped_ip || "—",
            item.port_forward ? t("Port yönlendirme", "Port forward") : t("Statik NAT", "Static NAT"),
            item.source_filter ? item.source_filter : item.referenced ? t("Evet", "Yes") : t("Hayır", "No"),
          ])}
        />
      </section>
      <section className="card">
        <CardHeading mark="nat">{t("Politika NAT ve IP havuzları", "Policy NAT and IP pools")}</CardHeading>
        <MiniTable
          headings={[
            "ID",
            t("Karar", "Action"),
            t("Kaynak", "Source"),
            t("Hedef", "Destination"),
            t("Servis", "Service"),
            "NAT",
            "IP Pool",
            t("Havuz tanımlı", "Pool defined"),
          ]}
          rows={rows.map((item: any) => [
            item.id,
            item.action,
            text(item.srcaddr),
            text(item.dstaddr),
            text(item.service),
            item.nat ? t("Açık", "On") : t("Kapalı", "Off"),
            item.poolname || "—",
            item.poolname ? (item.pool_defined ? t("Evet", "Yes") : t("Hayır", "No")) : "—",
          ])}
        />
      </section>
      {conflicts.length > 0 && (
        <section className="card">
          <CardHeading mark="findings">{t("VIP çakışmaları", "VIP conflicts")}</CardHeading>
          <MiniTable
            headings={[t("Arayüz", "Interface"), t("Dış IP", "External IP"), t("Protokol", "Protocol"), t("Port", "Port"), "VIP"]}
            rows={conflicts.map((item: any) => [
              item.interface,
              item.external_ip,
              item.protocol,
              item.external_port,
              text(item.vips),
            ])}
          />
        </section>
      )}
      {widePorts.length > 0 && (
        <section className="card">
          <CardHeading mark="findings">{t("Geniş port yönlendirmeleri", "Wide port forwards")}</CardHeading>
          <MiniTable
            headings={["VIP", t("Durum", "Status")]}
            rows={widePorts.map((name: string) => [name, t("Tüm portlar açık", "All ports open")])}
          />
        </section>
      )}
      {unreferenced.length > 0 && (
        <section className="card">
          <CardHeading mark="findings">{t("Kullanılmayan VIP'ler", "Unreferenced VIPs")}</CardHeading>
          <MiniTable
            headings={["VIP", t("Durum", "Status")]}
            rows={unreferenced.map((name: string) => [name, t("Politikada kullanılmıyor", "Not used by a policy")])}
          />
        </section>
      )}
    </>
  );
}

export function SecretsBoard({ t, payload }: { t: Translate; payload: any }) {
  const audit = payload?.secrets_audit || {};
  const plaintext = audit.plaintext || [];
  const keys = audit.private_keys || [];
  const weakSnmp = audit.weak_snmp || [];
  const score = audit.score == null ? null : Number(audit.score);
  const bySection: Record<string, number> = {};
  for (const item of plaintext) {
    bySection[item.section] = (bySection[item.section] || 0) + 1;
  }
  const chart = useMemo(
    () => ({
      grid: { top: 16, left: 140, right: 24, bottom: 24 },
      tooltip: { trigger: "axis" },
      xAxis: { type: "value", minInterval: 1, splitLine: { lineStyle: { color: "#e7edf6" } } },
      yAxis: { type: "category", data: Object.keys(bySection) },
      series: [
        {
          type: "bar",
          data: Object.values(bySection),
          itemStyle: { color: "#efa63e", borderRadius: [0, 4, 4, 0] },
        },
      ],
    }),
    [bySection],
  );
  return (
    <>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="secrets">{t("Gizli bilgi hijyeni", "Secret hygiene")}</CardHeading>
          <Meter label={t("Gizli bilgi puanı", "Secret score")} value={score} tone={score != null && score < 50 ? "red" : "mint"} />
          <p>
            {t(
              "Değerler hiçbir zaman rapora yazılmaz; yalnızca bölüm, nesne ve alan adları listelenir.",
              "Values are never written to the report; only section, object and field names are listed.",
            )}
          </p>
          <div className="inspect-stats compact">
            <div className="inspect-stat">
              <small>{t("Düz metin alan", "Plaintext fields")}</small>
              <strong>{plaintext.length}</strong>
            </div>
            <div className="inspect-stat">
              <small>ENC</small>
              <strong>{audit.encrypted_count ?? 0}</strong>
            </div>
            <div className="inspect-stat">
              <small>{t("Özel anahtar", "Private keys")}</small>
              <strong>{keys.length}</strong>
            </div>
            <div className="inspect-stat">
              <small>SNMP</small>
              <strong>{weakSnmp.length}</strong>
            </div>
            <div className="inspect-stat">
              <small>{t("Taranan alan", "Scanned fields")}</small>
              <strong>{audit.scanned_fields ?? 0}</strong>
            </div>
          </div>
        </section>
        <section className="card">
          <CardHeading mark="secrets">{t("Bölüme göre düz metin alanlar", "Plaintext fields by section")}</CardHeading>
          {plaintext.length ? <Chart options={chart} /> : <p>{t("Düz metin alan yok.", "No plaintext fields.")}</p>}
        </section>
      </div>
      <section className="card">
        <CardHeading mark="secrets">{t("Düz metin kimlik bilgileri", "Plaintext credentials")}</CardHeading>
        <MiniTable
          headings={[t("Bölüm", "Section"), t("Nesne", "Object"), t("Alan", "Field")]}
          rows={plaintext.map((item: any) => [item.section, item.object, item.field])}
        />
      </section>
      <section className="card">
        <CardHeading mark="secrets">{t("Sertifika özel anahtarları", "Certificate private keys")}</CardHeading>
        <MiniTable
          headings={[t("Bölüm", "Section"), t("Nesne", "Object"), "ENC", "PEM"]}
          rows={keys.map((item: any) => [
            item.section,
            item.object,
            item.encrypted ? t("Evet", "Yes") : t("Hayır", "No"),
            item.pem ? t("Evet", "Yes") : t("Hayır", "No"),
          ])}
        />
      </section>
      <section className="card">
        <CardHeading mark="secrets">{t("Zayıf SNMP toplulukları", "Weak SNMP communities")}</CardHeading>
        {weakSnmp.length ? <p>{weakSnmp.join(", ")}</p> : <p>{t("Zayıf topluluk yok.", "No weak communities.")}</p>}
      </section>
    </>
  );
}
