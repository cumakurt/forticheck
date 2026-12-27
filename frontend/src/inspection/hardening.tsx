import { useMemo } from "react";
import { Chart, Translate, pct, text, severityLabel } from "../shared";
import { CardHeading } from "../marks";
import { findingsOf, Meter, SimpleTable } from "./common";

export function CisBoard({ t, payload }: { t: Translate; payload: any }) {
  const findings = findingsOf(payload).filter((finding) => finding.category === "cis_benchmark");
  const score = payload?.cis_score == null ? null : Math.round(Number(payload.cis_score) * 10) / 10;
  const total =
    payload?.finding_summary?.cis_failed ??
    (payload?.finding_summary?.minimum_severity ? null : findings.length);
  const filtered = total === null || total > findings.length;
  const gauge = useMemo(
    () => ({
      series: [
        {
          type: "gauge",
          min: 0,
          max: 100,
          progress: { show: true, width: 14 },
          axisLine: { lineStyle: { width: 14 } },
          pointer: { show: false },
          axisTick: { show: false },
          splitLine: { show: false },
          axisLabel: { show: false },
          detail: {
            formatter: "{value}%",
            fontSize: 26,
            color: score != null && score < 50 ? "#b72e47" : "#007868",
          },
          data: [
            { value: score ?? 0, itemStyle: { color: score != null && score < 50 ? "#e9485e" : "#13ab91" } },
          ],
        },
      ],
    }),
    [score],
  );
  return (
    <>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="cis">{t("CIS uyum puanı", "CIS compliance score")}</CardHeading>
          <Chart className="gauge" options={gauge} />
          <p>
            {t(
              "CIS FortiGate kıyaslama önerilerine göre sistem ayarları, yönetici erişimi, günlükleme ve ağ servisi sıkılaştırması.",
              "Compliance score based on CIS FortiGate benchmark recommendations covering system settings, administrative access, logging and network service hardening.",
            )}
          </p>
        </section>
        <section className="card">
          <div className="inspect-stats compact">
            <div className="inspect-stat">
              <small>{t("Başarısız kontrol", "Failed checks")}</small>
              <strong>{total ?? "—"}</strong>
            </div>
            <div className="inspect-stat">
              <small>CIS</small>
              <strong>{pct(score)}</strong>
            </div>
          </div>
          <Meter
            label={t("CIS uyumu", "CIS compliance")}
            value={score}
            tone={score != null && score < 50 ? "red" : "mint"}
          />
        </section>
      </div>
      <section className="card">
        {findings.map((finding) => (
          <article key={finding.id} className="cis-row">
            <div>
              <small>{finding.id}</small>
              <h3>{finding.title}</h3>
              <p>{finding.description}</p>
            </div>
            <span className="tag red">FAIL</span>
            <span className={"sev-badge " + finding.severity}>{severityLabel(t, finding.severity)}</span>
          </article>
        ))}
        {filtered && (
          <p>
            {t("Önem filtresi etkin. Görünen CIS bulguları", "Severity filter active. Visible CIS findings")}{" "}
            · {findings.length} / {total ?? "—"}
          </p>
        )}
        {!filtered && !findings.length && score === 100 && (
          <p>{t("Başarısız CIS kontrolü yok.", "No failed CIS checks.")}</p>
        )}
      </section>
    </>
  );
}

export function HardeningBoard({ t, payload }: { t: Translate; payload: any }) {
  const inventory = payload?.hardening || {};
  const score = payload?.hardening_score == null ? null : Number(payload.hardening_score);
  const domainLabel: Record<string, string> = {
    administrators: t("Yöneticiler", "Administrators"),
    management: t("Yönetim", "Management"),
    logging: t("Günlükleme", "Logging"),
    snmp: "SNMP",
    ssl_vpn: "SSL-VPN",
    availability: t("Erişilebilirlik", "Availability"),
    edge: t("Kenar", "Edge"),
    vpn: "VPN",
    profiles: t("Profiller", "Profiles"),
    exposure: t("Maruziyet", "Exposure"),
    system: t("Sistem", "System"),
  };
  const domains = (inventory.domains || []).map((item: any) => ({
    ...item,
    label: domainLabel[item.name] || item.name,
  }));
  const controls = inventory.controls || [];
  const failed = controls.filter((item: any) => !item.passed);
  const interfaces = inventory.interfaces || [];
  const gauge = useMemo(
    () => ({
      series: [
        {
          type: "gauge",
          min: 0,
          max: 100,
          progress: { show: true, width: 14 },
          axisLine: { lineStyle: { width: 14 } },
          pointer: { show: false },
          axisTick: { show: false },
          splitLine: { show: false },
          axisLabel: { show: false },
          detail: {
            formatter: "{value}%",
            fontSize: 26,
            color: score != null && score < 50 ? "#b72e47" : "#007868",
          },
          data: [
            { value: score ?? 0, itemStyle: { color: score != null && score < 50 ? "#e9485e" : "#13ab91" } },
          ],
        },
      ],
    }),
    [score],
  );
  const domainChart = useMemo(
    () => ({
      grid: { top: 16, left: 36, right: 16, bottom: 48 },
      tooltip: { trigger: "axis" },
      legend: { bottom: 0 },
      xAxis: { type: "category", data: domains.map((item: any) => item.label), axisLabel: { rotate: 24 } },
      yAxis: { type: "value", splitLine: { lineStyle: { color: "#e7edf6" } } },
      series: [
        {
          name: t("Geçti", "Passed"),
          type: "bar",
          stack: "controls",
          data: domains.map((item: any) => item.passed),
          itemStyle: { color: "#13ab91" },
        },
        {
          name: t("Kaldı", "Failed"),
          type: "bar",
          stack: "controls",
          data: domains.map((item: any) => item.failed),
          itemStyle: { color: "#e9485e" },
        },
      ],
    }),
    [domains, t],
  );
  const logging = inventory.logging || {};
  const snmp = inventory.snmp || {};
  const sslVpn = inventory.ssl_vpn || {};
  const ha = inventory.ha || {};
  const edge = inventory.edge || {};
  const vpn = inventory.vpn || {};
  const profiles = inventory.profiles || {};
  const system = inventory.system || {};
  const definedProfiles = profiles.defined || {};
  const assignedProfiles = profiles.assigned || {};
  return (
    <>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="hardening">{t("Kontrol düzlemi puanı", "Control plane score")}</CardHeading>
          <Chart className="gauge" options={gauge} />
          <p>
            {t(
              "Yönetici güvenilir ana bilgisayarları, WAN yönetim açıklığı, uzak günlükleme, SNMP, SSL-VPN, DoS, local-in, IPsec ve denetim kapsamı.",
              "Score from administrator trusted hosts, WAN management exposure, remote logging, SNMP, SSL-VPN, DoS, local-in policy, IPsec strength and inspection coverage.",
            )}
          </p>
        </section>
        <section className="card">
          <div className="inspect-stats compact">
            <div className="inspect-stat">
              <small>{t("Geçen kontrol", "Passed controls")}</small>
              <strong>{inventory.passed ?? 0}</strong>
            </div>
            <div className="inspect-stat">
              <small>{t("Başarısız kontrol", "Failed controls")}</small>
              <strong>{inventory.failed ?? 0}</strong>
            </div>
          </div>
          <Meter
            label={t("Kontrol düzlemi", "Control plane")}
            value={score}
            tone={score != null && score < 50 ? "red" : "mint"}
          />
          <div className="pair">
            <div className="pair-card">
              <strong>{logging.remote ? t("Açık", "On") : t("Kapalı", "Off")}</strong>
              <small>{t("Uzak günlük", "Remote logging")}</small>
            </div>
            <div className="pair-card">
              <strong>{sslVpn.enabled ? t("Açık", "On") : t("Kapalı", "Off")}</strong>
              <small>SSL-VPN</small>
            </div>
            <div className="pair-card">
              <strong>{ha.mode || "standalone"}</strong>
              <small>HA</small>
            </div>
            <div className="pair-card">
              <strong>{edge.dos_policies ?? 0}</strong>
              <small>{t("DoS politikası", "DoS policies")}</small>
            </div>
          </div>
        </section>
      </div>
      <section className="card">
        <CardHeading mark="hardening">{t("Alana göre kontroller", "Controls by domain")}</CardHeading>
        {domains.length ? (
          <Chart options={domainChart} />
        ) : (
          <p>{t("Kontrol verisi yok.", "No control data.")}</p>
        )}
      </section>
      <section className="card">
        <CardHeading mark="hardening">{t("Başarısız kontroller", "Failed controls")}</CardHeading>
        {failed.map((item: any) => (
          <article key={item.id} className="cis-row">
            <div>
              <small>{item.domain}</small>
              <h3>{item.title}</h3>
              <p>{item.detail}</p>
            </div>
            <span className="tag red">FAIL</span>
            <span className={"sev-badge " + item.severity}>{severityLabel(t, item.severity)}</span>
          </article>
        ))}
        {!failed.length && <p>{t("Başarısız kontrol yok.", "No failed controls.")}</p>}
      </section>
      <section className="card">
        <CardHeading mark="hardening">{t("Tüm kontroller", "All controls")}</CardHeading>
        <SimpleTable
          headings={[
            "ID",
            t("Alan", "Domain"),
            t("Kontrol", "Control"),
            t("Sonuç", "Result"),
            t("Önem", "Severity"),
            t("Ağırlık", "Weight"),
            t("Ayrıntı", "Detail"),
          ]}
          rows={controls.map((item: any) => [
            item.id,
            domainLabel[item.domain] || item.domain,
            item.title,
            item.passed ? t("Geçti", "Passed") : t("Kaldı", "Failed"),
            item.severity,
            item.weight,
            item.detail,
          ])}
        />
      </section>
      <section className="card">
        <CardHeading mark="network">{t("Arayüz yönetim erişimi", "Interface management access")}</CardHeading>
        <SimpleTable
          headings={[
            t("Arayüz", "Interface"),
            "IP",
            t("Rol", "Role"),
            "WAN",
            t("Erişim", "Allow access"),
            t("Yönetim", "Management"),
          ]}
          rows={interfaces.map((item: any) => [
            item.name,
            item.ip || "—",
            item.role || "—",
            item.wan ? t("Evet", "Yes") : t("Hayır", "No"),
            (item.allowaccess || []).join(", ") || "—",
            (item.management || []).join(", ") || "—",
          ])}
        />
      </section>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="accounts">{t("Yöneticiler", "Administrators")}</CardHeading>
          <SimpleTable
            headings={[
              t("Ad", "Name"),
              "MFA",
              t("Profil", "Profile"),
              t("Güvenilir ana bilgisayarlar", "Trusted hosts"),
              "VDOM",
            ]}
            rows={(inventory.admins || []).map((item: any) => [
              item.name,
              item.mfa ? t("Var", "Yes") : t("Yok", "No"),
              item.profile,
              text(item.trusted_hosts),
              item.vdom,
            ])}
          />
        </section>
        <section className="card">
          <CardHeading mark="audit">{t("Günlükleme", "Logging")}</CardHeading>
          <SimpleTable
            headings={[t("Hedef", "Target"), t("Durum", "Status")]}
            rows={[
              ["Syslog", logging.syslog ? t("Açık", "On") : t("Kapalı", "Off")],
              ["FortiAnalyzer", logging.fortianalyzer ? t("Açık", "On") : t("Kapalı", "Off")],
              ["FortiCloud", logging.forticloud ? t("Açık", "On") : t("Kapalı", "Off")],
              [t("Yerel disk", "Local disk"), logging.disk ? t("Açık", "On") : t("Kapalı", "Off")],
              [t("Olay günlüğü", "Event log"), logging.event ? t("Açık", "On") : t("Kapalı", "Off")],
              [t("Uzak toplam", "Remote total"), logging.remote ? t("Açık", "On") : t("Kapalı", "Off")],
            ]}
          />
        </section>
      </div>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="secrets">SNMP</CardHeading>
          <SimpleTable
            headings={[t("Alan", "Field"), t("Değer", "Value")]}
            rows={[
              [t("Açık", "Enabled"), snmp.enabled ? t("Evet", "Yes") : t("Hayır", "No")],
              [t("Topluluklar", "Communities"), text(snmp.communities)],
              ["SNMPv3", text(snmp.v3_users)],
              [t("Kısıtsız", "Unrestricted"), text(snmp.unrestricted)],
            ]}
          />
        </section>
        <section className="card">
          <CardHeading mark="password">SSL-VPN</CardHeading>
          <SimpleTable
            headings={[t("Alan", "Field"), t("Değer", "Value")]}
            rows={[
              [t("Açık", "Enabled"), sslVpn.enabled ? t("Evet", "Yes") : t("Hayır", "No")],
              ["Port", sslVpn.port],
              [t("Kaynak arayüzler", "Source interfaces"), text(sslVpn.source_interfaces)],
              [t("Asgari TLS", "Minimum TLS"), sslVpn.min_proto || "—"],
              [t("Boşta kalma", "Idle timeout"), sslVpn.idle_timeout || "—"],
              ["Portals", text(sslVpn.portals)],
            ]}
          />
        </section>
      </div>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="devices">HA</CardHeading>
          <SimpleTable
            headings={[t("Alan", "Field"), t("Değer", "Value")]}
            rows={[
              ["Mode", ha.mode],
              ["Group", ha.group || "—"],
              ["Monitor", text(ha.monitor)],
              ["HB dev", text(ha.hbdev)],
            ]}
          />
        </section>
        <section className="card">
          <CardHeading mark="password">{t("Kenar ve VPN", "Edge and VPN")}</CardHeading>
          <SimpleTable
            headings={[t("Alan", "Field"), t("Değer", "Value")]}
            rows={[
              [t("DoS politikası", "DoS policies"), edge.dos_policies ?? 0],
              [t("Local-in politikası", "Local-in policies"), edge.local_in_policies ?? 0],
              ["WAN", text(edge.wan)],
              [t("Zayıf DH", "Weak DH"), text(vpn.weak_dh)],
              [t("Agresif mod", "Aggressive mode"), text(vpn.aggressive)],
              [t("Tünel", "Tunnels"), vpn.tunnels ?? 0],
            ]}
          />
        </section>
      </div>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="coverage">{t("Profiller", "Profiles")}</CardHeading>
          <SimpleTable
            headings={[
              t("Profil", "Profile"),
              t("Tanımlı", "Defined"),
              t("Atanmış politika", "Assigned policies"),
            ]}
            rows={Object.keys({ ...definedProfiles, ...assignedProfiles }).map((key) => [
              key,
              text(definedProfiles[key]),
              assignedProfiles[key] ?? 0,
            ])}
          />
          <p>
            {t("SSL denetimi eksik politikalar:", "Policies without SSL inspection:")}{" "}
            {text(profiles.missing_ssl)}
          </p>
          <p>
            {t("Zayıf SSL profilleri:", "Weak SSL profiles:")} {text(profiles.weak_ssl)}
          </p>
        </section>
        <section className="card">
          <CardHeading mark="branding">{t("Sistem", "System")}</CardHeading>
          <SimpleTable
            headings={[t("Alan", "Field"), t("Değer", "Value")]}
            rows={[
              [t("Asgari TLS", "Minimum TLS"), system.ssl_min_proto || "—"],
              ["USB auto-install", system.usb_auto_install ? t("Açık", "On") : t("Kapalı", "Off")],
              ["HTTPS redirect", system.admin_https_redirect ? t("Açık", "On") : t("Kapalı", "Off")],
              ["Autoupdate", system.autoupdate ? t("Açık", "On") : t("Kapalı", "Off")],
              ["Strong crypto", system.strong_crypto ? t("Açık", "On") : t("Kapalı", "Off")],
            ]}
          />
        </section>
      </div>
      <section className="card">
        <CardHeading mark="nat">{t("VIP yönetim portları", "VIP management ports")}</CardHeading>
        <SimpleTable
          headings={[
            t("Ad", "Name"),
            t("Dış IP", "External IP"),
            t("Eşlenen IP", "Mapped IP"),
            t("Dış port", "External port"),
            t("Eşlenen port", "Mapped port"),
            t("Port yönlendirme", "Port forward"),
          ]}
          rows={(inventory.vips || []).map((item: any) => [
            item.name,
            item.extip || "—",
            item.mappedip || "—",
            item.extport || "—",
            item.mappedport || "—",
            item.portforward ? t("Evet", "Yes") : t("Hayır", "No"),
          ])}
        />
      </section>
    </>
  );
}
