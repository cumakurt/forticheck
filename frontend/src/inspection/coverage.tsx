import { useMemo } from "react";
import { Chart, Translate, text } from "../shared";
import { CardHeading } from "../marks";
import { SimpleTable } from "./common";

export function CoverageBoard({ t, payload }: { t: Translate; payload: any }) {
  const inventory = payload?.coverage || {};
  const score = payload?.coverage_score == null ? null : Number(payload.coverage_score);
  const areas = [
    ["identity", t("Kimlik", "Identity"), inventory.identity?.ok],
    ["utm", "UTM", inventory.utm?.ok],
    ["profiles", t("Profiller", "Profiles"), inventory.profiles?.ok],
    ["auth", t("Kimlik sunucuları", "Auth servers"), inventory.auth_servers?.ok],
    ["api", "API", inventory.api_users?.ok],
    ["ssl", "SSL-VPN", inventory.ssl_vpn?.ok],
    ["ha", "HA", inventory.ha?.ok],
    ["automation", t("Otomasyon", "Automation"), inventory.automation?.ok],
    ["proxy", t("Vekil", "Proxy"), inventory.proxy?.ok],
    ["wireless", t("Kablosuz", "Wireless"), inventory.wireless?.ok],
    ["certificates", t("Sertifikalar", "Certificates"), inventory.certificates?.ok],
    ["system", t("Sistem", "System"), inventory.system?.ok],
    ["platform-id", t("Ek kimlik", "Extra identity"), inventory.platform?.identity?.ok],
    ["platform-profiles", t("Ek profiller", "Extra profiles"), inventory.platform?.profiles?.ok],
    ["planes", t("Ek düzlemler", "Extra planes"), inventory.platform?.planes?.ok],
    ["routing", t("Yönlendirme", "Routing"), inventory.platform?.routing?.ok],
    ["fabric", "Fabric", inventory.platform?.fabric?.ok],
    ["services", t("Kenar servisleri", "Edge services"), inventory.platform?.services?.ok],
    ["tunnels", t("Tüneller", "Tunnels"), inventory.platform?.tunnels?.ok],
  ];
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
  const bars = useMemo(
    () => ({
      tooltip: { trigger: "axis" },
      grid: { top: 12, left: 118, right: 24, bottom: 24 },
      xAxis: { type: "value", max: 1, splitNumber: 1 },
      yAxis: { type: "category", data: areas.map((item) => item[1]).reverse() },
      series: [
        {
          type: "bar",
          data: areas
            .map((item) => ({
              value: item[2] ? 1 : 0,
              itemStyle: { color: item[2] ? "#13ab91" : "#e9485e" },
            }))
            .reverse(),
          barWidth: 12,
        },
      ],
    }),
    [areas],
  );
  const platform = inventory.platform || {};
  const identity = inventory.identity || {};
  const utm = inventory.utm || {};
  const profiles = inventory.profiles || {};
  const auth = inventory.auth_servers || {};
  const api = inventory.api_users || {};
  const sslVpn = inventory.ssl_vpn || {};
  const ha = inventory.ha || {};
  const automation = inventory.automation || {};
  const proxy = inventory.proxy || {};
  const wireless = inventory.wireless || {};
  const certificates = inventory.certificates || {};
  const system = inventory.system || {};
  const routes = inventory.routes || {};
  const pIdentity = platform.identity || {};
  const pProfiles = platform.profiles || {};
  const pPlanes = platform.planes || {};
  const pRouting = platform.routing || {};
  const pFabric = platform.fabric || {};
  const pServices = platform.services || {};
  const pTunnels = platform.tunnels || {};
  return (
    <>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="coverage">
            {t("Kimlik ve platform kapsamı", "Identity and platform coverage")}
          </CardHeading>
          <Chart className="gauge" options={gauge} />
          <p>
            {t(
              "Kimlik politikaları, UTM durumu, profil içeriği, LDAP/RADIUS/TACACS, API kullanıcıları, SSL-VPN, HA, otomasyon, vekil, kablosuz, sertifikalar, yönlendirme, fabric ve tüneller.",
              "Identity policies, UTM state, profile content, LDAP/RADIUS/TACACS, API users, SSL-VPN, HA, automation, proxy, wireless, certificates, routing, fabric and tunnels.",
            )}
          </p>
        </section>
        <section className="card">
          <div className="inspect-stats compact">
            <div className="inspect-stat">
              <small>{t("Geçen alan", "Passed areas")}</small>
              <strong>{inventory.passed ?? 0}</strong>
            </div>
            <div className="inspect-stat">
              <small>{t("Açık alan", "Failed areas")}</small>
              <strong>{inventory.failed ?? 0}</strong>
            </div>
          </div>
          <div className="chip-row">
            {areas.map(([key, label, ok]) => (
              <span key={String(key)} className={"tag " + (ok ? "green" : "red")}>
                {label}
              </span>
            ))}
          </div>
        </section>
      </div>
      <section className="card">
        <CardHeading mark="coverage">{t("Alan sonucu", "Area result")}</CardHeading>
        <Chart className="coverage-areas" options={bars} />
      </section>
      <section className="card">
        <CardHeading mark="accounts">
          {t("Kimlik politikaları ve grupları", "Identity policies and groups")}
        </CardHeading>
        <SimpleTable
          headings={[
            t("Politika", "Policy"),
            t("Kullanıcılar", "Users"),
            t("Gruplar", "Groups"),
            "FSSO",
            "ISDB",
          ]}
          rows={(identity.policies || []).map((item: any) => [
            item.id,
            text(item.users),
            text(item.groups),
            text(item.fsso_groups),
            text(item.internet_service),
          ])}
        />
        <h3>{t("Kullanıcı grupları", "User groups")}</h3>
        <SimpleTable
          headings={[t("Ad", "Name"), t("Tür", "Type"), t("Üyeler", "Members"), t("Portal", "Portal")]}
          rows={(identity.groups || []).map((item: any) => [
            item.name,
            item.type,
            text(item.members),
            item.portal || "—",
          ])}
        />
        <h3>{t("Yerel kullanıcılar", "Local users")}</h3>
        <SimpleTable
          headings={[t("Ad", "Name"), "MFA", t("Durum", "Status")]}
          rows={(identity.local_users || []).map((item: any) => [
            item.name,
            item.mfa ? t("Var", "Yes") : t("Yok", "No"),
            item.status,
          ])}
        />
      </section>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="coverage">UTM</CardHeading>
          <SimpleTable
            headings={[t("Bulgu", "Finding"), t("Politikalar", "Policies")]}
            rows={[
              [t("UTM devre dışı", "UTM disabled"), text(utm.utm_disabled)],
              [t("DNS filtresi eksik", "DNS filter gap"), text(utm.dns_filter_gaps)],
            ]}
          />
        </section>
        <section className="card">
          <CardHeading mark="coverage">{t("Profil içeriği", "Profile content")}</CardHeading>
          <SimpleTable
            headings={[t("Profil", "Profile"), t("Tanımlı", "Defined"), t("Zayıf", "Weak")]}
            rows={[
              [
                "Antivirus",
                text(profiles.antivirus),
                text(
                  (profiles.weak || []).filter((item: string) => (profiles.antivirus || []).includes(item)),
                ),
              ],
              [
                "IPS",
                text(profiles.ips),
                text((profiles.weak || []).filter((item: string) => (profiles.ips || []).includes(item))),
              ],
              [
                t("Web filtresi", "Web filter"),
                text(profiles.webfilter),
                text(
                  (profiles.weak || []).filter((item: string) => (profiles.webfilter || []).includes(item)),
                ),
              ],
              [
                t("DNS filtresi", "DNS filter"),
                text(profiles.dnsfilter),
                text(
                  (profiles.weak || []).filter((item: string) => (profiles.dnsfilter || []).includes(item)),
                ),
              ],
            ]}
          />
          <p>
            {t("Tüm zayıf profiller:", "All weak profiles:")} {text(profiles.weak)}
          </p>
        </section>
      </div>
      <section className="card">
        <CardHeading mark="accounts">
          {t("Kimlik sunucuları ve API", "Authentication servers and API")}
        </CardHeading>
        <SimpleTable
          headings={[t("Tür", "Type"), t("Ad", "Name"), t("Sunucu", "Server"), t("Ayrıntı", "Detail")]}
          rows={[
            ...(auth.ldap || []).map((item: any) => [
              "LDAP",
              item.name,
              item.server,
              `${item.secure} / ${item.port}`,
            ]),
            ...(auth.radius || []).map((item: any) => ["RADIUS", item.name, item.server, item.auth_type]),
            ...(pIdentity.tacacs || []).map((item: any) => [
              "TACACS+",
              item.name,
              item.server,
              item.transport,
            ]),
            ...(pIdentity.fsso || []).map((item: any) => [
              "FSSO",
              item.name,
              item.server,
              item.secure ? "TLS" : "clear",
            ]),
            ...(pIdentity.saml || []).map((item: any) => [
              "SAML",
              item.name,
              item.idp,
              item.cert ? "cert" : "no-cert",
            ]),
          ]}
        />
        <h3>API</h3>
        <SimpleTable
          headings={[
            t("Ad", "Name"),
            t("Profil", "Profile"),
            t("Güvenilir ana bilgisayarlar", "Trusted hosts"),
            "CORS",
          ]}
          rows={(api.users || []).map((item: any) => [
            item.name,
            item.profile || "—",
            text(item.trusted_hosts),
            item.cors ? t("Açık", "On") : t("Kapalı", "Off"),
          ])}
        />
      </section>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="password">SSL-VPN</CardHeading>
          <SimpleTable
            headings={[t("Alan", "Field"), t("Değer", "Value")]}
            rows={[
              [t("Açık", "Enabled"), sslVpn.enabled ? t("Evet", "Yes") : t("Hayır", "No")],
              [
                t("İki faktör zorunlu", "Force two-factor"),
                sslVpn.force_two_factor ? t("Evet", "Yes") : t("Hayır", "No"),
              ],
              [t("Bölünmüş tünel", "Split tunnel"), text(sslVpn.split)],
              [t("Ana bilgisayar denetimi eksik", "Host check missing"), text(sslVpn.host_check_missing)],
              [t("Tüneller", "Tunnels"), text(sslVpn.tunnels)],
            ]}
          />
          <SimpleTable
            headings={[
              t("Portal", "Portal"),
              t("Tünel", "Tunnel"),
              t("Web", "Web"),
              t("Bölünmüş", "Split"),
              t("Ana bilgisayar denetimi", "Host check"),
            ]}
            rows={(sslVpn.portals || []).map((item: any) => [
              item.name,
              item.tunnel_mode ? t("Açık", "On") : t("Kapalı", "Off"),
              item.web_mode ? t("Açık", "On") : t("Kapalı", "Off"),
              item.split_tunnel ? t("Açık", "On") : t("Kapalı", "Off"),
              item.host_check ? t("Açık", "On") : t("Kapalı", "Off"),
            ])}
          />
        </section>
        <section className="card">
          <CardHeading mark="devices">HA</CardHeading>
          <SimpleTable
            headings={[t("Alan", "Field"), t("Değer", "Value")]}
            rows={[
              ["Mode", ha.mode || "standalone"],
              [t("Şifreleme", "Encryption"), ha.encryption ? t("Açık", "On") : t("Kapalı", "Off")],
              [t("Oturum devri", "Session pickup"), ha.session_pickup ? t("Açık", "On") : t("Kapalı", "Off")],
              [t("Parola", "Password"), ha.password ? t("Var", "Set") : t("Yok", "Missing")],
              ["Monitor", text(ha.monitor)],
              ["HB dev", text(ha.hbdev)],
            ]}
          />
        </section>
      </div>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="nextgen">{t("Otomasyon", "Automation")}</CardHeading>
          <SimpleTable
            headings={[
              t("Ad", "Name"),
              t("Tetikleyici", "Trigger"),
              t("Eylemler", "Actions"),
              t("Durum", "Status"),
            ]}
            rows={(automation.stitches || []).map((item: any) => [
              item.name,
              item.trigger || "—",
              text(item.actions),
              item.status,
            ])}
          />
          <p>
            {t("Riskli dikişler:", "Risky stitches:")} {text(automation.risky)}
          </p>
        </section>
        <section className="card">
          <CardHeading mark="nextgen">{t("Açık vekil", "Explicit proxy")}</CardHeading>
          <SimpleTable
            headings={[
              "ID",
              t("Karar", "Action"),
              t("Kaynak", "Source"),
              t("Hedef", "Destination"),
              t("Servis", "Service"),
              t("Profil", "Profile"),
            ]}
            rows={(proxy.policies || []).map((item: any) => [
              item.id,
              item.action,
              text(item.srcaddr),
              text(item.dstaddr),
              text(item.service),
              item.profile || "—",
            ])}
          />
          <p>
            {t("Açık vekil durumu:", "Explicit proxy status:")}{" "}
            {proxy.explicit ? t("Açık", "On") : t("Kapalı", "Off")}
          </p>
        </section>
      </div>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="network">{t("Kablosuz", "Wireless")}</CardHeading>
          <SimpleTable
            headings={["SSID", t("Ad", "Name"), t("Güvenlik", "Security"), t("Yerel köprü", "Local bridge")]}
            rows={(wireless.ssids || []).map((item: any) => [
              item.ssid,
              item.name,
              item.security,
              item.local_bridge ? t("Açık", "On") : t("Kapalı", "Off"),
            ])}
          />
        </section>
        <section className="card">
          <CardHeading mark="expiry">{t("Sertifikalar", "Certificates")}</CardHeading>
          <SimpleTable
            headings={[t("Ad", "Name"), t("Bitiş", "Expiry"), t("Gün", "Days"), t("Durum", "Status")]}
            rows={(certificates.certificates || []).map((item: any) => [
              item.name,
              item.expires || "—",
              item.days ?? "—",
              item.status,
            ])}
          />
          <p>
            {t("Süresi dolan:", "Expired:")} {text(certificates.expired)} · {t("Yenile:", "Renew:")}{" "}
            {text(certificates.renew)}
          </p>
        </section>
      </div>
      <section className="card">
        <CardHeading mark="branding">{t("Sistem", "System")}</CardHeading>
        <SimpleTable
          headings={[t("Alan", "Field"), t("Değer", "Value")]}
          rows={[
            [
              "private-data-encryption",
              system.private_data_encryption ? t("Açık", "On") : t("Kapalı", "Off"),
            ],
            [
              t("Parola politikası", "Password policy"),
              system.password_policy?.enabled ? t("Etkin", "Enabled") : t("Kapalı", "Disabled"),
            ],
            [t("Asgari parola uzunluğu", "Minimum password length"), system.password_policy?.min_length ?? 0],
            [
              t("Parola karmaşıklığı", "Password complexity"),
              system.password_complexity ? t("Var", "Yes") : t("Yok", "No"),
            ],
            [t("Parola geçerlilik günü", "Password expiry days"), system.password_expire_days ?? 0],
            ["admin-ssh-v1", system.admin_ssh_v1 ? t("Açık", "On") : t("Kapalı", "Off")],
            ["inspection-mode", system.inspection_mode || "—"],
          ]}
        />
      </section>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="network">{t("Statik rotalar", "Static routes")}</CardHeading>
          <SimpleTable
            headings={["ID", t("Hedef", "Destination"), t("Ağ geçidi", "Gateway"), t("Arayüz", "Interface")]}
            rows={(routes.static || []).map((item: any) => [
              item.id,
              item.destination,
              item.gateway || "—",
              item.interface || "—",
            ])}
          />
          <p>
            {t("Varsayılan rotalar:", "Default routes:")} {(routes.default_routes || []).length}
          </p>
        </section>
        <section className="card">
          <CardHeading mark="network">{t("Politika rotaları", "Policy routes")}</CardHeading>
          <SimpleTable
            headings={["ID", t("Giriş", "Input"), t("Ağ geçidi", "Gateway"), t("Çıkış", "Output")]}
            rows={(routes.policy || []).map((item: any) => [
              item.id,
              item.input,
              item.gateway || "—",
              item.output,
            ])}
          />
        </section>
      </div>
      <section className="card">
        <CardHeading mark="coverage">
          {t("Profil, düzlem ve hizmet ayrıntıları", "Profile, plane and service details")}
        </CardHeading>
        <SimpleTable
          headings={[t("Alan", "Field"), t("Değer", "Value")]}
          rows={[
            [t("Uygulama listeleri", "Application lists"), text(pProfiles.application)],
            ["DLP", text(pProfiles.dlp)],
            [t("E-posta filtreleri", "Email filters"), text(pProfiles.email)],
            [t("Dosya filtreleri", "File filters"), text(pProfiles.file)],
            ["WAF", text(pProfiles.waf)],
            [t("SSL muafiyetleri", "SSL exempt"), text(pProfiles.ssl_exempt)],
            [t("Zayıf profiller", "Weak profiles"), text(pProfiles.weak)],
            [t("Central SNAT", "Central SNAT"), (pPlanes.central_snat || []).length],
            ["Multicast", (pPlanes.multicast || []).length],
            [t("Sniffer", "Sniffers"), text(pPlanes.sniffers)],
            [t("Erişim vekili", "Access proxy"), (pPlanes.access_proxy || []).length],
            [t("BGP komşuları", "BGP neighbors"), (pRouting.bgp_neighbors || []).length],
            ["OSPF", pRouting.ospf ? t("Açık", "On") : t("Kapalı", "Off")],
            [t("OSPF kimlik doğrulama", "OSPF auth"), pRouting.ospf_auth ? t("Var", "Yes") : t("Yok", "No")],
            ["RIP", pRouting.rip ? t("Açık", "On") : t("Kapalı", "Off")],
            ["CSF", pFabric.csf ? t("Açık", "On") : t("Kapalı", "Off")],
            [t("CSF parola", "CSF password"), pFabric.csf_password ? t("Var", "Set") : t("Yok", "Missing")],
            [t("Yönetilen switch", "Managed switches"), (pFabric.switches || []).length],
            ["WTP", (pFabric.wtps || []).length],
            [t("WAN servisleri", "WAN services"), text(pServices.wan_services)],
            [
              t("WAN'da DHCP", "WAN DHCP"),
              (pServices.dhcp || []).filter((item: any) => item.status !== "disable").length,
            ],
            [
              "NTP",
              `${pServices.ntp?.enabled ? t("Açık", "On") : t("Kapalı", "Off")} / ${t("kimlik doğrulama", "auth")} ${pServices.ntp?.authentication ? t("Açık", "On") : t("Kapalı", "Off")}`,
            ],
            [
              "FortiAnalyzer",
              `${pServices.fortianalyzer?.enabled ? t("Açık", "On") : t("Kapalı", "Off")} / ${pServices.fortianalyzer?.encrypted ? t("şifreli", "encrypted") : t("şifresiz", "plain")}`,
            ],
            ["admintimeout", pServices.admintimeout ?? "—"],
            [
              t("Parola geçerliliği", "Password expiry"),
              pServices.password_expire ? t("Var", "Yes") : t("Yok", "No"),
            ],
            ["CORS", text(pServices.cors)],
            [t("Geniş accprofile", "Wide accprofiles"), text(pServices.accprofiles)],
            ["IKEv1", text(pTunnels.ikev1)],
            ["GRE", (pTunnels.gre || []).length],
            ["VXLAN", text(pTunnels.vxlan)],
          ]}
        />
      </section>
    </>
  );
}
