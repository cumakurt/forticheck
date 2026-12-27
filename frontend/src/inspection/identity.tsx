import { useMemo } from "react";
import { Chart, Translate, text } from "../shared";
import { CardHeading, Mark } from "../marks";

export function UserBoard({ t, payload }: { t: Translate; payload: any }) {
  const admins = payload?.admin_users || [];
  const users = payload?.users || [];
  const groups = payload?.user_groups || [];
  const system = payload?.coverage?.system || {};
  const passwordPolicy = system.password_policy || {
    configured: false,
    enabled: false,
    min_length: 0,
    min_upper: 0,
    min_lower: 0,
    min_number: 0,
    min_non_alphanumeric: 0,
    complexity: Boolean(system.password_complexity),
    expire_enabled: Number(system.password_expire_days || 0) > 0,
    expire_days: Number(system.password_expire_days || 0),
  };
  const effectivePolicy = (user: any) =>
    user.password_policy || (passwordPolicy.enabled ? t("Sistem politikası", "System policy") : "—");
  const withMfa = admins.filter((user: any) => user.two_factor).length;
  const chart = useMemo(
    () => ({
      tooltip: { trigger: "item" },
      series: [
        {
          type: "pie",
          radius: ["50%", "72%"],
          data: [
            { name: "MFA", value: withMfa, itemStyle: { color: "#0ca78b" } },
            {
              name: t("MFA yok", "No MFA"),
              value: Math.max(0, admins.length - withMfa),
              itemStyle: { color: "#e9485e" },
            },
          ],
        },
      ],
    }),
    [admins.length, withMfa, t],
  );
  return (
    <>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="accounts">{t("Yönetici MFA durumu", "Administrator MFA status")}</CardHeading>
          <Chart className="donut" options={chart} />
        </section>
        <section className="card">
          <div className="inspect-stats compact">
            <div className="inspect-stat">
              <small>{t("Yöneticiler", "Administrators")}</small>
              <strong>{admins.length}</strong>
            </div>
            <div className="inspect-stat">
              <small>{t("Kullanıcılar", "Users")}</small>
              <strong>{users.length}</strong>
            </div>
            <div className="inspect-stat">
              <small>{t("Gruplar", "Groups")}</small>
              <strong>{groups.length}</strong>
            </div>
          </div>
        </section>
      </div>
      <section className="card">
        <h2>
          <span className="heading-with-mark">
            <Mark name="password" size={24} />
            {t("Parola politikası", "Password policy")}
          </span>
        </h2>
        <p>
          {!passwordPolicy.configured
            ? t(
                "Yedekte system password-policy bölümü yok; varsayılan kurallar geçerlidir.",
                "The backup has no system password-policy section; default rules apply.",
              )
            : passwordPolicy.enabled
              ? t("Sistem parola politikası etkin.", "System password policy is enabled.")
              : t("Sistem parola politikası devre dışı.", "System password policy is disabled.")}
        </p>
        <div className="detail-grid compact">
          <div>
            <small>{t("Durum", "Status")}</small>
            <strong>
              <span className={"tag " + (passwordPolicy.enabled ? "green" : "red")}>
                {passwordPolicy.enabled ? t("Etkin", "Enabled") : t("Kapalı", "Disabled")}
              </span>
            </strong>
          </div>
          <div>
            <small>{t("Asgari uzunluk", "Minimum length")}</small>
            <strong>{passwordPolicy.min_length ?? 0}</strong>
          </div>
          <div>
            <small>{t("Büyük harf", "Upper case")}</small>
            <strong>{passwordPolicy.min_upper ?? 0}</strong>
          </div>
          <div>
            <small>{t("Küçük harf", "Lower case")}</small>
            <strong>{passwordPolicy.min_lower ?? 0}</strong>
          </div>
          <div>
            <small>{t("Rakam", "Number")}</small>
            <strong>{passwordPolicy.min_number ?? 0}</strong>
          </div>
          <div>
            <small>{t("Özel karakter", "Special character")}</small>
            <strong>{passwordPolicy.min_non_alphanumeric ?? 0}</strong>
          </div>
          <div>
            <small>{t("Karmaşıklık", "Complexity")}</small>
            <strong>{passwordPolicy.complexity ? t("Var", "Yes") : t("Yok", "No")}</strong>
          </div>
          <div>
            <small>{t("Geçerlilik", "Expiry")}</small>
            <strong>
              {passwordPolicy.expire_enabled
                ? t(`${passwordPolicy.expire_days} gün`, `${passwordPolicy.expire_days} days`)
                : t("Kapalı", "Off")}
            </strong>
          </div>
          <div>
            <small>{t("Kullanıcıya özel politika", "Per-user policy")}</small>
            <strong>{users.filter((item: any) => item.password_policy).length}</strong>
          </div>
        </div>
      </section>
      <section className="card">
        <h3>{t("Yöneticiler", "Administrators")}</h3>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[
                  t("Ad", "Name"),
                  "MFA",
                  t("Yöntem", "Method"),
                  t("Durum", "Status"),
                  t("Parola politikası", "Password policy"),
                ].map((heading) => (
                  <th key={heading}>{heading}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {admins.map((user: any) => (
                <tr key={user.name}>
                  <td>{user.name}</td>
                  <td>
                    <span className={"tag " + (user.two_factor ? "green" : "red")}>
                      {user.two_factor ? t("Var", "Yes") : t("Yok", "No")}
                    </span>
                  </td>
                  <td>{user.two_factor_method || "—"}</td>
                  <td>{user.status}</td>
                  <td>{effectivePolicy(user)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <h3>{t("Kullanıcılar", "Users")}</h3>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[
                  t("Ad", "Name"),
                  t("Tür", "Type"),
                  t("Rol", "Role"),
                  "MFA",
                  t("E-posta", "Email"),
                  t("Durum", "Status"),
                  t("Parola politikası", "Password policy"),
                  t("VPN erişimi", "VPN access"),
                ].map((heading) => (
                  <th key={heading}>{heading}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {users.length ? (
                users.map((user: any) => (
                  <tr key={user.name}>
                    <td>{user.name}</td>
                    <td>{user.type}</td>
                    <td>{user.role}</td>
                    <td>{user.two_factor ? t("Var", "Yes") : t("Yok", "No")}</td>
                    <td>{user.email || "—"}</td>
                    <td>{user.status}</td>
                    <td>{effectivePolicy(user)}</td>
                    <td>{user.vpn_access ? t("Var", "Yes") : t("Yok", "No")}</td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={8}>{t("Kullanıcı yok.", "No users.")}</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        <h3>{t("Gruplar", "Groups")}</h3>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[t("Ad", "Name"), t("Üyeler", "Members")].map((heading) => (
                  <th key={heading}>{heading}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {groups.map((group: any) => (
                <tr key={group.name}>
                  <td>{group.name}</td>
                  <td>{text(group.members || group.member)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}

export function VpnBoard({ t, payload }: { t: Translate; payload: any }) {
  const tunnels = payload?.vpn_tunnels || [];
  const weak = tunnels.filter((tunnel: any) => tunnel.has_weak_crypto).length;
  const pfs = tunnels.filter((tunnel: any) => tunnel.has_pfs).length;
  const split = tunnels.filter((tunnel: any) => tunnel.split_tunnelling).length;
  const chart = useMemo(
    () => ({
      tooltip: { trigger: "item" },
      series: [
        {
          type: "pie",
          radius: ["48%", "72%"],
          data: [
            { name: "PFS", value: pfs, itemStyle: { color: "#0ca78b" } },
            {
              name: t("PFS yok", "No PFS"),
              value: Math.max(0, tunnels.length - pfs),
              itemStyle: { color: "#e9485e" },
            },
            { name: t("Zayıf şifre", "Weak crypto"), value: weak, itemStyle: { color: "#fa8737" } },
            { name: t("Bölünmüş tünel", "Split tunnel"), value: split, itemStyle: { color: "#efbc31" } },
          ],
        },
      ],
    }),
    [pfs, split, t, tunnels.length, weak],
  );
  return (
    <>
      <div className="inspect-grid">
        <section className="card">
          <CardHeading mark="password">{t("VPN duruşu", "VPN posture")}</CardHeading>
          {tunnels.length ? (
            <Chart className="donut" options={chart} />
          ) : (
            <p>{t("Tünel yok.", "No tunnels.")}</p>
          )}
        </section>
        <section className="card">
          <div className="inspect-stats compact">
            <div className="inspect-stat">
              <small>{t("Tünel", "Tunnels")}</small>
              <strong>{tunnels.length}</strong>
            </div>
            <div className="inspect-stat">
              <small>PFS</small>
              <strong>
                {pfs}/{tunnels.length || 0}
              </strong>
            </div>
            <div className="inspect-stat">
              <small>{t("Zayıf şifre", "Weak crypto")}</small>
              <strong>{weak}</strong>
            </div>
          </div>
        </section>
      </div>
      <section className="card">
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[
                  t("Ad", "Name"),
                  t("Tür", "Type"),
                  t("Uzak", "Remote"),
                  "IKE",
                  "DH",
                  t("Faz 1", "Phase 1"),
                  t("Faz 2", "Phase 2"),
                  "PFS",
                  t("Şifre", "Crypto"),
                  t("Kimlik doğrulama", "Authentication"),
                  "DPD",
                  t("Kaynak / hedef ağ", "Source / destination subnet"),
                  t("SSL portal", "SSL portal"),
                  t("Bölünmüş ağlar", "Split networks"),
                ].map((heading) => (
                  <th key={heading}>{heading}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {tunnels.map((tunnel: any) => (
                <tr key={tunnel.name}>
                  <td>{tunnel.name}</td>
                  <td>{tunnel.type}</td>
                  <td>{tunnel.remote_gateway || "—"}</td>
                  <td>{tunnel.ike_version || "—"}</td>
                  <td>{text(tunnel.phase1_dh_group)}</td>
                  <td>{text([...(tunnel.phase1_encryption || []), ...(tunnel.phase1_hash || [])])}</td>
                  <td>{text([...(tunnel.phase2_encryption || []), ...(tunnel.phase2_hash || [])])}</td>
                  <td>
                    <span className={"tag " + (tunnel.has_pfs ? "green" : "red")}>
                      {tunnel.has_pfs ? t("Var", "Yes") : t("Yok", "No")}
                    </span>
                  </td>
                  <td>
                    <span className={"tag " + (tunnel.has_weak_crypto ? "red" : "green")}>
                      {tunnel.has_weak_crypto ? t("Zayıf", "Weak") : t("Uygun", "OK")}
                    </span>
                  </td>
                  <td>{tunnel.phase1_auth || "—"}</td>
                  <td>{tunnel.dpd || "—"}</td>
                  <td>{text([tunnel.src_subnet, tunnel.dst_subnet].filter(Boolean))}</td>
                  <td>{tunnel.sslvpn_portal || tunnel.sslvpn_realm || "—"}</td>
                  <td>{text(tunnel.split_tunnelling_networks)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}
