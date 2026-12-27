import React, { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  Activity,
  ArrowUpRight,
  ChevronRight,
  Database,
  FileSearch,
  FileUp,
  Globe2,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  Pencil,
  Plus,
  Server,
  Settings2,
  ShieldCheck,
  UsersRound,
  X,
} from "lucide-react";
import { AnalysisDetail, AnalysesPage } from "./analysis";
import { Chart, Dashboard, Lang, User, api, go, pct, stamp } from "./shared";
import "./style.css";

type Route = { page: string; id: string };

function readRoute(): Route {
  const raw = location.hash.replace(/^#\/?/, "") || "overview";
  const [page, id = ""] = raw.split("/");
  return { page: page || "overview", id };
}

function App() {
  const [lang, setLang] = useState<Lang>(localStorage.lang === "en" ? "en" : "tr");
  const t = (tr: string, en: string) => (lang === "tr" ? tr : en);
  const [data, setData] = useState<Dashboard | null>(null),
    [loading, load] = useState(true),
    [busy, setBusy] = useState(false);
  const [notice, msg] = useState(""),
    [route, setRoute] = useState<Route>(readRoute),
    [device, select] = useState(""),
    [drawer, show] = useState(false);
  const [dialog, edit] = useState(""),
    [key, choose] = useState<number>(0),
    [resetOpen, setResetOpen] = useState(false),
    [resetText, setResetText] = useState(""),
    [resetBusy, setResetBusy] = useState(false);
  const dialogRef = useRef<HTMLDialogElement>(null);
  const refreshId = useRef(0);

  useEffect(() => {
    if (dialog) dialogRef.current?.showModal();
  }, [dialog]);
  useEffect(() => {
    document.documentElement.lang = lang;
    localStorage.lang = lang;
  }, [lang]);
  useEffect(() => {
    const sync = () => {
      const next = readRoute();
      if (next.page === "compliance") {
        location.replace("#/overview");
        return;
      }
      if (next.page === "reports") {
        go("analyses");
        return;
      }
      if (next.page === "schedules") {
        go("overview");
        return;
      }
      setRoute(next);
      window.scrollTo(0, 0);
    };
    window.addEventListener("hashchange", sync);
    if (!location.hash) go("overview");
    else sync();
    return () => window.removeEventListener("hashchange", sync);
  }, []);

  async function refresh(id = device) {
    const request = ++refreshId.current;
    try {
      const d = await api("dashboard" + (id ? "?device=" + id : ""));
      if (request !== refreshId.current) return;
      setData(d);
      select(id);
    } catch (e) {
      if (request !== refreshId.current) return;
      setData(null);
      if ((e as Error).message !== "login") msg(t("Sunucuya ulaşılamadı", "Server unavailable"));
    } finally {
      load(false);
    }
  }
  useEffect(() => {
    refresh("");
  }, []);
  useEffect(() => {
    if (route.page === "devices" && device) refresh("");
  }, [route.page]);

  function navigate(page: string, id = "") {
    go(id ? page + "/" + id : page);
    show(false);
    msg("");
    window.scrollTo(0, 0);
  }
  function modal(which: string, id = 0) {
    msg("");
    choose(id);
    edit(which);
  }

  const labels: Record<string, string> = {
    documentation: t("Açıklama", "Description"),
    approval: t("Onay", "Approval"),
    ownership: t("Sahiplik", "Ownership"),
    reviews: t("İnceleme", "Review"),
    governance: t("Yönetişim", "Governance"),
    open: t("Açık", "Open"),
    progress: t("Devam ediyor", "In progress"),
    closed: t("Kapalı", "Closed"),
    absent: t("Artık gözlenmiyor", "No longer observed"),
    late: t("Gecikmiş", "Overdue"),
    admin: t("Yönetici", "Admin"),
    auditor: t("Denetçi", "Auditor"),
    viewer: t("İzleyici", "Viewer"),
    "missing-owner": t("Sorumlu eksik", "Owner missing"),
    "missing-name": t("Ad eksik", "Name missing"),
    "duplicate-name": t("Ad yinelenmiş", "Duplicate name"),
    "approval-pending": t("Onay bekliyor", "Awaiting approval"),
    "missing-description": t("Açıklama eksik", "Description missing"),
    "review-unscheduled": t("İnceleme planlanmamış", "Review not scheduled"),
    "naming-standard": t("Ad standardı", "Naming standard"),
    shadow_rule: t("Gölge kural", "Shadow rule"),
    redundant_rule: t("Gereksiz kural", "Redundant rule"),
    overly_permissive: t("Aşırı izin", "Overly permissive"),
    any_any_any: t("Any-any-any", "Any-any-any"),
    security_profile_gap: t("Profil eksiği", "Security profile gap"),
    disabled_rule: t("Kapalı kural", "Disabled rule"),
    internet_exposure: t("İnternet açıklığı", "Internet exposure"),
    east_west_exposure: t("Doğu-batı açıklığı", "East-west exposure"),
    trust_violation: t("Güven ihlali", "Trust violation"),
    attack_path: t("Saldırı yolu", "Attack path"),
    missing_log: t("Log eksik", "Missing log"),
    stale_object: t("Eski nesne", "Stale object"),
    policy_ordering: t("Politika sırası", "Policy ordering"),
    custom_rule_violation: t("Özel kural", "Custom rule"),
    user_no_mfa: t("MFA yok", "No MFA"),
    user_excessive_privilege: t("Aşırı yetki", "Excessive privilege"),
    vpn_weak_crypto: t("Zayıf VPN", "Weak VPN"),
    vpn_no_pfs: t("PFS yok", "No PFS"),
    cis_benchmark: t("CIS kontrolü", "CIS benchmark"),
    implicit_trust: t("Örtük güven", "Implicit trust"),
    blast_radius: t("Etki alanı", "Blast radius"),
    segmentation_drift: t("Segmentasyon sapması", "Segmentation drift"),
    transitive_access: t("Geçişli erişim", "Transitive access"),
    behavior_chain: t("Davranış zinciri", "Behavior chain"),
    trust_boundary_mismatch: t("Güven sınırı", "Trust boundary"),
    lateral_movement: t("Yanal hareket", "Lateral movement"),
    policy_complexity: t("Politika karmaşıklığı", "Policy complexity"),
    intent_behavior_gap: t("Niyet sapması", "Intent gap"),
    mergeable_rule: t("Birleştirilebilir kural", "Mergeable rule"),
    insecure_protocol: t("Güvensiz protokol", "Insecure protocol"),
    zone_isolation: t("Bölge izolasyonu", "Zone isolation"),
    control_plane: t("Kontrol düzlemi", "Control plane"),
    management_exposure: t("Yönetim açıklığı", "Management exposure"),
    logging_gap: t("Günlük eksiği", "Logging gap"),
    ssl_vpn_risk: t("SSL-VPN riski", "SSL-VPN risk"),
    profile_weakness: t("Profil zayıflığı", "Profile weakness"),
    identity_gap: t("Kimlik açığı", "Identity gap"),
    utm_bypass: t("UTM atlama", "UTM bypass"),
    auth_server_risk: t("Kimlik sunucusu", "Auth server"),
    ha_weakness: t("HA zayıflığı", "HA weakness"),
    automation_risk: t("Otomasyon riski", "Automation risk"),
    proxy_exposure: t("Vekil açıklığı", "Proxy exposure"),
    wireless_risk: t("Kablosuz risk", "Wireless risk"),
    certificate_risk: t("Sertifika riski", "Certificate risk"),
    routing_risk: t("Yönlendirme riski", "Routing risk"),
    fabric_risk: t("Fabric riski", "Fabric risk"),
    tunnel_risk: t("Tünel riski", "Tunnel risk"),
    user_disabled: t("Devre dışı hesap", "Disabled account"),
    vpn_split_tunnel: t("Bölünmüş tünel", "Split tunnel"),
    analyze: t("Analiz", "Analyze"),
    manage: t("Yönetim", "Manage"),
    diff: t("Karşılaştırma", "Diff"),
    cli: "CLI",
    web: t("Portal", "Portal"),
    import: t("İçe aktarma", "Import"),
    "review-overdue": t("İnceleme gecikti", "Review overdue"),
    "review-date-missing": t("Son inceleme tarihi eksik", "Last review date missing"),
    "review-too-old": t("Son incelemenin üzerinden altı ay geçti", "Last review over six months ago"),
    "future-review-date": t("Gelecekteki inceleme", "Future review date"),
    renew: t("Yenileme", "Renew"),
    expired: t("Süresi doldu", "Expired"),
    expiring: t("Süresi yaklaşıyor", "Expiring soon"),
    later: t("İleri tarih", "Later"),
    invalid: t("Geçersiz", "Invalid"),
    assigned: t("Atandı", "Assigned"),
    unassigned: t("Atanmadı", "Unassigned"),
    disabled: t("Devre dışı", "Disabled"),
    missing: t("Veri eksik", "Missing"),
    unreadable: t("Okunamadı", "Unreadable"),
    "not yet valid": t("Henüz geçerli değil", "Not yet valid"),
  };
  const errors: Record<string, string> = {
    login: t("Oturum açın. Kullanıcı adınızı ve parolanızı kontrol edin.", "Check your credentials and sign in."),
    wait: t("Beş dakika sonra tekrar deneyin.", "Try again in five minutes."),
    incomplete: t(
      "Yedek veya YAML okunamadı. Politika tablosunu ve alanları kontrol edin.",
      "Check backup structure, policy table and YAML fields.",
    ),
    last_admin: t("Son yönetici devre dışı bırakılamaz.", "Cannot disable the last admin."),
    conflict: t("Görev değişmiş. Sayfayı yenileyin.", "Task has changed. Refresh the page."),
    size: t("Dosya çok büyük.", "File too large."),
    password_required: t("Yeni hesap için parola girin.", "A new account needs a password."),
    checksum: t("SHA-256 özeti eşleşmedi veya geçersiz.", "The SHA-256 checksum is invalid or does not match."),
    invalid: t("Gönderilen alanlar geçersiz.", "The submitted fields are invalid."),
    confirm: t("Onay metni eşleşmiyor.", "Confirmation text does not match."),
    role: t("Bu işlem için yetkiniz yok.", "You do not have permission for this action."),
    missing: t("Kayıt bulunamadı.", "The record was not found."),
    pdf: t(
      "PDF için Chromium veya Google Chrome gerekli.",
      "PDF export needs Chromium or Google Chrome.",
    ),
  };
  const admin = data?.user.role === "admin",
    readonly = data?.user.role === "viewer";
  const devices = data?.devices ?? [];
  const item = devices.find((x) => x.id === key);
  const all = t("Tüm cihazlar", "All devices"),
    deviceLabel = t("Cihaz", "Device");
  const username = t("Kullanıcı adı", "Username"),
    password = t("Parola", "Password"),
    save = t("Kaydet", "Save"),
    upload = t("Yedek yükle", "Upload backup");
  const locale = (
    <button className="plain" onClick={() => setLang(lang === "tr" ? "en" : "tr")}>
      <Globe2 />
      {lang.toUpperCase()}
    </button>
  );
  const brand = (
    <div className="brand">
      <img src={data?.theme.logo ? "data:image/png;base64," + data.theme.logo : "/logo.svg"} />
      {data?.theme.title || "FortiCheck"}
    </div>
  );

  async function submit(form: React.FormEvent<HTMLFormElement>, action: string) {
    form.preventDefault();
    const fd = new FormData(form.currentTarget),
      v = Object.fromEntries(fd);
    setBusy(true);
    msg("");
    try {
      let scope = device;
      if (action === "login") {
        await api("login", "POST", v);
        scope = "";
        navigate("overview");
      }
      if (action === "upload") {
        const r = await api("import", "POST", fd);
        scope = "";
        if (r.id) navigate("analyses", String(r.id));
        else navigate("overview");
      }
      if (action === "asset")
        await api("devices/" + key, "PUT", {
          ...v,
          license_until: v.license_until || null,
          support_until: v.support_until || null,
        });
      if (action === "account")
        await api("accounts", "PUT", {
          ...v,
          password: v.password || null,
          enabled: !!v.enabled,
        });
      if (action === "theme") await api("theme", "POST", fd);
      edit("");
      await refresh(scope);
      if (action !== "login") msg(t("Kaydedildi", "Saved"));
    } catch (e) {
      msg(
        errors[(e as Error).message] ||
          t("İşlem tamamlanamadı. Alanları kontrol edin.", "Check the form and try again."),
      );
    } finally {
      setBusy(false);
    }
  }

  const warning = notice && (
    <p role="status" className="notice">
      {notice}
    </p>
  );
  if (loading) return <main>{brand}</main>;
  if (!data)
    return (
      <main className="login">
        <div className="login-shell">
          <section className="login-copy">
            <h2>{t("FortiGate güvenlik duruşu", "FortiGate security posture")}</h2>
            <p>
              {t(
                "Yedekleri çevrimdışı analiz edin, riskleri görün ve raporları indirin.",
                "Analyze backups offline, inspect risk, and download reports.",
              )}
            </p>
            <ul>
              <li>{t("Politika ve CIS değerlendirmesi", "Policy and CIS assessment")}</li>
              <li>{t("Saldırı yolu ve maruziyet görünümü", "Attack path and exposure view")}</li>
              <li>{t("HTML, JSON ve PDF dışa aktarma", "HTML, JSON and PDF export")}</li>
            </ul>
          </section>
          <form className="card" onSubmit={(e) => submit(e, "login")}>
            <div className="row">
              {brand}
              {locale}
            </div>
            <h1>{t("Yönetim paneli", "Management portal")}</h1>
            <label>
              {username}
              <input required autoComplete="username" name="name" />
            </label>
            <label>
              {password}
              <input required type="password" autoComplete="current-password" name="password" />
            </label>
            {warning}
            <button disabled={busy}>
              {t("Oturum aç", "Sign in")}
              <ArrowUpRight />
            </button>
          </form>
        </div>
      </main>
    );

  const nav = [
    ["overview", t("Genel bakış", "Overview"), LayoutDashboard],
    ["devices", t("Cihazlar", "Devices"), Server],
    ["analyses", t("Analizler", "Analyses"), FileSearch],
    ["accounts", t("Kullanıcılar", "Accounts"), UsersRound, true],
    ["audit", t("Denetim kaydı", "Audit log"), History, true],
    ["branding", t("Görünüm", "Branding"), Settings2, true],
    ["data", t("Veri yönetimi", "Data management"), Database, true],
  ] as const;
  const page = route.page;
  const title = nav.find((item) => item[0] === page)?.[1] || t("Genel bakış", "Overview");
  const risk = t("Süresi yaklaşan", "Expiring soon");
  const assets = [
    t("Varlık kodu", "Asset ID"),
    t("Lisans bitişi", "License expiry"),
    t("Destek bitişi", "Support expiry"),
  ];
  const dateTag = (d: string) => {
    const days = (Date.parse(d) - Date.parse(data.date)) / 86400000;
    return d ? (
      <span className={"tag " + (days < 0 ? "red" : days <= 30 ? "orange" : "green")} title={days <= 30 ? risk : ""}>
        {d}
      </span>
    ) : (
      "—"
    );
  };
  const inventory = (
    <div className="card wide">
      <div className="row">
        <h2>{t("Cihaz karşılaştırması", "Device comparison")}</h2>
        <small>
          {devices.length} {t("cihaz", "devices")}
        </small>
      </div>
      <div className="scroll">
        <table>
          <thead>
            <tr>
              <th>{deviceLabel}</th>
              <th>{t("Politika", "Policies")}</th>
              <th>{t("Önceki", "Previous")}</th>
              <th>{labels.governance}</th>
              <th>{t("Risk", "Risk")}</th>
              <th>{t("Bulgu", "Findings")}</th>
              {page === "devices" && assets.map((a) => <th key={a}>{a}</th>)}
              <th>{t("Son kayıt", "Last import")} UTC</th>
            </tr>
          </thead>
          <tbody>
            {devices.map((d) => (
              <tr key={d.id}>
                <td>
                  <button
                    className="link"
                    onClick={() => {
                      refresh(String(d.id));
                      navigate("analyses");
                    }}
                  >
                    {d.name}
                  </button>
                </td>
                <td>{d.latest.policies}</td>
                <td>{pct(d.previous?.governance)}</td>
                <td>
                  <b>{pct(d.latest.governance)}</b>
                  <div className="bar">
                    <div style={{ width: pct(d.latest.governance) }} />
                  </div>
                </td>
                <td>
                  {d.latest.risk == null ? (
                    "—"
                  ) : (
                    <span
                      className={
                        "kind-pill" +
                        (Number(d.latest.risk) >= 70 ? " high" : Number(d.latest.risk) < 40 ? " low" : " mid")
                      }
                    >
                      {d.latest.risk}
                    </span>
                  )}
                </td>
                <td>{d.latest.findings ?? "—"}</td>
                {page === "devices" && (
                  <>
                    <td>{d.asset || "—"}</td>
                    <td>{dateTag(d.license_until)}</td>
                    <td>{dateTag(d.support_until)}</td>
                  </>
                )}
                <td>{stamp(d.latest.observed)}</td>
                {!readonly && (
                  <td>
                    <div className="downloads">
                      <button className="plain" aria-label={save} onClick={() => modal("asset", d.id)}>
                        <Pencil />
                      </button>
                      {page === "devices" && (
                        <button
                          className="plain"
                          onClick={async () => {
                            if (
                              !confirm(t("Bu cihaz ve analizleri silinsin mi?", "Delete this device and its analyses?"))
                            )
                              return;
                            try {
                              await api("devices/" + d.id, "DELETE");
                              await refresh(device === String(d.id) ? "" : device);
                              msg(t("Silindi", "Deleted"));
                            } catch (error) {
                              msg(errors[(error as Error).message] || t("Silinemedi", "Delete failed"));
                            }
                          }}
                        >
                          {t("Sil", "Delete")}
                        </button>
                      )}
                    </div>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
  const categories = Object.keys(data.scores);
  const empty = !devices.length && ["overview", "devices"].includes(page) && !route.id;
  const user = data.accounts?.[key];
  const errorsAndSave = (
    <>
      {warning}
      <button type="submit" disabled={busy}>
        {save}
        <ChevronRight />
      </button>
    </>
  );
  const auditScores: [string, number | null | undefined][] = [
    [t("Sıkılaştırma", "Hardening"), data.security?.hardening],
    [t("Kapsam", "Coverage"), data.security?.coverage],
    [t("Ağ bütünlüğü", "Network integrity"), data.security?.network],
    [t("NAT & VIP", "NAT & VIP"), data.security?.nat],
    [t("Gizli bilgiler", "Secrets"), data.security?.secrets],
  ];

  return (
    <div className="app" style={{ "--primary": data.theme.color } as React.CSSProperties}>
      <aside className={drawer ? "show" : ""}>
        {brand}
        <small>{t("ÇALIŞMA ALANI", "WORKSPACE")}</small>
        {nav.map(([id, label, Icon, adminOnly]) => {
          if (!admin && adminOnly) return null;
          return (
            <React.Fragment key={id}>
              {id === "accounts" && <small>{t("YÖNETİM", "ADMINISTRATION")}</small>}
              <button
                className={page === id ? "selected" : ""}
                onClick={() => {
                  if (id === "devices" && page === id) refresh("");
                  navigate(id);
                }}
              >
                <Icon />
                {label}
              </button>
            </React.Fragment>
          );
        })}
        <div className="profile">
          <div>
            {data.user.name}
            <small>{labels[data.user.role]}</small>
          </div>
          <button
            className="plain"
            title={t("Çıkış", "Sign out")}
            onClick={async () => {
              await api("logout", "POST");
              setData(null);
              navigate("overview");
            }}
          >
            <LogOut />
          </button>
        </div>
      </aside>
      {drawer && <button className="shade" aria-label="×" onClick={() => show(false)} />}
      <main>
        <header>
          <div className="left">
            <button className="plain mobile" onClick={() => show(!drawer)}>
              <Menu />
            </button>
            <h1>{title}</h1>
          </div>
          <div className="left">
            {locale}
            <select
              aria-label={deviceLabel}
              value={device}
              onChange={(e) => {
                refresh(e.target.value);
                if (page === "analyses" && route.id) navigate("analyses");
              }}
            >
              <option value="">{all}</option>
              {data.picker.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.name}
                </option>
              ))}
            </select>
            {!readonly && (
              <button onClick={() => modal("upload")}>
                <FileUp />
                {upload}
              </button>
            )}
          </div>
        </header>
        {device &&
          ["devices", "analyses", "overview"].includes(page) &&
          !(page === "analyses" && route.id) && (
            <div className="toolbar">
              <strong>{devices[0]?.name}</strong>
              <button className="plain" onClick={() => refresh("")}>
                {t("Tüm cihazları göster", "Show all devices")}
              </button>
            </div>
          )}
        {notice && !dialog && page !== "branding" && warning}
        {empty ? (
          <div className="card empty">
            <Server />
            <h2>{t("Henüz cihaz kaydı yok", "No devices yet")}</h2>
            <p>
              {readonly
                ? t("Yönetici bir yedek eklediğinde kayıtlar görünecek.", "Waiting for the first import.")
                : t(
                    "İlk cihazı eklemek için bir FortiGate yedeği yükleyin. Ham dosya kaydedilmez.",
                    "Upload a FortiGate backup to add your first device. Raw files are not stored.",
                  )}
            </p>
            {!readonly && (
              <>
                <button onClick={() => modal("upload")}>{upload}</button>
                <button className="plain" onClick={() => navigate("analyses")}>
                  {t("Analizlere git", "Go to analyses")}
                </button>
              </>
            )}
          </div>
        ) : (
          <>
            {page === "overview" && (
              <>
                <div className="stats">
                  {[
                    [Server, t("Cihazlar", "Devices"), devices.length, "devices"],
                    ...(data.security?.risk != null
                      ? [
                          [ShieldCheck, t("Risk puanı", "Risk score"), data.security.risk, "analyses"],
                          [Activity, "CIS", data.security.cis ?? "—", "analyses"],
                          [FileSearch, t("Bulgu", "Findings"), data.security.findings ?? "—", "analyses"],
                        ]
                      : []),
                  ].map(([Icon, label, value, dest]: any, index) => {
                    const score = Number(value);
                    const tone =
                      index === 1 && Number.isFinite(score)
                        ? score >= 70
                          ? " risk-high"
                          : score >= 40
                            ? " risk-mid"
                            : " risk-low"
                        : index === 2 && Number.isFinite(score)
                          ? score < 50
                            ? " risk-mid"
                            : score >= 80
                              ? " risk-low"
                              : ""
                          : "";
                    return (
                      <button className={"card stat" + tone} key={label} onClick={() => go(dest)}>
                        <span>
                          <Icon />
                        </span>
                        <div>
                          {label}
                          <strong>{value}</strong>
                        </div>
                      </button>
                    );
                  })}
                </div>
                {auditScores.some(([, value]) => value != null) && (
                  <section className="card">
                    <h2>{t("Denetim skorları", "Audit scores")}</h2>
                    <p>
                      {t(
                        "Son değerlendirmelerin cihaz ortalaması",
                        "Fleet mean of the latest assessments",
                      )}
                    </p>
                    <Chart
                      options={{
                        grid: { top: 12, left: 120, right: 30, bottom: 24 },
                        tooltip: { trigger: "axis" },
                        xAxis: {
                          type: "value",
                          min: 0,
                          max: 100,
                          axisLabel: { formatter: "{value}%" },
                          splitLine: { lineStyle: { color: "#e7edf6" } },
                        },
                        yAxis: { type: "category", data: auditScores.map(([label]) => label) },
                        series: [
                          {
                            type: "bar",
                            barWidth: 14,
                            data: auditScores.map(([, value]) => ({
                              value: value ?? 0,
                              itemStyle: {
                                color:
                                  value == null
                                    ? "#9fb0c9"
                                    : value < 50
                                      ? "#e9485e"
                                      : value < 80
                                        ? "#efa63e"
                                        : "#0ca78b",
                              },
                            })),
                            label: { show: true, position: "right", formatter: "{c}%" },
                          },
                        ],
                      }}
                    />
                  </section>
                )}
                <div className="grid">
                  <section className="card">
                    <h2>{t("Yönetişim eğilimi", "Governance trend")}</h2>
                    <p>
                      {t(
                        "Her ay kayıt gönderen cihazların son değerlendirme ortalaması",
                        "Mean of each reporting device’s last assessment per month",
                      )}
                    </p>
                    <Chart
                      options={{
                        grid: { top: 26, left: 50, right: 22, bottom: 35 },
                        xAxis: {
                          type: "category",
                          data: data.trend.map((m) => m.month),
                          axisLine: { show: false },
                          axisTick: { show: false },
                        },
                        yAxis: {
                          type: "value",
                          max: 100,
                          axisLabel: { formatter: "{value}%" },
                          splitLine: { lineStyle: { color: "#e7edf6" } },
                        },
                        tooltip: { trigger: "axis" },
                        series: [
                          {
                            type: "line",
                            symbol: "circle",
                            symbolSize: 9,
                            lineStyle: { width: 3 },
                            areaStyle: { opacity: 0.09 },
                            data: data.trend.map((m) => m.governance),
                          },
                        ],
                      }}
                    />
                  </section>
                  <section className="card">
                    <h2>{t("Kanıt kapsamı", "Evidence coverage")}</h2>
                    <p>{t("İşlenen politikalar içindeki oran", "Share of processed policies")}</p>
                    <Chart
                      options={{
                        radar: {
                          center: ["50%", "53%"],
                          radius: "61%",
                          splitNumber: 4,
                          axisName: { color: "#40516a" },
                          indicator: categories.map((k) => ({
                            name: labels[k] + " " + pct(data.scores[k]),
                            max: 100,
                          })),
                        },
                        series: [
                          {
                            type: "radar",
                            data: [{ value: categories.map((k) => data.scores[k] ?? 0) }],
                            areaStyle: { opacity: 0.2 },
                          },
                        ],
                      }}
                    />
                  </section>
                </div>
                {inventory}
                {!!data.tasks.filter((task) => task.ref.startsWith("finding/") && task.status !== "absent").length && (
                  <section className="card">
                    <h2>{t("Tekrarlayan bulgular", "Repeated findings")}</h2>
                    <div className="scroll">
                      <table>
                        <thead>
                          <tr>
                            {[t("Bulgu", "Finding"), t("Cihaz", "Devices"), t("Açık", "Open")].map((heading) => (
                              <th key={heading}>{heading}</th>
                            ))}
                          </tr>
                        </thead>
                        <tbody>
                          {Object.entries(
                            data.tasks
                              .filter((task) => task.ref.startsWith("finding/") && task.status !== "absent")
                              .reduce((groups: Record<string, { devices: Set<number>; open: number }>, task) => {
                                const key = task.ref;
                                groups[key] ||= { devices: new Set(), open: 0 };
                                groups[key].devices.add(task.device);
                                if (task.status === "open" || task.status === "progress") groups[key].open += 1;
                                return groups;
                              }, {}),
                          )
                            .filter(([, item]) => item.devices.size > 1)
                            .slice(0, 12)
                            .map(([ref, item]) => (
                              <tr key={ref}>
                                <td>{ref.replace("finding/", "")}</td>
                                <td>{item.devices.size}</td>
                                <td>{item.open}</td>
                              </tr>
                            ))}
                        </tbody>
                      </table>
                    </div>
                  </section>
                )}
              </>
            )}
            {page === "devices" && (
              <>
                <p>
                  {t(
                    "Turuncu tarihler 30 gün içinde dolacak kayıtları, kırmızı tarihler süresi geçenleri gösterir.",
                    "Orange dates expire within 30 days. Red dates have expired.",
                  )}
                </p>
                {inventory}
              </>
            )}
            {page === "analyses" && !route.id && (
              <AnalysesPage
                key={device}
                device={device}
                deviceName={device ? devices[0]?.name : ""}
                t={t}
                labels={labels}
                readonly={!!readonly}
                admin={!!admin}
                errors={errors}
                onError={msg}
                onSaved={() => refresh("")}
              />
            )}
            {page === "analyses" && route.id && (
              <AnalysisDetail
                key={route.id}
                id={Number(route.id)}
                t={t}
                labels={labels}
                readonly={!!readonly}
                errors={errors}
                onError={msg}
                onSaved={() => refresh()}
              />
            )}
            {page === "accounts" && admin && (
              <section className="card">
                <div className="row">
                  <h2>{t("Kullanıcılar", "Accounts")}</h2>
                  <button onClick={() => modal("account", -1)}>
                    <Plus />
                    {t("Kullanıcı ekle", "Add account")}
                  </button>
                </div>
                {data.accounts.map((u: User, i) => (
                  <div className="row line" key={u.name}>
                    <b>{u.name}</b>
                    {labels[u.role]}
                    {u.enabled ? "" : t(" · Devre dışı", " · Disabled")}
                    <button className="plain" onClick={() => modal("account", i)}>
                      <Pencil />
                    </button>
                  </div>
                ))}
              </section>
            )}
            {page === "audit" && admin && (
              <section className="card scroll">
                <h2>{t("Son 250 işlem", "Latest 250 events")}</h2>
                <table>
                  <thead>
                    <tr>
                      <th>UTC</th>
                      <th>{username}</th>
                      <th>{t("Olay", "Event")}</th>
                      <th>{t("Hedef", "Target")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.audit.map((a, i) => (
                      <tr key={i}>
                        <td>{stamp(a.occurred)}</td>
                        <td>{a.actor}</td>
                        <td>{a.event}</td>
                        <td>{a.target}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </section>
            )}
            {page === "branding" && admin && (
              <form className="card" onSubmit={(e) => submit(e, "theme")}>
                <h2>{t("Kurumsal görünüm", "Organization branding")}</h2>
                <p>
                  {t("Maskelenmiş raporlarda varsayılan marka kullanılır.", "Masked reports use the default brand.")}
                </p>
                <label>
                  {t("Kurum adı", "Organization")}
                  <input name="title" defaultValue={data.theme.title} maxLength={50} required />
                </label>
                <label>
                  {t("Vurgu rengi", "Accent")}
                  <input name="color" type="color" defaultValue={data.theme.color} />
                </label>
                <label>
                  Logo (PNG / JPEG)
                  <input name="logo" type="file" accept="image/png,image/jpeg" />
                </label>
                <label className="check">
                  <input name="reset" type="checkbox" />
                  {t("Varsayılan logoyu kullan", "Use default logo")}
                </label>
                {errorsAndSave}
              </form>
            )}
            {page === "data" && admin && (
              <section className="card">
                <h2>{t("Tüm verileri sıfırla", "Reset all data")}</h2>
                <p>
                  {t(
                    "Cihazlar, analizler, rapor dosyaları, görevler, geçmiş, zamanlamalar, şifreli yedekler ve diğer kullanıcılar silinir; görünüm varsayılana döner. Oturum açtığınız yönetici hesabı korunur. Bu işlem geri alınamaz.",
                    "Devices, analyses, report files, tasks, history, schedules, encrypted backups and other accounts are removed; branding returns to defaults. Your signed-in administrator account is kept. This cannot be undone.",
                  )}
                </p>
                <button className="plain" onClick={() => { setResetText(""); setResetOpen(true); }}>
                  <Database />
                  {t("Tüm verileri sıfırla", "Reset all data")}
                </button>
              </section>
            )}
          </>
        )}
      </main>
      {dialog && (
        <dialog ref={dialogRef} className={dialog === "upload" ? "upload" : ""} onCancel={() => edit("")}>
          <form onSubmit={(e) => submit(e, dialog)}>
            <div className="row">
              <h2>{{ upload, asset: item?.name, account: t("Kullanıcılar", "Accounts") }[dialog]}</h2>
              <button type="button" className="plain" onClick={() => edit("")}>
                <X />
              </button>
            </div>
            {dialog === "upload" && (
              <>
                <p>
                  {t(
                    "Aynı cihaz adını tekrar kullanırsanız geçmişe yeni bir kayıt eklenir.",
                    "Reuse the same device name to add another observation.",
                  )}
                </p>
                <div className="form-block">
                  <h3>{t("Yedek", "Backup")}</h3>
                  <label>
                    {deviceLabel}
                    <input name="name" list="device-names" maxLength={80} required />
                    <datalist id="device-names">
                      {data.picker.map((d) => (
                        <option key={d.id} value={d.name} />
                      ))}
                    </datalist>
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
                  <label className="wide">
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
            {dialog === "asset" && item && (
              <>
                {["asset", "license_until", "support_until"].map((field, i) => (
                  <label key={field}>
                    {assets[i]}
                    <input
                      name={field}
                      type={i === 0 ? "text" : "date"}
                      defaultValue={[item.asset, item.license_until, item.support_until][i] || ""}
                    />
                  </label>
                ))}
              </>
            )}
            {dialog === "account" && (
              <>
                <label>
                  {username}
                  <input required readOnly={!!user} name="name" defaultValue={user?.name} />
                </label>
                <label>
                  {password} (12+)
                  <input type="password" autoComplete="new-password" required={!user} name="password" minLength={12} />
                </label>
                <label>
                  {t("Rol", "Role")}
                  <select name="role" defaultValue={user?.role || "viewer"}>
                    {["admin", "auditor", "viewer"].map((k) => (
                      <option key={k} value={k}>
                        {labels[k]}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="check">
                  <input type="checkbox" name="enabled" defaultChecked={!user || user.enabled} />
                  {t("Etkin", "Enabled")}
                </label>
              </>
            )}
            {errorsAndSave}
          </form>
        </dialog>
      )}
      {resetOpen && (
        <dialog open className="reset-dialog">
          <form
            onSubmit={async (event) => {
              event.preventDefault();
              if (resetText !== "RESET_ALL_DATA") return;
              setResetBusy(true);
              try {
                await api("reset", "POST", { confirm: resetText });
                setResetOpen(false);
                setResetBusy(false);
                await refresh("");
                navigate("overview");
                msg(t("Tüm veriler sıfırlandı.", "All data was reset."));
              } catch (error) {
                setResetBusy(false);
                const detail = (error as Error).message;
                msg(
                  detail === "Not Found"
                    ? t(
                        "Sunucu eski sürümle çalışıyor. forticheck serve komutunu yeniden başlatın.",
                        "The server is running an older version. Restart the forticheck serve command.",
                      )
                    : errors[detail] || t("Sıfırlanamadı", "Reset failed"),
                );
              }
            }}
          >
            <h2>{t("Tüm verileri sıfırla", "Reset all data")}</h2>
            <p>
              {t(
                "Bu işlem geri alınamaz. Devam etmek için RESET_ALL_DATA yazın.",
                "This cannot be undone. Type RESET_ALL_DATA to continue.",
              )}
            </p>
            <label>
              {t("Onay", "Confirmation")}
              <input
                name="confirm"
                value={resetText}
                onChange={(e) => setResetText(e.target.value)}
                autoComplete="off"
                placeholder="RESET_ALL_DATA"
                required
              />
            </label>
            <div className="downloads">
              <button type="button" className="plain" disabled={resetBusy} onClick={() => setResetOpen(false)}>
                {t("Vazgeç", "Cancel")}
              </button>
              <button type="submit" disabled={resetBusy || resetText !== "RESET_ALL_DATA"}>
                {t("Sıfırla", "Reset")}
              </button>
            </div>
          </form>
        </dialog>
      )}
    </div>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
