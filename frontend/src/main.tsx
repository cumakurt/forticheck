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
  KeyRound,
  LayoutDashboard,
  ListChecks,
  LogOut,
  Menu,
  Pencil,
  Plus,
  Server,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Timer,
  UsersRound,
  X,
} from "lucide-react";

import { AuditPage } from "./audit";
import { ReportsPage } from "./reports";
import { SchedulesPage } from "./schedules";
import {
  Chart,
  ConfirmDialog,
  Dashboard,
  Lang,
  User,
  api,
  downloadUrl,
  go,
  pct,
  stamp,
  type Archive,
} from "./shared";
import { CardHeading, Mark, type MarkName } from "./marks";
import { TasksPage } from "./tasks";
import "./style.css";

const AnalysisDetail = React.lazy(() => import("./analysis").then((m) => ({ default: m.AnalysisDetail })));
const AnalysesPage = React.lazy(() => import("./archive").then((m) => ({ default: m.AnalysesPage })));

type Route = { page: string; id: string; sub: string; params: Record<string, string> };

function readRoute(): Route {
  const raw = location.hash.replace(/^#\/?/, "") || "overview";
  const [path, query = ""] = raw.split("?");
  const [page, id = "", sub = ""] = path.split("/");
  const params: Record<string, string> = {};
  for (const [key, value] of new URLSearchParams(query)) params[key] = value;
  return { page: page || "overview", id, sub, params };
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
  const [loginNeedsCode, setLoginNeedsCode] = useState(false);
  const [totpSetup, setTotpSetup] = useState<{ secret: string; uri: string } | null>(null);
  const [pendingDevice, setPendingDevice] = useState<{ id: number; name: string } | null>(null);
  const [pendingRestore, setPendingRestore] = useState<FormData | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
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
      const pages = [
        "overview",
        "devices",
        "analyses",
        "tasks",
        "reports",
        "accounts",
        "audit",
        "schedules",
        "branding",
        "data",
      ];
      if (!pages.includes(next.page)) {
        go("overview");
        return;
      }
      if (next.page === "analyses" && next.id && !/^\d+$/.test(next.id)) {
        go("analyses");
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
      const d: Dashboard = await api(
        "dashboard?compact=true&view=" + readRoute().page + (id ? "&device=" + id : ""),
      );
      if (request !== refreshId.current) return;
      setData(d);
      select(id);
    } catch (e) {
      if (request !== refreshId.current) return;
      const message = (e as Error).message;
      if (message === "missing_device" && id) {
        await refresh("");
        return;
      }
      setData(null);
      if (message !== "login") msg(t("Sunucuya ulaşılamadı", "Server unavailable"));
    } finally {
      load(false);
    }
  }
  useEffect(() => {
    refresh("");
  }, []);
  useEffect(() => {
    if (route.page === "devices" && device) refresh("");
    if (data && ["accounts", "schedules"].includes(route.page)) refresh();
  }, [route.page]);
  useEffect(() => {
    if (!data) return;
    if (
      data.user.role !== "admin" &&
      ["accounts", "audit", "schedules", "branding", "data"].includes(route.page)
    ) {
      go("overview");
    }
  }, [route, data?.user.role]);

  function navigate(page: string, id = "") {
    go(id ? page + "/" + id : page);
    show(false);
    msg("");
    window.scrollTo(0, 0);
  }
  async function openLatest(deviceId: string, section: string, params: Record<string, string> = {}) {
    try {
      if (!deviceId && data && data.devices.length > 1) {
        go("devices?metric=" + section);
        return;
      }
      const latestMeasurement = data?.devices.find((d) => !deviceId || String(d.id) === deviceId)?.latest;
      const source =
        section === "management" ? latestMeasurement?.report_id : latestMeasurement?.security_report_id;
      if (source === -1) {
        msg(t("Ölçümün kaynak analizi silindi.", "The source analysis for this measurement was deleted."));
        return;
      }
      if (source) {
        const search = new URLSearchParams(params).toString();
        const target =
          section === "management" && source !== latestMeasurement?.security_report_id ? "overview" : section;
        go("analyses/" + source + "/" + target + (search ? "?" + search : ""));
        return;
      }
      const query = new URLSearchParams({ kind: "analyze", page: "1", q: "" });
      if (deviceId) query.set("device", deviceId);
      const result = await api<Archive>("analyses?" + query.toString());
      const latest = result.rows?.[0];
      if (!latest) {
        msg(t("Bu cihaz için henüz analiz kaydı yok.", "No analysis record exists for this device yet."));
        navigate("analyses");
        return;
      }
      const space = new URLSearchParams(params);
      const suffix = space.toString() ? "?" + space.toString() : "";
      go(`analyses/${latest.id}/${section}${suffix}`);
      show(false);
      msg("");
      window.scrollTo(0, 0);
    } catch (error) {
      msg(errors[(error as Error).message] || t("Analiz açılamadı.", "Could not open the analysis."));
    }
  }
  function modal(which: string, id = 0) {
    msg("");
    choose(id);
    if (which === "totp") setTotpSetup(null);
    edit(which);
  }

  const navMarks: Record<string, MarkName> = {
    overview: "overview",
    devices: "devices",
    analyses: "analyses",
    tasks: "tasks",
    reports: "reports",
    accounts: "accounts",
    audit: "audit",
    schedules: "schedules",
    branding: "branding",
    data: "data",
  };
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
    segmentation_gap: t("Segmentasyon açığı", "Segmentation gap"),
    wide_service: t("Geniş servis", "Wide service"),
    stale_rule: t("Eski kural", "Stale rule"),
    conflicting_rules: t("Çakışan kurallar", "Conflicting rules"),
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
    current: t("Geçerli", "Current"),
    "not yet valid": t("Henüz geçerli değil", "Not yet valid"),
    "deadline-expired": t("Bitiş tarihi geçti", "Deadline expired"),
    "deadline-expiring": t("Bitiş tarihi yaklaşıyor", "Deadline expiring"),
    "deadline-invalid": t("Bitiş tarihi geçersiz", "Invalid deadline"),
    "sdwan-unassigned": t("SD-WAN sağlık kontrolü atanmamış", "SD-WAN health check unassigned"),
    firmware_vulnerability: t("Yazılım zafiyeti", "Firmware vulnerability"),
  };
  const errors: Record<string, string> = {
    missing_evidence: t(
      "Ek kanıtlar eksik. İlk yüklemedeki dosyalarla yeni analiz başlatın.",
      "Missing evidence. Start a new analysis with the original files.",
    ),
    login: loginNeedsCode
      ? t("Parolanızı ve doğrulama kodunuzu kontrol edin.", "Check your password and verification code.")
      : t("Kullanıcı adınızı ve parolanızı kontrol edin.", "Check your username and password."),
    wait: t("Beş dakika sonra tekrar deneyin.", "Try again in five minutes."),
    incomplete: t(
      "Yedek veya YAML okunamadı. Politika tablosunu ve alanları kontrol edin.",
      "Check backup structure, policy table and YAML fields.",
    ),
    last_admin: t("Son yönetici devre dışı bırakılamaz.", "Cannot disable the last admin."),
    conflict: t("Görev değişmiş. Sayfayı yenileyin.", "Task has changed. Refresh the page."),
    size: t("Dosya çok büyük.", "File too large."),
    password_required: t("Yeni hesap için parola girin.", "A new account needs a password."),
    checksum: t(
      "SHA-256 özeti eşleşmedi veya geçersiz.",
      "The SHA-256 checksum is invalid or does not match.",
    ),
    invalid: t("Gönderilen alanlar geçersiz.", "The submitted fields are invalid."),
    confirm: t("Onay metni eşleşmiyor.", "Confirmation text does not match."),
    role: t("Bu işlem için yetkiniz yok.", "You do not have permission for this action."),
    missing: t("Kayıt bulunamadı.", "The record was not found."),
    missing_device: t("Cihaz bulunamadı.", "The device was not found."),
    password_current: t("Mevcut parola doğru değil.", "The current password is incorrect."),
    pdf: t("PDF için Chromium veya Google Chrome gerekli.", "PDF export needs Chromium or Google Chrome."),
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
    <button type="button" className="plain" onClick={() => setLang(lang === "tr" ? "en" : "tr")}>
      <Globe2 />
      {lang.toUpperCase()}
    </button>
  );
  const brand = (
    <div className="brand">
      <img alt="" src={data?.theme.logo ? "data:image/png;base64," + data.theme.logo : "/logo.svg"} />
      {data?.theme.title || "FortiCheck"}
    </div>
  );

  function resetLoginChallenge() {
    setLoginNeedsCode(false);
    msg("");
  }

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
        setLoginNeedsCode(false);
        scope = "";
        navigate("overview");
      }
      if (action === "upload") {
        const r = await api<{ id: number }>("import", "POST", fd);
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
      if (action === "password") await api("password", "POST", { current: v.current, new: v.next });
      if (action === "totp") {
        if (data?.user.totp) {
          await api("account/totp/disable", "POST", {
            password: v.password,
            code: v.code || null,
          });
        } else {
          if (!totpSetup) throw Error("invalid");
          await api("account/totp", "PUT", { secret: totpSetup.secret, code: v.code });
        }
      }
      if (action === "theme") await api("theme", "POST", fd);
      edit("");
      await refresh(scope);
      if (action !== "login") msg(t("Kaydedildi", "Saved"));
    } catch (e) {
      const detail = (e as Error).message;
      if (action === "login" && detail === "totp_required") {
        setLoginNeedsCode(true);
        return;
      }
      msg(errors[detail] || t("İşlem tamamlanamadı. Alanları kontrol edin.", "Check the form and try again."));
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
              <input required autoComplete="username" name="name" readOnly={busy} onChange={resetLoginChallenge} />
            </label>
            <label>
              {password}
              <input
                required
                type="password"
                autoComplete="current-password"
                name="password"
                readOnly={busy}
                onChange={resetLoginChallenge}
              />
            </label>
            {loginNeedsCode && (
              <label>
                {t("Doğrulama kodu (6 hane)", "Verification code (6 digits)")}
                <input
                  autoFocus
                  required
                  name="code"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  pattern="[0-9]{6}"
                  maxLength={6}
                />
              </label>
            )}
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
    ["tasks", t("Görevler", "Tasks"), ListChecks],
    ["reports", t("Raporlar", "Reports"), FileUp],
    ["accounts", t("Kullanıcılar", "Accounts"), UsersRound, true],
    ["audit", t("Denetim kaydı", "Audit log"), History, true],
    ["schedules", t("Zamanlamalar", "Schedules"), Timer, true],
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
      <span
        className={"tag " + (days < 0 ? "red" : days <= 30 ? "orange" : "green")}
        title={days <= 30 ? risk : ""}
      >
        {d}
      </span>
    ) : (
      "—"
    );
  };
  const inventory = (
    <div className="card wide">
      <div className="row">
        <CardHeading mark="devices">{t("Cihaz karşılaştırması", "Device comparison")}</CardHeading>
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
              <th>CIS</th>
              <th>CVE</th>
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
                      if (route.params.metric) {
                        void openLatest(String(d.id), route.params.metric);
                        return;
                      }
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
                <td>{pct(d.latest.cis)}</td>
                <td>{d.latest.vulnerabilities ?? "—"}</td>
                {page === "devices" && (
                  <>
                    <td>{d.asset || "—"}</td>
                    <td>{dateTag(d.license_until)}</td>
                    <td>{dateTag(d.support_until)}</td>
                  </>
                )}
                <td>
                  {stamp(d.latest.observed)}
                  {d.latest.security_observed && d.latest.security_observed !== d.latest.observed && (
                    <small className="source-note">
                      {t("Analiz", "Analysis")} · {stamp(d.latest.security_observed)} UTC
                    </small>
                  )}
                  {d.latest.security_vdom && (
                    <small className="source-note">
                      VDOM · {d.latest.security_vdom}
                      {d.latest.only_target && t(" · Yalnızca hedef", " · Only target")}
                    </small>
                  )}
                  {(!!d.latest.report_deleted || d.latest.security_report_id === -1) && (
                    <small className="source-note">{t("Kaynak silindi", "Source deleted")}</small>
                  )}
                </td>
                {!readonly && (
                  <td>
                    <div className="downloads">
                      <button className="plain" aria-label={save} onClick={() => modal("asset", d.id)}>
                        <Pencil />
                      </button>
                      {page === "devices" && (
                        <button
                          type="button"
                          className="plain"
                          onClick={() => setPendingDevice({ id: d.id, name: d.name })}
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
  const auditScores: [string, number | null | undefined, string][] = [
    [t("Sıkılaştırma", "Hardening"), data.security?.hardening, "hardening"],
    [t("Kapsam", "Coverage"), data.security?.coverage, "coverage"],
    [t("Ağ bütünlüğü", "Network integrity"), data.security?.network, "network"],
    [t("NAT & VIP", "NAT & VIP"), data.security?.nat, "nat"],
    [t("Gizli bilgiler", "Secrets"), data.security?.secrets, "secrets"],
  ];
  const expiryAlerts = devices.flatMap((item) =>
    [
      [t("Lisans", "License"), item.license_until],
      [t("Destek", "Support"), item.support_until],
    ]
      .filter(([, value]) => !!value)
      .map(([kind, value]) => {
        const days = Math.round((Date.parse(String(value)) - Date.parse(data.date)) / 86400000);
        return { device: item.name, kind, date: String(value), days };
      })
      .filter((row) => row.days <= 30),
  );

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
                {navMarks[id] ? <Mark name={navMarks[id]} size={21} /> : <Icon />}
                {label}
              </button>
            </React.Fragment>
          );
        })}
        <div className="profile">
          <div>
            {data.user.name}
            <small>{labels[data.user.role]}</small>
            {data.version && <small>v{data.version}</small>}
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
            <button
              className="plain mobile"
              aria-label={t("Menü", "Menu")}
              aria-expanded={drawer}
              onClick={() => show(!drawer)}
            >
              <Menu />
            </button>
            <h1>{title}</h1>
          </div>
          <div className="left">
            <button
              className="plain"
              title={t("Parolayı değiştir", "Change password")}
              onClick={() => modal("password")}
            >
              <KeyRound />
            </button>
            <button
              className="plain"
              title={t("İki adımlı doğrulama", "Two-factor authentication")}
              onClick={() => modal("totp")}
            >
              <ShieldCheck />
            </button>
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
                  {(
                    [
                      [Server, t("Cihazlar", "Devices"), devices.length, () => go("devices"), "devices"],
                      ...(data.security?.risk != null
                        ? [
                            [
                              ShieldCheck,
                              device || devices.length === 1
                                ? t("Risk puanı", "Risk score")
                                : t("Ort. risk", "Avg. risk"),
                              data.security.risk,
                              () => void openLatest(device, "overview"),
                              "risk",
                            ],
                            [
                              Activity,
                              device || devices.length === 1 ? "CIS" : t("Ort. CIS", "Avg. CIS"),
                              data.security.cis ?? "—",
                              () => void openLatest(device, "cis"),
                              "cis",
                            ],
                            [
                              FileSearch,
                              t("Bulgu", "Findings"),
                              data.security.findings ?? "—",
                              () => void openLatest(device, "findings"),
                              "findings",
                            ],
                            ...(data.security.vulnerabilities != null
                              ? [
                                  [
                                    ShieldAlert,
                                    t("CVE eşleşmesi", "CVE matches"),
                                    data.security.vulnerabilities,
                                    () => void openLatest(device, "vulnerabilities"),
                                    "cve",
                                  ],
                                ]
                              : []),
                          ]
                        : []),
                    ] as [typeof Server, string, number | string, () => void, MarkName][]
                  ).map(([Icon, label, value, action, mark], index) => {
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
                      <button className={"card stat" + tone} key={label} onClick={action}>
                        <span className="stat-icon">
                          <Mark name={mark} size={28} />
                        </span>
                        <div>
                          {label}
                          <strong>
                            {typeof value === "number"
                              ? value.toLocaleString(lang, { maximumFractionDigits: 1 })
                              : value}
                            {mark === "cis" && typeof value === "number" ? "%" : ""}
                          </strong>
                          {mark === "cve" && data.security.unique_cves != null && (
                            <small>
                              {data.security.unique_cves} {t("benzersiz", "unique")}
                            </small>
                          )}
                        </div>
                      </button>
                    );
                  })}
                </div>
                {!!expiryAlerts.length && (
                  <section className="card">
                    <CardHeading mark="expiry">{t("Yaklaşan bitişler", "Upcoming expirations")}</CardHeading>
                    <p>
                      {t(
                        "30 gün içinde dolacak veya süresi geçmiş lisans ve destek kayıtları.",
                        "License and support records expiring within 30 days or already expired.",
                      )}
                    </p>
                    <div className="scroll">
                      <table>
                        <thead>
                          <tr>
                            {[deviceLabel, t("Tür", "Kind"), t("Tarih", "Date"), t("Gün", "Days")].map(
                              (heading) => (
                                <th key={heading}>{heading}</th>
                              ),
                            )}
                          </tr>
                        </thead>
                        <tbody>
                          {expiryAlerts.map((row) => (
                            <tr key={row.device + row.kind}>
                              <td>{row.device}</td>
                              <td>{row.kind}</td>
                              <td>{row.date}</td>
                              <td>
                                <span className={"tag " + (row.days < 0 ? "red" : "orange")}>
                                  {row.days < 0
                                    ? t(`${Math.abs(row.days)} gün geçti`, `${Math.abs(row.days)} days ago`)
                                    : t(`${row.days} gün`, `${row.days} days`)}
                                </span>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </section>
                )}
                {auditScores.some(([, value]) => value != null) && (
                  <section className="card">
                    <CardHeading mark="risk">{t("Denetim skorları", "Audit scores")}</CardHeading>
                    <p>
                      {t("Son değerlendirmelerin cihaz ortalaması", "Fleet mean of the latest assessments")}
                    </p>
                    <Chart
                      options={{
                        grid: { top: 12, left: 110, right: 56, bottom: 24 },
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
                              value: value ?? null,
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
                            label: {
                              show: true,
                              position: "right",
                              formatter: ({ value }: { value: number }) =>
                                value.toLocaleString(lang, { maximumFractionDigits: 1 }) + "%",
                            },
                          },
                        ],
                      }}
                      onPick={(params) => {
                        const row = auditScores.find(([label]) => label === params.name);
                        if (row) void openLatest(device, row[2]);
                      }}
                    />
                  </section>
                )}
                <div className="grid">
                  <section className="card">
                    <CardHeading mark="trend">{t("Yönetişim eğilimi", "Governance trend")}</CardHeading>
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
                      onPick={() => void openLatest(device, "management")}
                    />
                  </section>
                  <section className="card">
                    <CardHeading mark="coverage">{t("Kanıt kapsamı", "Evidence coverage")}</CardHeading>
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
                            data: [{ value: categories.map((k) => data.scores[k] ?? null) }],
                            areaStyle: { opacity: 0.2 },
                          },
                        ],
                      }}
                      onPick={(params) => {
                        if (params.name) void openLatest(device, "management");
                      }}
                    />
                  </section>
                </div>
                {inventory}
                {!!data.repeated.length && (
                  <section className="card">
                    <CardHeading mark="repeat">{t("Tekrarlayan bulgular", "Repeated findings")}</CardHeading>
                    <div className="scroll">
                      <table>
                        <thead>
                          <tr>
                            {[t("Bulgu", "Finding"), t("Cihaz", "Devices"), t("Açık", "Open")].map(
                              (heading) => (
                                <th key={heading}>{heading}</th>
                              ),
                            )}
                          </tr>
                        </thead>
                        <tbody>
                          {data.repeated.map((item) => {
                            const ref = item.ref;
                            const findingId = decodeURIComponent(ref.split("/").pop() || ref);
                            return (
                              <tr key={ref}>
                                <td>
                                  <button
                                    type="button"
                                    className="link"
                                    onClick={() =>
                                      void openLatest(String(item.firstDevice), "findings", {
                                        finding: findingId,
                                      })
                                    }
                                  >
                                    {ref.replace("finding/", "")}
                                  </button>
                                </td>
                                <td>{item.devices}</td>
                                <td>{item.open}</td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </section>
                )}
              </>
            )}
            {page === "devices" && (
              <>
                {route.params.metric && (
                  <p className="scope-banner">
                    {t("Ayrıntıları görmek için bir cihaz seçin.", "Select a device to inspect this metric.")}
                  </p>
                )}
                <p>
                  {t(
                    "Turuncu tarihler 30 gün içinde dolacak kayıtları, kırmızı tarihler süresi geçenleri gösterir.",
                    "Orange dates expire within 30 days. Red dates have expired.",
                  )}
                </p>
                {inventory}
              </>
            )}
            <React.Suspense fallback={<p role="status">{t("Yükleniyor…", "Loading…")}</p>}>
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
                  initialSection={route.sub || "overview"}
                  initialParams={route.params}
                  t={t}
                  labels={labels}
                  readonly={!!readonly}
                  errors={errors}
                  onError={msg}
                  onSaved={() => refresh()}
                />
              )}
            </React.Suspense>
            {page === "tasks" && (
              <TasksPage
                key={device}
                counts={{ ...data.counts, late: devices.reduce((sum, d) => sum + d.late, 0) }}
                device={device}
                devices={data.picker}
                t={t}
                labels={labels}
                errors={errors}
                readonly={!!readonly}
                onError={msg}
                onSaved={() => refresh()}
              />
            )}
            {page === "reports" && (
              <ReportsPage
                device={device}
                initialLang={lang}
                data={data}
                t={t}
                errors={errors}
                onError={msg}
                readonly={!!readonly}
              />
            )}
            {page === "schedules" && admin && data.schedules && (
              <SchedulesPage data={data} t={t} errors={errors} onError={msg} onSaved={() => refresh("")} />
            )}
            {page === "accounts" && admin && (
              <section className="card">
                <div className="row">
                  <CardHeading mark="accounts">{t("Kullanıcılar", "Accounts")}</CardHeading>
                  <button onClick={() => modal("account", -1)}>
                    <Plus />
                    {t("Kullanıcı ekle", "Add account")}
                  </button>
                </div>
                {(data.accounts || []).map((u: User, i) => {
                  const sessions = (data.sessions || []).filter((item) => item.account === u.name);
                  const otherSessions = sessions.filter((item) => !item.current).length;
                  return (
                    <div className="row line" key={u.name}>
                      <b>{u.name}</b>
                      {labels[u.role]}
                      {u.enabled ? "" : t(" · Devre dışı", " · Disabled")}
                      <small>
                        {t("Aktif oturum:", "Active sessions:")} {sessions.length}
                      </small>
                      {!!otherSessions && (
                        <button
                          type="button"
                          className="plain"
                          onClick={async () => {
                            try {
                              const result = await api<{ revoked: number }>(
                                "accounts/" + encodeURIComponent(u.name) + "/sessions",
                                "DELETE",
                              );
                              await refresh();
                              msg(
                                t(
                                  `${result.revoked} oturum kapatıldı.`,
                                  `${result.revoked} session(s) revoked.`,
                                ),
                              );
                            } catch (error) {
                              msg(
                                errors[(error as Error).message] ||
                                  t("İşlem tamamlanamadı.", "The action failed."),
                              );
                            }
                          }}
                        >
                          {t("Oturumları kapat", "Revoke sessions")}
                        </button>
                      )}
                      <button className="plain" onClick={() => modal("account", i)}>
                        <Pencil />
                      </button>
                    </div>
                  );
                })}
              </section>
            )}
            {page === "audit" && admin && <AuditPage t={t} errors={errors} onError={msg} />}
            {page === "branding" && admin && (
              <form className="card" onSubmit={(e) => submit(e, "theme")}>
                <CardHeading mark="branding">{t("Kurumsal görünüm", "Organization branding")}</CardHeading>
                <p>
                  {t(
                    "Maskelenmiş raporlarda varsayılan marka kullanılır.",
                    "Masked reports use the default brand.",
                  )}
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
              <>
                <section className="card">
                  <CardHeading mark="data">{t("Veritabanı yedeği", "Database backup")}</CardHeading>
                  <p>
                    {t(
                      "Tutarlı bir SQLite kopyası indirin veya daha önce aldığınız yedeği geri yükleyin. Geri yükleme mevcut cihaz, analiz, kullanıcı ve ayarların yerine geçer.",
                      "Download a consistent SQLite copy or restore a previous snapshot. Restoring replaces current devices, analyses, accounts and settings.",
                    )}
                  </p>
                  <div className="downloads">
                    <button
                      type="button"
                      className="plain"
                      onClick={() =>
                        downloadUrl("backup", `FortiCheck-portal-${data.date}.sqlite`).catch((error) =>
                          msg(errors[(error as Error).message] || t("İndirilemedi", "Download failed")),
                        )
                      }
                    >
                      {t("Yedeği indir", "Download backup")}
                    </button>
                  </div>
                  <form
                    className="toolbar"
                    onSubmit={(event) => {
                      event.preventDefault();
                      const fd = new FormData(event.currentTarget);
                      if (!(fd.get("file") as File)?.size) {
                        msg(t("Dosya seçin.", "Choose a file."));
                        return;
                      }
                      setPendingRestore(fd);
                    }}
                  >
                    <input type="file" name="file" accept=".sqlite,.db,application/octet-stream" />
                    <button type="submit" disabled={busy}>
                      {t("Yedeği geri yükle", "Restore backup")}
                    </button>
                  </form>
                </section>
                <section className="card">
                  <CardHeading mark="data">{t("Tüm verileri sıfırla", "Reset all data")}</CardHeading>
                  <p>
                    {t(
                      "Cihazlar, analizler, rapor dosyaları, görevler, geçmiş, zamanlamalar, şifreli yedekler ve diğer kullanıcılar silinir; görünüm varsayılana döner. Oturum açtığınız yönetici hesabı korunur. Bu işlem geri alınamaz.",
                      "Devices, analyses, report files, tasks, history, schedules, encrypted backups and other accounts are removed; branding returns to defaults. Your signed-in administrator account is kept. This cannot be undone.",
                    )}
                  </p>
                  <button
                    className="plain"
                    onClick={() => {
                      setResetText("");
                      setResetOpen(true);
                    }}
                  >
                    <Database />
                    {t("Tüm verileri sıfırla", "Reset all data")}
                  </button>
                </section>
              </>
            )}
          </>
        )}
      </main>
      {dialog && (
        <dialog ref={dialogRef} className={dialog === "upload" ? "upload" : ""} onCancel={() => edit("")}>
          <form onSubmit={(e) => submit(e, dialog)}>
            <div className="row">
              <h2>
                {
                  {
                    upload,
                    asset: item?.name,
                    account: t("Kullanıcılar", "Accounts"),
                    password: t("Parolayı değiştir", "Change password"),
                    totp: t("İki adımlı doğrulama", "Two-factor authentication"),
                  }[dialog]
                }
              </h2>
              <button type="button" className="plain" onClick={() => edit("")}>
                <X />
              </button>
            </div>
            {dialog === "upload" && (
              <>
                <p>
                  {t(
                    "Aynı cihaz adıyla yapılan yüklemeler geçmişe eklenir. Saklamayı seçerseniz ek kanıt dosyaları da şifreli saklanır.",
                    "Reuse the device name to add an observation. Retention includes encrypted copies of supporting files.",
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
                    {t(
                      "Yedeği ve ek dosyaları şifreli sakla",
                      "Encrypt and retain the backup and attachments",
                    )}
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
                    <textarea
                      name="targets_text"
                      rows={3}
                      placeholder="10.1.1.10&#10;10.20.1.0/24"
                    />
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
                  <input
                    type="password"
                    autoComplete="new-password"
                    required={!user}
                    name="password"
                    minLength={12}
                  />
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
            {dialog === "password" && (
              <>
                <label>
                  {t("Mevcut parola", "Current password")}
                  <input
                    type="password"
                    autoComplete="current-password"
                    required
                    name="current"
                    maxLength={256}
                  />
                </label>
                <label>
                  {t("Yeni parola", "New password")} (12+)
                  <input
                    type="password"
                    autoComplete="new-password"
                    required
                    name="next"
                    minLength={12}
                    maxLength={256}
                  />
                </label>
              </>
            )}
            {dialog === "totp" &&
              (data.user.totp ? (
                <>
                  <p>
                    {t(
                      "İki adımlı doğrulama açık. Kapatmak için parolanızı ve güncel doğrulama kodunu girin.",
                      "Two-factor authentication is enabled. Enter your password and current code to disable it.",
                    )}
                  </p>
                  <label>
                    {password}
                    <input type="password" autoComplete="current-password" required name="password" />
                  </label>
                  <label>
                    {t("Doğrulama kodu", "Verification code")}
                    <input required name="code" inputMode="numeric" pattern="[0-9]{6}" maxLength={6} />
                  </label>
                </>
              ) : !totpSetup ? (
                <>
                  <p>
                    {t(
                      "İki adımlı doğrulama kapalı. Etkinleştirmek için kurulumu başlatın ve doğrulama uygulamanızdaki kodu girin.",
                      "Two-factor authentication is off. To enable it, start setup and enter the code from your authenticator app.",
                    )}
                  </p>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true);
                      msg("");
                      try {
                        setTotpSetup(await api("account/totp/setup", "POST", {}));
                      } catch (error) {
                        msg(
                          errors[(error as Error).message] ||
                            t("Kurulum başlatılamadı", "Could not start setup"),
                        );
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    {t("Kurulumu başlat", "Start setup")}
                  </button>
                </>
              ) : (
                <>
                  <p>
                    {t(
                      "Gizli anahtarı veya bağlantı adresini authenticator uygulamanıza ekleyin, sonra 6 haneli kodu girin.",
                      "Add the secret or URI to your authenticator application, then enter the 6-digit code.",
                    )}
                  </p>
                  <label>
                    {t("Gizli anahtar", "Secret")}
                    <input readOnly value={totpSetup.secret} />
                  </label>
                  <label>
                    URI
                    <input readOnly value={totpSetup.uri} />
                  </label>
                  <label>
                    {t("Doğrulama kodu", "Verification code")}
                    <input required name="code" inputMode="numeric" pattern="[0-9]{6}" maxLength={6} />
                  </label>
                  {warning}
                  <button type="submit" disabled={busy}>
                    {t("Etkinleştir", "Enable")}
                    <ChevronRight />
                  </button>
                </>
              ))}
            {dialog !== "totp" && errorsAndSave}
            {dialog === "totp" && data.user.totp && errorsAndSave}
          </form>
        </dialog>
      )}
      <ConfirmDialog
        open={pendingDevice !== null}
        title={t("Cihazı sil", "Delete device")}
        message={
          pendingDevice
            ? t(
                `${pendingDevice.name} cihazı, gözlemleri, görevleri, zamanlamaları ve tüm analizleri silinsin mi?`,
                `Delete ${pendingDevice.name}, its observations, tasks, schedules and all analyses?`,
              )
            : ""
        }
        confirmLabel={t("Sil", "Delete")}
        cancelLabel={t("Vazgeç", "Cancel")}
        busy={deleteBusy}
        onCancel={() => {
          if (!deleteBusy) setPendingDevice(null);
        }}
        onConfirm={async () => {
          if (!pendingDevice) return;
          setDeleteBusy(true);
          try {
            await api("devices/" + pendingDevice.id, "DELETE");
            const wasSelected = device === String(pendingDevice.id);
            setPendingDevice(null);
            await refresh(wasSelected ? "" : device);
            msg(t("Cihaz silindi.", "Device deleted."));
          } catch (error) {
            msg(errors[(error as Error).message] || t("Silinemedi", "Delete failed"));
          } finally {
            setDeleteBusy(false);
          }
        }}
      />
      <ConfirmDialog
        open={pendingRestore !== null}
        title={t("Yedeği geri yükle", "Restore backup")}
        message={t(
          "Mevcut portal verileri bu yedekle değiştirilsin mi? Mevcut veritabanının bir önceki kopyası sunucuda tutulur.",
          "Replace current portal data with this backup? One recovery copy will be retained on the server.",
        )}
        confirmLabel={t("Geri yükle", "Restore")}
        cancelLabel={t("Vazgeç", "Cancel")}
        busy={busy}
        onCancel={() => {
          if (!busy) setPendingRestore(null);
        }}
        onConfirm={async () => {
          if (!pendingRestore) return;
          setBusy(true);
          try {
            await api("restore", "POST", pendingRestore);
            setPendingRestore(null);
            await refresh("");
            msg(
              t(
                "Yedek geri yüklendi. Oturumunuz kapandıysa yeniden giriş yapın.",
                "Backup restored. Sign in again if your session ended.",
              ),
            );
          } catch (error) {
            msg(errors[(error as Error).message] || t("Geri yüklenemedi", "Restore failed"));
          } finally {
            setBusy(false);
          }
        }}
      />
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
            <CardHeading mark="data">{t("Tüm verileri sıfırla", "Reset all data")}</CardHeading>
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
              <button
                type="button"
                className="plain"
                disabled={resetBusy}
                onClick={() => setResetOpen(false)}
              >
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
