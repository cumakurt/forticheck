import { useMemo, useState } from "react";
import { CardHeading } from "./marks";
import { Chart, Translate, text } from "./shared";

type Rule = {
  vdom: string;
  id: string;
  name: string;
  position: number;
  enabled: boolean;
  action: string;
  schedule: string;
  logging: string;
  selectors: Record<string, string[]>;
  negated: string[];
  wildcards: string[];
  qualifiers?: string[];
  checks: string[];
  related: {
    kind: string;
    policy: string;
    field: string;
    differences?: string[];
  }[];
};
export type Audit = { rules: Rule[]; counts: Record<string, number> };
export type HistoricalPolicy = Pick<Rule, "id" | "vdom" | "name" | "enabled">;
type Finding = {
  id: string;
  title: string;
  severity: string;
  remediation?: string;
  affected_policies?: string[];
};
type Risk = "critical" | "high" | "medium" | "low" | "info";
type Explain = {
  risk: Risk;
  reason: [string, string];
  consequence: [string, string];
  impact: [string, string];
  action: [string, string];
};

const RANK: Record<Risk, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
const TONE: Record<Risk, string> = {
  critical: "#e9485e",
  high: "#fa8737",
  medium: "#efbc31",
  low: "#4384ed",
  info: "#a7b7ce",
};

const CHECKS: Record<string, Explain> = {
  "action-conflict": {
    risk: "high",
    reason: [
      "Bu kural, aynı VDOM içinde daha yukarıdaki bir kuralla aynı seçicileri, zamanlamayı, olumsuzlamayı ve ek koşulları kullanıyor. Tek fark karar: biri accept, diğeri deny.",
      "This rule uses the same selectors, schedule, negation, and extra conditions as an earlier rule in the same VDOM. The only difference is the decision: one accepts and the other denies.",
    ],
    consequence: [
      "FortiGate ilk eşleşen kuralı uygular. Üstteki kural trafiği kestiği veya geçirdiği için alttaki kural canlı oturumlarda hiç çalışmaz. Operatörün beklediği karar, listede daha aşağıda kaldığı için uygulanmaz.",
      "FortiGate applies the first matching rule. The earlier rule already accepts or drops the traffic, so the later rule never runs for live sessions. The intended later decision stays unused because it sits lower in the list.",
    ],
    impact: [
      "Politika niyeti çelişir. Kabulden sonra yazılmış bir ret trafiği durdurmaz; retten sonra yazılmış bir kabul yolu açmaz. İnceleme, değişiklik ve olay müdahalesi yanlış kurala bakabilir.",
      "Policy intent conflicts. A deny written after an accept does not stop traffic; an accept written after a deny does not open the path. Review, change control, and incident response can follow the wrong rule.",
    ],
    action: [
      "Tek bir karar bırakın. Alttaki kuralın kazanması gerekiyorsa onu üste alın veya seçicileri ayırın ki iki kural aynı trafiği eşlemesin. Gerekçeyi kural adına veya değişiklik kaydına yazın.",
      "Keep one decision. If the later rule must win, move it above the earlier rule or split the selectors so the two rules no longer match the same traffic. Record the reason in the rule name or change log.",
    ],
  },
  duplicate: {
    risk: "medium",
    reason: [
      "Seçiciler, karar, zamanlama ve NAT, günlük, UTM gibi işlem ayarları daha yukarıdaki bir kuralla aynı. İkinci kayıt yeni bir eşleşme eklemiyor.",
      "Selectors, decision, schedule, and treatment fields such as NAT, logging, and UTM match an earlier rule. The second entry adds no new match.",
    ],
    consequence: [
      "Canlı trafik yalnızca üstteki kurala düşer. Alttaki kopya isabet sayacı üretmez ve davranışı değiştirmez. Kural listesi olduğundan kalabalık görünür.",
      "Live traffic hits only the earlier rule. The later copy produces no hits and does not change behavior. The rule base looks larger than the traffic logic actually is.",
    ],
    impact: [
      "İncelemede yanlış kural düzeltilebilir. Kopyadaki NAT, profil veya açıklama değişikliği sahaya yansımaz. Denetimde 'iki kez izin verilmiş' gibi yanıltıcı bir tablo oluşur.",
      "A review can edit the wrong rule. A NAT, profile, or comment change on the copy never reaches production. An audit can also misread the pair as two separate permits.",
    ],
    action: [
      "Alttaki tekrarı silin veya tek kuralda birleştirin. Tutulacak kaydı, yorumu ve değişiklik geçmişi en net olan kural olarak seçin.",
      "Remove the later duplicate or merge it into one rule. Keep the entry whose comment and change history are clearest.",
    ],
  },
  "settings-differ": {
    risk: "medium",
    reason: [
      "Eşleşme koşulları ve karar aynı; NAT, günlük, UTM durumu veya güvenlik profilleri farklı. İki kural aynı trafiği görür ama farklı işlem uygular.",
      "The match conditions and decision are the same, but NAT, logging, UTM status, or security profiles differ. Both rules see the same traffic and would treat it differently.",
    ],
    consequence: [
      "Yalnızca üstteki kuralın işlem ayarları uygulanır. Alttaki kuralda açılmış NAT, günlük veya IPS profili bu trafik için devreye girmez.",
      "Only the earlier rule's treatment is applied. NAT, logging, or an IPS profile enabled on the later rule never takes effect for that traffic.",
    ],
    impact: [
      "Beklenen adres çevirisi, kayıt veya tehdit incelemesi sessizce atlanır. Operatör alttaki kurala bakarak korumanın açık olduğunu sanabilir.",
      "Expected translation, logging, or threat inspection is skipped without an obvious error. An operator reading the later rule can believe protection is enabled.",
    ],
    action: [
      "İşlem ayarlarını tek kuralda eşitleyin. Farklı işlem gerçekten gerekiyorsa seçicileri ayırın ki her kural yalnızca kendi trafiğini görsün.",
      "Align the treatment on one rule. If different treatment is required, split the selectors so each rule sees only its own traffic.",
    ],
  },
  similar: {
    risk: "medium",
    reason: [
      "Beş seçiciden dördü, karar ve işlem ayarları daha yukarıdaki kuralla aynı. Yalnızca bir alan farklı: arayüz, kaynak, hedef veya servis.",
      "Four of the five selectors, plus the decision and treatment, match an earlier rule. Only one field differs: interface, source, destination, or service.",
    ],
    consequence: [
      "İki kural komşu trafiği kapsar. Hangisinin vuracağı sıraya ve farklı alanın genişliğine bağlıdır. Küçük bir nesne değişikliği eşleşmeyi diğer kurala kaydırabilir.",
      "The two rules cover neighboring traffic. Which one hits depends on order and on how wide the differing field is. A small object change can move the match to the other rule.",
    ],
    impact: [
      "Yanlış sıra, dar tutulmak istenen bir yolu genişletebilir veya gereken bir erişimi boşlukta bırakabilir. Benzer kurallar ayrıca gölge kural üretimini gizler.",
      "The wrong order can widen a path that should stay narrow, or leave a required access uncovered. Similar rules can also hide a shadowed entry.",
    ],
    action: [
      "Farklı alanın kasıtlı olduğunu, nesne içeriğini ve sırayı doğrulayın. Aynı işi görüyorlarsa kuralları birleştirin; ayrı kalacaklarsa farkı ada ve yoruma yazın.",
      "Confirm that the differing field, object contents, and order are intentional. Merge the rules if they do the same job; if they must stay separate, record the difference in the name and comment.",
    ],
  },
  "all-selectors": {
    risk: "critical",
    reason: [
      "Kabul kuralı giriş arayüzü, çıkış arayüzü, kaynak, hedef ve servis alanlarının beşinde de any/all kullanıyor. Eşleşme neredeyse koşulsuz.",
      "The accept rule uses any/all on all five selectors: incoming interface, outgoing interface, source, destination, and service. The match is almost unconditional.",
    ],
    consequence: [
      "Bu kurala ulaşan herhangi bir kaynak, herhangi bir hedefe herhangi bir servisle bağlanabilir. Üstte daha dar bir kural yoksa yol tamamen açıktır.",
      "Any source that reaches this rule can connect to any destination with any service. If no narrower rule sits above it, the path is fully open.",
    ],
    impact: [
      "Sınırsız izin, tarama, yanal hareket ve veri çıkışını güvenlik duvarından geçirir. Tek bir ele geçirilmiş iç sistem dışarıya veya diğer bölgelere serbestçe ulaşabilir.",
      "An unrestricted permit lets scanning, lateral movement, and data exit cross the firewall. One compromised internal system can reach the outside or other zones freely.",
    ],
    action: [
      "Kaynak, hedef, servis ve arayüzleri gereken kümeye indirin. Geçici bir bakım kuralıysa bitiş tarihi, sahip ve kapatma kaydı ekleyin; iş bitince kuralı kaldırın.",
      "Restrict source, destination, service, and interfaces to the required set. If this is a temporary maintenance rule, add an end date, owner, and close-out record, then remove it when the work ends.",
    ],
  },
  wildcard: {
    risk: "high",
    reason: [
      "Kabul kuralı en az bir seçicide any/all kullanıyor. Diğer alanlar dar olsa bile serbest bırakılan boyut eşleşmeyi genişletir.",
      "The accept rule uses any/all on at least one selector. Even if the other fields are narrow, the unrestricted dimension widens the match.",
    ],
    consequence: [
      "Kaynak all ise herhangi bir iç veya dış adres bu kuralı kullanabilir. Hedef all ise izin verilen servis her hedefe açılır. Servis ALL ise dar bir adres çifti bile tüm portlara açılır.",
      "If the source is all, any internal or external address can use the rule. If the destination is all, the allowed service opens to every target. If the service is ALL, even a narrow address pair opens every port.",
    ],
    impact: [
      "Yanal hareket veya internet maruziyeti, kural adında yazan nesnelerin ötesine taşar. Geniş bir hedef veya servis, dar bir kaynak kuralını fiilen genel izne çevirir.",
      "Lateral movement or internet exposure extends beyond the objects named on the rule. A wide destination or service turns a narrow source rule into a broad permit.",
    ],
    action: [
      "Genişlik onaylı ve gerekçeli değilse jokerleri belirli nesnelerle değiştirin. Onaylıysa kapsamı, sahibi ve gözden geçirme tarihini kural kaydına yazın.",
      "Replace wildcards with specific objects unless the breadth is approved and justified. If it is approved, record the scope, owner, and review date on the rule.",
    ],
  },
  "logging-disabled": {
    risk: "high",
    reason: [
      "Kabul kuralında logtraffic disable. İzin verilen oturumlar için trafik günlüğü üretilmiyor.",
      "The accept rule has logtraffic disable. Allowed sessions do not produce a traffic log.",
    ],
    consequence: [
      "Kural eşleşse bile kaynak, hedef, servis ve zaman bilgisi trafik kaydına düşmez. İsabet sayısı ve oturum izi görünmez kalır.",
      "Even when the rule matches, source, destination, service, and time do not land in the traffic log. Hit counts and session traces stay invisible.",
    ],
    impact: [
      "Olay sonrası hangi hesabın, hangi saatte, hangi hedefe gittiği yeniden kurulamaz. Kuralın gerçekten kullanılıp kullanılmadığı da ölçülemez; gereksiz izinler fark edilmeden kalır.",
      "After an incident, the account, time, and destination cannot be reconstructed. It is also impossible to tell whether the rule is used, so unused permits remain unnoticed.",
    ],
    action: [
      "İzin verilen trafik için logtraffic'i açın. Tercihen tüm oturumları kaydedin. Kapalı günlük yalnızca yazılı istisna ve kısa süreli bakım için kalsın.",
      "Enable logtraffic for allowed traffic, preferably for all sessions. Leave logging off only for a written exception and short maintenance windows.",
    ],
  },
  "utm-disabled": {
    risk: "high",
    reason: [
      "Kabul kuralında utm-status disable. Trafik güvenlik profillerine uğramadan iletiliyor.",
      "The accept rule has utm-status disable. Traffic is forwarded without security-profile inspection.",
    ],
    consequence: [
      "AV, IPS, web filtresi, uygulama kontrolü ve SSL incelemesi bu kuraldaki oturumlara uygulanmaz. İzin, yalnızca adres ve porta bakılarak verilir.",
      "AV, IPS, web filtering, application control, and SSL inspection do not apply to sessions on this rule. The permit is decided only by address and port.",
    ],
    impact: [
      "İzin dar olsa bile zararlı yazılım, komuta trafiği ve bilinen açıklar geçebilir. Özellikle internete veya kullanıcı bölgesine açılan kabul kurallarında bu boşluk büyür.",
      "Malware, command traffic, and known exploits can pass even when the permit itself is narrow. The gap grows on accept rules that face the internet or user zones.",
    ],
    action: [
      "UTM'yi açın ve trafik türüne uygun AV, IPS, web filtresi ve SSL profillerini bağlayın. Profil bağlanamıyorsa gerekçeyi ve telafi kontrolünü kaydedin.",
      "Enable UTM and attach AV, IPS, web-filter, and SSL profiles that match the traffic. If a profile cannot be attached, record the reason and the compensating control.",
    ],
  },
  disabled: {
    risk: "info",
    reason: [
      "Kural durumu disable. FortiGate bu kaydı eşleşme sırasında atlar.",
      "The rule status is disable. FortiGate skips this entry during matching.",
    ],
    consequence: [
      "Kural trafikle eşleşmez, günlük üretmez ve alttaki kuralların çalışmasını değiştirmez. Listede durduğu için yine de sıra ve inceleme yükü oluşturur.",
      "The rule does not match traffic, produce logs, or change how later rules run. Because it remains in the list, it still adds order and review load.",
    ],
    impact: [
      "Kullanılmayan kapalı kurallar incelemeyi şişirir. Biri kuralı fark edilmeden yeniden açarsa eski geniş izin veya eksik günlük geri gelebilir.",
      "Unused disabled rules clutter reviews. If someone re-enables the rule unnoticed, an old wide permit or missing log can return.",
    ],
    action: [
      "Gereksiz kapalı kuralları silin. Bilerek duruyorsa neden kapalı olduğunu, sahibini ve yeniden açma koşulunu kaydedin.",
      "Delete unused disabled rules. If one is kept on purpose, record why it is closed, who owns it, and the condition for turning it back on.",
    ],
  },
  "partial-selectors": {
    risk: "medium",
    reason: [
      "Beş seçiciden biri veya birkaçı boş: giriş arayüzü, çıkış arayüzü, kaynak, hedef veya servis. Kuralın yolu tam yazılmamış.",
      "One or more of the five selectors is empty: incoming interface, outgoing interface, source, destination, or service. The rule path is not fully written.",
    ],
    consequence: [
      "FortiOS boş alanı varsayılanla doldurabilir veya kuralı beklenmedik biçimde eşleyebilir. Yedekten yapılan inceleme, canlı cihazdaki gerçek eşleşmeyi doğrulayamaz.",
      "FortiOS may fill the empty field with a default or match the rule unexpectedly. A review of the backup cannot confirm the live match.",
    ],
    impact: [
      "Amaçlanan kaynak, hedef veya servis belirsiz kalır. Bu belirsizlik hem fazla izne hem de çalışmayan bir kurala yol açabilir.",
      "The intended source, destination, or service stays unclear. That uncertainty can create either an extra permit or a rule that never works.",
    ],
    action: [
      "Her seçiciyi açıkça doldurun. Bilinçli bir varsayılan kullanılacaksa bunu kural yorumuna yazın ve canlı eşleşmeyi ayrıca doğrulayın.",
      "Fill every selector explicitly. If a default is intentional, write that in the rule comment and confirm the live match separately.",
    ],
  },
  "object-overlap": {
    risk: "medium",
    reason: [
      "Nesne adları farklı olsa da adres veya servis içeriği daha yukarıdaki kuralla aynı CIDR ve portlara çözülüyor. Ad karşılaştırması bu eşitliği gizler.",
      "The object names differ, but the address or service contents resolve to the same CIDRs and ports as an earlier rule. A name-only comparison hides that equality.",
    ],
    consequence: [
      "İki kural aynı trafiği kapsar. Üstteki kural önce eşleştiği için alttaki kural, adı farklı olsa bile aynı oturumları yeniden tanımlar.",
      "The two rules cover the same traffic. Because the earlier rule matches first, the later rule redefines the same sessions even though the names differ.",
    ],
    impact: [
      "Takma adlı nesnelerin ardında gizli tekrar, gölge kural veya karar çakışması kalır. Nesne yeniden adlandırılınca sorun kaybolmuş gibi görünür.",
      "Hidden duplicates, shadows, or decision conflicts remain behind object aliases. Renaming an object can make the problem look gone.",
    ],
    action: [
      "Aynı içeriğe çözülen nesnelerden birini yeniden kullanın ve eşdeğer kuralları birleştirin. Farklı adlar bilinçliyse içerik eşitliğini ve sırayı belgelendirin.",
      "Reuse one of the objects that resolve to the same contents and collapse equivalent rules. If the different names are intentional, document the equal contents and the order.",
    ],
  },
};

function worstRisk(checks: string[]): Risk {
  return checks.reduce<Risk>((worst, code) => {
    const risk = CHECKS[code]?.risk ?? "info";
    return RANK[risk] > RANK[worst] ? risk : worst;
  }, "info");
}

function worstCheck(checks: string[]): string {
  return checks.reduce((worst, code) => {
    const risk = CHECKS[code]?.risk ?? "info";
    const current = CHECKS[worst]?.risk ?? "info";
    return RANK[risk] > RANK[current] ? code : worst;
  }, checks[0] ?? "");
}

function riskLabel(t: Translate, risk: Risk) {
  return {
    critical: t("Kritik", "Critical"),
    high: t("Yüksek", "High"),
    medium: t("Orta", "Medium"),
    low: t("Düşük", "Low"),
    info: t("Bilgi", "Info"),
  }[risk];
}

function ExplainCard({
  t,
  code,
  labels,
  extra,
}: {
  t: Translate;
  code: string;
  labels: Record<string, string>;
  extra?: string;
}) {
  const info = CHECKS[code];
  if (!info) return null;
  return (
    <article className={"rule-explain risk-" + info.risk}>
      <header>
        <span className={"sev-badge " + info.risk}>{riskLabel(t, info.risk)}</span>
        <strong>{labels[code] || code}</strong>
      </header>
      <dl>
        <div>
          <dt>{t("Neden", "Reason")}</dt>
          <dd>{t(...info.reason)}</dd>
        </div>
        <div>
          <dt>{t("Olası sonuç", "Likely result")}</dt>
          <dd>{t(...info.consequence)}</dd>
        </div>
        <div>
          <dt>{t("Risk", "Risk")}</dt>
          <dd>{t(...info.impact)}</dd>
        </div>
        <div>
          <dt>{t("Önerilen işlem", "Recommended action")}</dt>
          <dd>{t(...info.action)}</dd>
        </div>
      </dl>
      {extra && <p className="rule-context">{extra}</p>}
    </article>
  );
}

export function Rules({
  t,
  audit,
  findings,
  policies,
}: {
  t: Translate;
  audit?: Audit;
  policies: HistoricalPolicy[];
  findings: Finding[];
}) {
  const [query, search] = useState(""),
    [check, filter] = useState(""),
    [domain, scope] = useState("");
  const [onlyFlagged, flagOnly] = useState(false);
  const [limit, show] = useState(50);
  const rules: Rule[] = useMemo(
    () =>
      audit?.rules ??
      policies.map((p, i) => ({
        ...p,
        position: i + 1,
        action: "",
        schedule: "",
        logging: "",
        selectors: {},
        negated: [],
        wildcards: [],
        checks: [],
        related: [],
      })),
    [audit, policies],
  );
  const labels: Record<string, string> = {
    "action-conflict": t("Karar çakışması", "Action conflict"),
    duplicate: t("Tekrar", "Duplicate"),
    "settings-differ": t("Farklı işlem ayarları", "Different settings"),
    similar: t("Benzer", "Similar"),
    "all-selectors": t("Beş alanda geniş izin", "All selectors unrestricted"),
    wildcard: t("Geniş kapsamlı izin", "Wildcard permit"),
    "logging-disabled": t("Günlük kapalı", "Logging disabled"),
    "utm-disabled": t("UTM kapalı", "UTM disabled"),
    disabled: t("Devre dışı", "Disabled"),
    "partial-selectors": t("Eksik seçim alanı", "Partial selectors"),
    "object-overlap": t("Nesne içeriği örtüşmesi", "Object content overlap"),
    srcintf: t("Giriş arayüzü", "Incoming interface"),
    dstintf: t("Çıkış arayüzü", "Outgoing interface"),
    srcaddr: t("Kaynak", "Source"),
    dstaddr: t("Hedef", "Destination"),
    service: t("Servis", "Service"),
  };
  const byId = useMemo(() => new Map(rules.map((r) => [JSON.stringify([r.vdom, r.id]), r])), [rules]);
  const risks = useMemo(() => {
    const map = new Map<string, Finding[]>();
    for (const f of findings)
      for (const id of new Set(f.affected_policies || [])) {
        if (!map.has(id)) map.set(id, []);
        map.get(id)!.push(f);
      }
    return map;
  }, [findings]);
  const matches = useMemo(
    () =>
      rules.filter(
        (r) =>
          (!domain || r.vdom === domain) &&
          [r.id, r.name, r.vdom, r.action, r.schedule, ...Object.values(r.selectors).flat()]
            .join(" ")
            .toLowerCase()
            .includes(query.trim().toLowerCase()),
      ),
    [rules, domain, query],
  );
  const counts = useMemo(() => {
    const next = new Map<string, number>();
    for (const rule of matches) for (const code of rule.checks) next.set(code, (next.get(code) ?? 0) + 1);
    return next;
  }, [matches]);
  const rows = matches.filter(
    (r) => (!check || r.checks.includes(check)) && (!onlyFlagged || r.checks.length > 0),
  );
  const flagged = matches.filter((r) => r.checks.length).length;
  const severe = matches.filter((r) => ["critical", "high"].includes(worstRisk(r.checks))).length;
  const clean = matches.length - flagged;
  const present = useMemo(
    () => Object.keys(audit?.counts ?? {}).filter((code) => (counts.get(code) ?? 0) > 0),
    [audit, counts],
  );
  const chart = useMemo(() => {
    const codes = present;
    return {
      grid: { top: 12, left: 12, right: 20, bottom: 8, containLabel: true },
      tooltip: { trigger: "axis" },
      xAxis: { type: "value", minInterval: 1, splitLine: { lineStyle: { color: "#e7edf6" } } },
      yAxis: {
        type: "category",
        data: codes.map((code) => labels[code] || code).reverse(),
        axisLabel: { fontSize: 11, width: 148, overflow: "break" },
      },
      series: [
        {
          type: "bar",
          data: codes
            .map((code) => ({
              value: counts.get(code) ?? 0,
              itemStyle: { color: TONE[CHECKS[code]?.risk ?? "info"] },
            }))
            .reverse(),
        },
      ],
    };
  }, [present, counts, labels]);
  function relatedText(rule: Rule, code: string) {
    const links = rule.related.filter((link) => link.kind === code);
    if (!links.length) return "";
    return links
      .map((link) => {
        const other = byId.get(JSON.stringify([rule.vdom, link.policy]));
        const name = other?.name ? " " + other.name : "";
        const action = other?.action ? " · " + other.action : "";
        const field = link.field ? " · " + (labels[link.field] || link.field) : "";
        const diff = link.differences?.length
          ? " · " + t("Farklı ayarlar", "Differing settings") + ": " + link.differences.join(", ")
          : "";
        return `#${link.policy}${name}${action}${field}${diff}`;
      })
      .join("; ");
  }
  function ruleContext(rule: Rule, code: string) {
    const parts: string[] = [];
    if (code === "wildcard" || code === "all-selectors") {
      const fields = rule.wildcards.map((key) => labels[key] || key).join(", ");
      if (fields) parts.push(t("Joker alanlar: ", "Wildcard fields: ") + fields + ".");
    }
    if (code === "logging-disabled")
      parts.push(t("Bu kuralda logtraffic ", "This rule has logtraffic ") + (rule.logging || "—") + ".");
    if (code === "partial-selectors") {
      const empty = Object.entries(rule.selectors)
        .filter(([, values]) => !values.length)
        .map(([key]) => labels[key] || key);
      if (empty.length) parts.push(t("Boş alanlar: ", "Empty fields: ") + empty.join(", ") + ".");
    }
    const related = relatedText(rule, code);
    if (related)
      parts.push(
        t("Bu kural ", "This rule ") +
          `#${rule.id} ${rule.name || "—"} (${rule.action || "—"})` +
          t("; ilişkili kayıt: ", "; related entry: ") +
          related +
          ".",
      );
    return parts.join(" ");
  }
  return (
    <section className="card rule-board">
      <CardHeading mark="rules">
        {t("Kural denetimi", "Rule review")} · {rows.length} / {rules.length}
      </CardHeading>
      <p>
        {!audit
          ? t(
              "Bu rapor önceki sürümden. Kayıtlı politikalar ve bulgular gösteriliyor. Alanları karşılaştırmak için yedeği aynı cihaz adıyla yeniden yükleyin.",
              "Earlier report. Showing stored policies and findings. Upload the backup under the same device name to compare selectors.",
            )
          : t(
              "Aynı VDOM içindeki tanımlı alanlar karşılaştırılır. Her işaret için neden, olası sonuç, risk ve önerilen işlem gösterilir. Canlı erişim doğrulanmaz.",
              "Configured fields are compared within a VDOM. Each flag shows the reason, likely result, risk, and recommended action. Live reachability is unverified.",
            )}
      </p>
      {audit && (
        <>
          <div className="inspect-stats compact rule-stats">
            <div className="card inspect-stat">
              <small>{t("Kural", "Rules")}</small>
              <strong>{matches.length}</strong>
            </div>
            <div className="card inspect-stat">
              <small>{t("İşaretli", "Flagged")}</small>
              <strong>{flagged}</strong>
            </div>
            <div className="card inspect-stat">
              <small>{t("Yüksek veya kritik", "High or critical")}</small>
              <strong>{severe}</strong>
            </div>
            <div className="card inspect-stat">
              <small>{t("İşaretsiz", "Unflagged")}</small>
              <strong>{clean}</strong>
            </div>
          </div>
          {!!present.length && <Chart className="rule-chart" options={chart} />}
        </>
      )}
      <div className="toolbar">
        <input
          type="search"
          placeholder={t("ID, ad, nesne veya servis ara", "Search ID, name, object or service")}
          value={query}
          onChange={(e) => {
            show(50);
            search(e.target.value);
          }}
        />
        <select
          value={domain}
          aria-label="VDOM"
          onChange={(e) => {
            show(50);
            scope(e.target.value);
          }}
        >
          <option value="">{t("Tüm VDOM'lar", "All VDOMs")}</option>
          {Array.from(new Set(rules.map((r) => r.vdom))).map((d) => (
            <option key={d}>{d}</option>
          ))}
        </select>
        <label className="check">
          <input
            type="checkbox"
            checked={onlyFlagged}
            onChange={(e) => {
              show(50);
              flagOnly(e.target.checked);
            }}
          />
          {t("Yalnızca işaretliler", "Flagged only")}
        </label>
      </div>
      <div className="toolbar rule-filters">
        {["", ...Object.keys(audit?.counts ?? {})].map((k) => (
          <button
            key={k}
            className={check === k ? "" : "plain"}
            aria-pressed={check === k}
            onClick={() => {
              show(50);
              filter(k);
            }}
          >
            {labels[k] || t("Tümü", "All")} · {k ? (counts.get(k) ?? 0) : matches.length}
          </button>
        ))}
      </div>
      {audit && !!present.length && (
        <div className="rule-catalog">
          <h3>{t("İşaret açıklamaları", "Flag explanations")}</h3>
          {(check ? [check] : present).map((code) => (
            <ExplainCard t={t} code={code} labels={labels} key={code} />
          ))}
        </div>
      )}
      {!rows.length && <p>{t("Eşleşen kural yok.", "No matching rules.")}</p>}
      {rows.slice(0, limit).map((r) => {
        const linked = risks.get(r.id) || [];
        const risk = worstRisk(r.checks);
        const lead = worstCheck(r.checks);
        return (
          <details className={"finding rule-card risk-" + risk} key={JSON.stringify([r.vdom, r.id])}>
            <summary>
              <span className={"sev-badge " + risk}>{riskLabel(t, risk)}</span> {r.vdom} / #{r.id} · {r.name || "—"}{" "}
              {r.action}{" "}
              {r.checks.map((c) => (
                <span
                  className={"tag " + (["action-conflict", "all-selectors", "wildcard"].includes(c) ? "red" : "")}
                  key={c}
                >
                  {labels[c]}
                </span>
              ))}{" "}
              {linked.length > 0 && (
                <span className="tag orange">
                  {linked.length} {t("bulgu", "findings")}
                </span>
              )}
              {lead && CHECKS[lead] && <small className="rule-lead">{t(...CHECKS[lead].reason)}</small>}
            </summary>
            {!audit && <p>{r.enabled ? t("Etkin", "Enabled") : labels.disabled}</p>}
            {audit && (
              <p className="rule-meta">
                {t("Sıra", "Position")} {r.position} · {t("Zamanlama", "Schedule")} {r.schedule || "—"} · logtraffic{" "}
                {r.logging || "—"} · {r.enabled ? t("Etkin", "Enabled") : labels.disabled}
              </p>
            )}
            <div className="rule-selectors">
              {Object.entries(r.selectors).map(([k, v]) => (
                <div key={k} className={r.wildcards.includes(k) ? "selector-chip wild" : "selector-chip"}>
                  <small>{labels[k]}</small>
                  <strong>
                    {r.negated.includes(k) ? "NOT " : ""}
                    {text(v)}
                  </strong>
                  {r.wildcards.includes(k) && <em>{t("Joker", "Wildcard")}</em>}
                </div>
              ))}
            </div>
            {!!r.qualifiers?.length && (
              <p>
                {t("Ek alanlar", "Other configured fields")} · {text(r.qualifiers)}
              </p>
            )}
            {r.checks.map((code) => (
              <ExplainCard t={t} code={code} labels={labels} extra={ruleContext(r, code)} key={code} />
            ))}
            {r.related.map((link) => {
              const other = byId.get(JSON.stringify([r.vdom, link.policy]));
              return (
                <div className="rule-related" key={link.kind + link.policy + link.field}>
                  <b>
                    {labels[link.kind]} · #{link.policy} {other?.name} · {other?.action}
                  </b>
                  {link.field && (
                    <p>
                      {labels[link.field]} · {text(other?.selectors[link.field])} → {text(r.selectors[link.field])}
                    </p>
                  )}
                  {!!link.differences?.length && (
                    <p>
                      {t("Farklı ayarlar", "Differing settings")}: {link.differences.join(", ")}
                    </p>
                  )}
                  {other && (
                    <div className="rule-compare">
                      <div>
                        <small>
                          #{other.id} {other.name || "—"}
                        </small>
                        {Object.entries(other.selectors).map(([k, v]) => (
                          <span key={k}>
                            {labels[k]}: {text(v)}
                          </span>
                        ))}
                      </div>
                      <div>
                        <small>
                          #{r.id} {r.name || "—"}
                        </small>
                        {Object.entries(r.selectors).map(([k, v]) => (
                          <span key={k} className={link.field === k ? "changed" : ""}>
                            {labels[k]}: {text(v)}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
            {linked.map((f) => (
              <div key={f.id} className="line">
                <strong>
                  {f.severity} · {f.title}
                </strong>
                <p>{f.remediation}</p>
              </div>
            ))}
          </details>
        );
      })}
      {rows.length > limit && <button onClick={() => show(limit + 50)}>{t("Daha fazla", "Show more")}</button>}
    </section>
  );
}
