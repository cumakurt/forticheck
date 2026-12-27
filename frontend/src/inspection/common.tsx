import { Translate, pct } from "../shared";

export const LEVELS = ["critical", "high", "medium", "low", "info"] as const;
export const TONE: Record<string, string> = {
  critical: "#e9485e",
  high: "#fa8737",
  medium: "#efbc31",
  low: "#4384ed",
  info: "#a7b7ce",
};
export const MITRE_TACTICS: Record<string, string> = {
  TA0001: "Initial Access",
  TA0002: "Execution",
  TA0003: "Persistence",
  TA0004: "Privilege Escalation",
  TA0005: "Defense Evasion",
  TA0006: "Credential Access",
  TA0007: "Discovery",
  TA0008: "Lateral Movement",
  TA0009: "Collection",
  TA0010: "Exfiltration",
  TA0011: "Command and Control",
  TA0040: "Impact",
};
export const MITRE_TECHNIQUES: Record<string, [string, string[]]> = {
  T1040: ["Network Sniffing", ["TA0006", "TA0007"]],
  T1068: ["Exploitation for Privilege Escalation", ["TA0004"]],
  T1078: ["Valid Accounts", ["TA0001", "TA0003", "TA0004", "TA0005"]],
  T1133: ["External Remote Services", ["TA0001", "TA0003"]],
  T1190: ["Exploit Public-Facing Application", ["TA0001"]],
  T1199: ["Trusted Relationship", ["TA0001"]],
  T1203: ["Exploitation for Client Execution", ["TA0002"]],
  T1210: ["Exploitation of Remote Services", ["TA0008"]],
  T1021: ["Remote Services", ["TA0008"]],
  "T1021.001": ["Remote Services: Remote Desktop Protocol", ["TA0008"]],
  "T1021.002": ["Remote Services: SMB/Windows Admin Shares", ["TA0008"]],
  "T1021.004": ["Remote Services: SSH", ["TA0008"]],
  T1499: ["Endpoint Denial of Service", ["TA0040"]],
  T1553: ["Subvert Trust Controls", ["TA0005"]],
  T1557: ["Adversary-in-the-Middle", ["TA0006", "TA0009"]],
  T1562: ["Impair Defenses", ["TA0005"]],
  "T1562.001": ["Impair Defenses: Disable or Modify Tools", ["TA0005"]],
  "T1562.004": ["Impair Defenses: Disable or Modify System Firewall", ["TA0005"]],
};
export function techniqueUrl(id: string) {
  const [base, sub] = id.split(".");
  return sub
    ? `https://attack.mitre.org/techniques/${base}/${sub}/`
    : `https://attack.mitre.org/techniques/${base}/`;
}
export function tacticUrl(id: string) {
  return `https://attack.mitre.org/tactics/${id}/`;
}

export type Labels = Record<string, string>;
export type Finding = {
  id: string;
  category: string;
  severity: string;
  title: string;
  description: string;
  affected_policies?: string[];
  affected_zones?: string[];
  risk_score?: number;
  remediation?: string;
  details?: Record<string, unknown>;
  mitre?: string[];
  mitre_tactics?: string[];
};

export function findingsOf(payload: { findings?: Finding[] } | null | undefined): Finding[] {
  return Array.isArray(payload?.findings) ? payload.findings : [];
}

export function zoneTrust(payload: any): Record<string, number> {
  return Object.fromEntries(
    (payload?.zones || []).map((zone: any) => [zone.name, Number(zone.trust_level || 0)]),
  );
}

export function pathRisk(startTrust: number, endTrust: number, hops: number, internet: boolean) {
  const gain = Math.max(0, endTrust - startTrust);
  const depth = Math.min(20, Math.max(0, hops - 1) * 5);
  return Math.max(0, Math.min(100, gain * 0.4 + endTrust * 0.3 + (internet ? 20 : 0) - depth));
}

export function pathsOf(payload: any) {
  const stored = Array.isArray(payload?.attack_paths) ? payload.attack_paths : [];
  if (stored.length) return stored;
  const trust = zoneTrust(payload);
  const matrix = payload?.zone_exposure_matrix || {};
  const derived: any[] = [];
  const seen = new Set<string>();
  const add = (start: string, end: string, hops: any[], internet: boolean) => {
    const key = [start, end, ...hops.map((hop) => hop.policy_id)].join(">");
    if (!start || !end || seen.has(key)) return;
    seen.add(key);
    const startTrust = trust[start] ?? 50;
    const endTrust = trust[end] ?? 50;
    derived.push({
      id: "ZP-" + String(derived.length + 1).padStart(3, "0"),
      start_zone: start,
      end_zone: end,
      hops,
      total_trust_gain: Math.max(0, endTrust - startTrust),
      risk_score: pathRisk(startTrust, endTrust, hops.length, internet),
      is_internet_originating: internet,
      derived: true,
    });
  };
  for (const flow of payload?.traffic_flows?.zone_connectivity || []) {
    const services = matrix[flow.source]?.[flow.destination] || [];
    add(
      flow.source,
      flow.destination,
      [
        {
          source_zone: flow.source,
          destination_zone: flow.destination,
          policy_id: (flow.policies || []).join(", ") || "—",
          services,
          trust_delta: (trust[flow.destination] ?? 0) - (trust[flow.source] ?? 0),
        },
      ],
      (trust[flow.source] ?? 50) === 0,
    );
  }
  for (const finding of findingsOf(payload)) {
    if (!["attack_path", "east_west_exposure", "trust_violation"].includes(finding.category)) continue;
    const hops = Array.isArray(finding.details?.hops)
      ? finding.details.hops.map((hop: any) => ({
          source_zone: hop.from || hop.source_zone,
          destination_zone: hop.to || hop.destination_zone,
          policy_id: hop.policy || hop.policy_id || "—",
          services: hop.services || [],
          trust_delta: 0,
        }))
      : [
          {
            source_zone: finding.affected_zones?.[0],
            destination_zone: finding.affected_zones?.[1] || finding.affected_zones?.[0],
            policy_id: (finding.affected_policies || []).join(", ") || "—",
            services: finding.details?.all_services || finding.details?.lateral_services || [],
            trust_delta: 0,
          },
        ];
    add(
      hops[0]?.source_zone,
      hops[hops.length - 1]?.destination_zone,
      hops,
      (trust[hops[0]?.source_zone] ?? 50) === 0,
    );
  }
  for (const pair of payload?.transitive_access_pairs || []) {
    add(
      pair.source,
      pair.destination,
      [
        {
          source_zone: pair.source,
          destination_zone: pair.destination,
          policy_id: pair.path_depth ? pair.path_depth + " hops" : "transitive",
          services: [],
          trust_delta: Number(pair.dst_trust || 0) - Number(pair.src_trust || 0),
        },
      ],
      Number(pair.src_trust || 0) === 0,
    );
  }
  return derived.sort((a, b) => b.risk_score - a.risk_score);
}

export function severityCounts(payload: any, findings: Finding[]) {
  const stored = payload?.finding_summary?.severity_counts;
  if (stored && typeof stored === "object") {
    return Object.fromEntries(LEVELS.map((level) => [level, Number(stored[level] || 0)]));
  }
  const counts = Object.fromEntries(LEVELS.map((level) => [level, 0]));
  for (const finding of findings) counts[finding.severity] = (counts[finding.severity] || 0) + 1;
  return counts;
}

export function categoryRows(payload: any, findings: Finding[], labels: Labels) {
  const stored = payload?.finding_summary?.categories;
  if (Array.isArray(stored) && stored.length) {
    return stored.map((row: any) => ({
      key: String(row.key),
      name: labels[row.key] || row.name || row.key,
      count: Number(row.count || 0),
      severities: row.severities || {},
    }));
  }
  const grouped = new Map<string, { count: number; severities: Record<string, number> }>();
  for (const finding of findings) {
    const row = grouped.get(finding.category) || {
      count: 0,
      severities: Object.fromEntries(LEVELS.map((level) => [level, 0])),
    };
    row.count += 1;
    row.severities[finding.severity] = (row.severities[finding.severity] || 0) + 1;
    grouped.set(finding.category, row);
  }
  return [...grouped.entries()]
    .sort((a, b) => b[1].count - a[1].count || a[0].localeCompare(b[0]))
    .map(([key, row]) => ({ key, name: labels[key] || key, ...row }));
}

export function riskCopy(t: Translate, counts: Record<string, number>) {
  if (!Object.values(counts).some(Boolean)) {
    return {
      level: t("Derecesiz", "Unrated"),
      tone: "info",
      text: t(
        "Bulgu bildirilmedi. Sonuç çıkarmadan önce değerlendirme kapsamını kontrol edin.",
        "No findings were reported. Check the assessment scope before drawing conclusions.",
      ),
    };
  }
  if ((counts.critical || 0) > 0) {
    return {
      level: t("Kritik", "Critical"),
      tone: "critical",
      text: t(
        "Acil müdahale gerekli. Kritik ve yüksek önemdeki bulgular ciddi güvenlik açıklığı oluşturuyor.",
        "Immediate attention required. Critical and high-severity findings pose significant security exposure.",
      ),
    };
  }
  if ((counts.high || 0) > 0) {
    return {
      level: t("Yüksek", "Elevated"),
      tone: "high",
      text: t(
        "Yüksek önemdeki bulgular hızlı düzeltme istiyor. İncelemeyi planlayın ve önerilen değişiklikleri uygulayın.",
        "High-severity findings require prompt remediation. Schedule review and implement recommended actions.",
      ),
    };
  }
  if ((counts.medium || 0) > 0) {
    return {
      level: t("Orta", "Moderate"),
      tone: "medium",
      text: t(
        "Bazı orta önemdeki maddeler gözden geçirilmeli. Güvenlik duruşunu iyileştirmek için düzeltmeleri önceliklendirin.",
        "Some medium-severity items require review. Prioritize remediation to improve security posture.",
      ),
    };
  }
  return {
    level: t("Düşük", "Low"),
    tone: "low",
    text: t(
      "Yapılandırma iyi bir güvenlik duruşu gösteriyor. Kalan düşük önemdeki maddeleri bakım sırasında ele alın.",
      "Configuration demonstrates good security posture. Address remaining low-severity items during regular maintenance.",
    ),
  };
}

export function Meter({
  label,
  value,
  tone = "mint",
}: {
  label: string;
  value?: number | null;
  tone?: "mint" | "blue" | "amber" | "red";
}) {
  const width = Math.max(0, Math.min(100, Number(value ?? 0)));
  return (
    <div className="meter">
      <div>
        <span>{label}</span>
        <strong>{pct(value == null ? null : Math.round(Number(value) * 10) / 10)}</strong>
      </div>
      <div className={"bar " + tone}>
        <div style={{ width: width + "%" }} />
      </div>
    </div>
  );
}

export function SimpleTable({ headings, rows }: { headings: string[]; rows: Array<Array<string | number>> }) {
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
          {rows.map((row, index) => (
            <tr key={index}>
              {row.map((cell, cellIndex) => (
                <td key={cellIndex}>{cell}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
