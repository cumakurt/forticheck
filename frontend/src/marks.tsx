import React from "react";

/**
 * FortiCheck bespoke card marks. These are original, project-owned SVG
 * pictograms drawn for this portal (not a third-party emoji font or icon set).
 */
export type MarkName =
  | "overview"
  | "devices"
  | "analyses"
  | "tasks"
  | "reports"
  | "accounts"
  | "audit"
  | "schedules"
  | "branding"
  | "data"
  | "risk"
  | "cis"
  | "findings"
  | "cve"
  | "hardening"
  | "coverage"
  | "network"
  | "nat"
  | "secrets"
  | "password"
  | "nextgen"
  | "targets"
  | "rules"
  | "trend"
  | "repeat"
  | "expiry"
  | "policies"
  | "interfaces"
  | "zones"
  | "routes"
  | "users"
  | "vpn"
  | "html"
  | "json"
  | "pdf"
  | "xlsx"
  | "docx"
  | "zip"
  | "remediation"
  | "delete"
  | "rescan"
  | "backup-delete";

export function CardHeading({
  mark,
  children,
  size = 23,
}: {
  mark: MarkName;
  children: React.ReactNode;
  size?: number;
}) {
  return (
    <h2>
      <span className="heading-with-mark">
        <Mark name={mark} size={size} />
        {children}
      </span>
    </h2>
  );
}

export function Mark({ name, size = 22 }: { name: MarkName; size?: number }) {
  const common = {
    width: size,
    height: size,
    viewBox: "0 0 32 32",
    "aria-hidden": true,
    className: "fc-mark",
  } as const;
  switch (name) {
    case "overview":
      return (
        <svg {...common}>
          <rect x="2" y="2" width="28" height="28" rx="9" fill="#e8efff" />
          <path d="M9 12h14M9 16h9M9 20h11" stroke="#275ddc" strokeWidth="2.6" strokeLinecap="round" />
          <circle cx="23.5" cy="9.5" r="4.5" fill="#0ca78b" />
        </svg>
      );
    case "devices":
      return (
        <svg {...common}>
          <rect x="3" y="4" width="26" height="11" rx="4" fill="#dff4ee" />
          <rect x="3" y="17" width="26" height="11" rx="4" fill="#e8efff" />
          <circle cx="9" cy="9.5" r="2" fill="#0ca78b" />
          <circle cx="9" cy="22.5" r="2" fill="#275ddc" />
          <path d="M14 9.5h10M14 22.5h10" stroke="#15243d" strokeWidth="2" strokeLinecap="round" opacity=".35" />
        </svg>
      );
    case "analyses":
      return (
        <svg {...common}>
          <circle cx="14" cy="14" r="9" fill="#eef3ff" stroke="#275ddc" strokeWidth="2.6" />
          <path d="m21 21 7 7" stroke="#275ddc" strokeWidth="3" strokeLinecap="round" />
          <path d="M10 15l3-3 2 2 4-4" fill="none" stroke="#0ca78b" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      );
    case "tasks":
      return (
        <svg {...common}>
          <rect x="4" y="3" width="24" height="26" rx="7" fill="#fff3dc" />
          <path d="M10 12l3 3 8-7" fill="none" stroke="#c06a09" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
          <path d="M10 22h12" stroke="#efa63e" strokeWidth="2.6" strokeLinecap="round" />
        </svg>
      );
    case "reports":
      return (
        <svg {...common}>
          <path d="M8 3h11l6 6v17a3 3 0 0 1-3 3H8a3 3 0 0 1-3-3V6a3 3 0 0 1 3-3z" fill="#e8efff" />
          <path d="M19 3v6h6" fill="none" stroke="#275ddc" strokeWidth="2.4" strokeLinejoin="round" />
          <path d="M10 17h10M10 22h7" stroke="#0ca78b" strokeWidth="2.4" strokeLinecap="round" />
        </svg>
      );
    case "accounts":
      return (
        <svg {...common}>
          <circle cx="16" cy="11" r="6" fill="#e8efff" stroke="#275ddc" strokeWidth="2.4" />
          <path d="M5 28c1-6 5-9 11-9s10 3 11 9" fill="#dff4ee" stroke="#0ca78b" strokeWidth="2.4" strokeLinecap="round" />
        </svg>
      );
    case "audit":
      return (
        <svg {...common}>
          <path d="M16 2l11 4v9c0 8-5 12-11 15C10 27 5 23 5 15V6z" fill="#fff0f2" stroke="#e55467" strokeWidth="2.4" />
          <path d="M11 16l3 3 7-7" fill="none" stroke="#b72e47" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      );
    case "schedules":
      return (
        <svg {...common}>
          <circle cx="16" cy="16" r="13" fill="#eef3ff" stroke="#275ddc" strokeWidth="2.4" />
          <path d="M16 8v8l5 3" fill="none" stroke="#0ca78b" strokeWidth="2.8" strokeLinecap="round" strokeLinejoin="round" />
          <circle cx="25" cy="7" r="3" fill="#efa63e" />
        </svg>
      );
    case "branding":
      return (
        <svg {...common}>
          <path d="M5 25c7-2 8-8 12-12 3-3 7-4 10-3-1 4-3 8-7 10-4 2-6 6-15 5z" fill="#e8efff" />
          <circle cx="12" cy="21" r="3" fill="#efa63e" />
          <circle cx="21" cy="12" r="2.4" fill="#0ca78b" />
          <path d="M19 27h7" stroke="#275ddc" strokeWidth="2.6" strokeLinecap="round" />
        </svg>
      );
    case "data":
      return (
        <svg {...common}>
          <ellipse cx="16" cy="8" rx="11" ry="4.5" fill="#e8efff" stroke="#275ddc" strokeWidth="2.2" />
          <path d="M5 8v7c0 2.5 5 4.5 11 4.5s11-2 11-4.5V8" fill="none" stroke="#275ddc" strokeWidth="2.2" />
          <path d="M5 15v7c0 2.5 5 4.5 11 4.5s11-2 11-4.5v-7" fill="none" stroke="#0ca78b" strokeWidth="2.2" />
        </svg>
      );
    case "risk":
      return (
        <svg {...common}>
          <path d="M16 3a13 13 0 1 0 13 13H16z" fill="#fff0f2" />
          <path d="M16 3a13 13 0 0 1 13 13H16z" fill="#e55467" />
          <circle cx="16" cy="16" r="4" fill="#fff" stroke="#15243d" strokeWidth="2" />
        </svg>
      );
    case "cis":
      return (
        <svg {...common}>
          <circle cx="16" cy="17" r="11" fill="#dff4ee" stroke="#0ca78b" strokeWidth="2.4" />
          <path d="M16 7v4M8 10l3 3M24 10l-3 3" stroke="#0ca78b" strokeWidth="2.4" strokeLinecap="round" />
          <path d="M11 17l3 3 6-6" fill="none" stroke="#0b6e5e" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      );
    case "findings":
      return (
        <svg {...common}>
          <path d="M16 3 30 28H2z" fill="#fff3dc" stroke="#efa63e" strokeWidth="2.4" strokeLinejoin="round" />
          <path d="M16 11v8" stroke="#b06a0a" strokeWidth="2.8" strokeLinecap="round" />
          <circle cx="16" cy="23" r="1.8" fill="#b06a0a" />
        </svg>
      );
    case "cve":
      return (
        <svg {...common}>
          <rect x="4" y="5" width="24" height="22" rx="7" fill="#fff0f2" stroke="#e55467" strokeWidth="2.4" />
          <path d="M11 12h10M11 17h7" stroke="#8b2438" strokeWidth="2.4" strokeLinecap="round" />
          <circle cx="23" cy="22" r="3" fill="#e55467" />
        </svg>
      );
    case "hardening":
      return (
        <svg {...common}>
          <path d="M16 2l11 4v9c0 8-5 12-11 15C10 27 5 23 5 15V6z" fill="#e8efff" stroke="#275ddc" strokeWidth="2.4" />
          <rect x="11" y="14" width="10" height="8" rx="2" fill="#0ca78b" />
          <path d="M13 14v-2.5a3 3 0 0 1 6 0V14" fill="none" stroke="#275ddc" strokeWidth="2.2" />
        </svg>
      );
    case "coverage":
      return (
        <svg {...common}>
          <path d="M4 6h10v9H4zM18 6h10v9H18zM4 18h10v8H4zM18 18h10v8H18z" fill="#e8efff" stroke="#275ddc" strokeWidth="2.2" strokeLinejoin="round" />
          <circle cx="23" cy="10.5" r="2.2" fill="#0ca78b" />
          <circle cx="9" cy="22" r="2.2" fill="#efa63e" />
        </svg>
      );
    case "network":
      return (
        <svg {...common}>
          <circle cx="16" cy="16" r="4" fill="#275ddc" />
          <circle cx="6" cy="7" r="3" fill="#0ca78b" />
          <circle cx="26" cy="7" r="3" fill="#0ca78b" />
          <circle cx="6" cy="25" r="3" fill="#efa63e" />
          <circle cx="26" cy="25" r="3" fill="#efa63e" />
          <path d="M8.5 9.5 13 13m10.5-3.5L19 13M8.5 22.5 13 19m10.5 3.5L19 19" stroke="#15243d" strokeWidth="2" opacity=".45" />
        </svg>
      );
    case "nat":
      return (
        <svg {...common}>
          <path d="M4 8h9a5 5 0 0 1 5 5v6a5 5 0 0 0 5 5h5" fill="none" stroke="#275ddc" strokeWidth="2.6" strokeLinecap="round" />
          <path d="M5 24h9a5 5 0 0 0 5-5v-6a5 5 0 0 1 5-5h3" fill="none" stroke="#0ca78b" strokeWidth="2.6" strokeLinecap="round" />
          <circle cx="27" cy="8" r="3" fill="#efa63e" />
          <circle cx="5" cy="24" r="3" fill="#e55467" />
        </svg>
      );
    case "secrets":
      return (
        <svg {...common}>
          <circle cx="11" cy="12" r="7" fill="#fff3dc" stroke="#efa63e" strokeWidth="2.4" />
          <path d="m16 17 11 11M21 22l3-3M25 26l3-3" stroke="#b06a0a" strokeWidth="2.8" strokeLinecap="round" />
          <circle cx="11" cy="12" r="2.4" fill="#efa63e" />
        </svg>
      );
    case "password":
      return (
        <svg {...common}>
          <rect x="6" y="14" width="20" height="14" rx="5" fill="#e8efff" stroke="#275ddc" strokeWidth="2.4" />
          <path d="M11 14v-3a5 5 0 0 1 10 0v3" fill="none" stroke="#275ddc" strokeWidth="2.4" />
          <circle cx="16" cy="20" r="2" fill="#0ca78b" />
          <path d="M16 21v3" stroke="#0ca78b" strokeWidth="2.2" strokeLinecap="round" />
        </svg>
      );
    case "nextgen":
      return (
        <svg {...common}>
          <path d="M4 26c4-12 12-18 24-21-1 12-6 21-17 23" fill="#e8efff" stroke="#275ddc" strokeWidth="2.4" strokeLinejoin="round" />
          <path d="M9 22c4-1 7-4 10-8" fill="none" stroke="#0ca78b" strokeWidth="2.4" strokeLinecap="round" />
          <circle cx="22" cy="10" r="2.4" fill="#efa63e" />
        </svg>
      );
    case "targets":
      return (
        <svg {...common}>
          <circle cx="16" cy="16" r="12" fill="#fff0f2" stroke="#e55467" strokeWidth="2.4" />
          <circle cx="16" cy="16" r="7" fill="none" stroke="#e55467" strokeWidth="2.2" />
          <circle cx="16" cy="16" r="2.6" fill="#e55467" />
          <path d="M16 2v4M16 26v4M2 16h4M26 16h4" stroke="#15243d" strokeWidth="2" strokeLinecap="round" opacity=".45" />
        </svg>
      );
    case "rules":
      return (
        <svg {...common}>
          <rect x="4" y="4" width="24" height="6" rx="3" fill="#275ddc" />
          <rect x="4" y="13" width="18" height="6" rx="3" fill="#0ca78b" />
          <rect x="4" y="22" width="21" height="6" rx="3" fill="#efa63e" />
          <circle cx="25" cy="16" r="2.4" fill="#e55467" />
        </svg>
      );
    case "trend":
      return (
        <svg {...common}>
          <path d="M4 25h24" stroke="#15243d" strokeWidth="2" strokeLinecap="round" opacity=".35" />
          <path d="M6 21l6-7 5 4 8-11" fill="none" stroke="#0ca78b" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
          <circle cx="25" cy="7" r="3" fill="#efa63e" />
        </svg>
      );
    case "repeat":
      return (
        <svg {...common}>
          <path d="M8 11a9 9 0 0 1 15-3l3 3M24 21a9 9 0 0 1-15 3l-3-3" fill="none" stroke="#275ddc" strokeWidth="2.6" strokeLinecap="round" />
          <path d="M26 7v4h-4M6 25v-4h4" fill="none" stroke="#0ca78b" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      );
    case "expiry":
      return (
        <svg {...common}>
          <rect x="4" y="6" width="24" height="22" rx="6" fill="#fff3dc" stroke="#efa63e" strokeWidth="2.4" />
          <path d="M10 4v5M22 4v5M4 12h24" stroke="#b06a0a" strokeWidth="2.4" strokeLinecap="round" />
          <path d="M11 19l3 3 6-6" fill="none" stroke="#b06a0a" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      );
    case "policies":
      return (
        <svg {...common}>
          <rect x="5" y="4" width="22" height="24" rx="6" fill="#e8efff" stroke="#275ddc" strokeWidth="2.2" />
          <path d="M10 11h12M10 16h12M10 21h7" stroke="#275ddc" strokeWidth="2.3" strokeLinecap="round" />
          <circle cx="24" cy="23" r="4" fill="#0ca78b" />
          <path d="m22.4 23 1.1 1.1 2-2" fill="none" stroke="#fff" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      );
    case "interfaces":
      return (
        <svg {...common}>
          <rect x="3" y="9" width="26" height="14" rx="4" fill="#dff4ee" stroke="#0ca78b" strokeWidth="2.2" />
          <path d="M8 9V6m5 3V6m5 3V6m5 3V6M8 26v-3m5 3v-3m5 3v-3m5 3v-3" stroke="#0b6e5e" strokeWidth="2.2" strokeLinecap="round" />
          <circle cx="11" cy="16" r="2" fill="#0ca78b" />
          <circle cx="18" cy="16" r="2" fill="#efa63e" />
          <circle cx="25" cy="16" r="2" fill="#275ddc" />
        </svg>
      );
    case "zones":
      return (
        <svg {...common}>
          <path d="M16 2l11 4v9c0 8-5 12-11 15C10 27 5 23 5 15V6z" fill="#f1ebff" stroke="#7454d6" strokeWidth="2.4" />
          <path d="M16 9v14M9 16h14" stroke="#7454d6" strokeWidth="2" strokeLinecap="round" opacity=".55" />
          <circle cx="16" cy="16" r="3.4" fill="#efa63e" />
        </svg>
      );
    case "routes":
      return (
        <svg {...common}>
          <path d="M7 27V13c0-3 2-5 5-5h9" fill="none" stroke="#275ddc" strokeWidth="2.6" strokeLinecap="round" />
          <path d="m18 5 4 3-4 3" fill="none" stroke="#275ddc" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
          <path d="M25 27V18c0-3-2-5-5-5h-4" fill="none" stroke="#0ca78b" strokeWidth="2.6" strokeLinecap="round" />
          <path d="m19 10-4 3 4 3" fill="none" stroke="#0ca78b" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
          <circle cx="7" cy="5" r="2.6" fill="#efa63e" />
        </svg>
      );
    case "users":
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="5" fill="#e8efff" stroke="#275ddc" strokeWidth="2.3" />
          <circle cx="22" cy="14" r="4" fill="#dff4ee" stroke="#0ca78b" strokeWidth="2.3" />
          <path d="M3 27c0-5 4-8 9-8s9 3 9 8" fill="#e8efff" stroke="#275ddc" strokeWidth="2.3" strokeLinecap="round" />
          <path d="M19 27c0-4 2-6 5-6 3 0 5 2 5 6" fill="#dff4ee" stroke="#0ca78b" strokeWidth="2.1" strokeLinecap="round" />
        </svg>
      );
    case "vpn":
      return (
        <svg {...common}>
          <path d="M4 20c4-9 20-9 24 0" fill="none" stroke="#275ddc" strokeWidth="2.6" strokeLinecap="round" />
          <path d="M4 12c4-6 20-6 24 0" fill="none" stroke="#0ca78b" strokeWidth="2.4" strokeLinecap="round" opacity=".8" />
          <rect x="11" y="18" width="10" height="8" rx="2.5" fill="#efa63e" />
          <path d="M13 18v-2a3 3 0 0 1 6 0v2" fill="none" stroke="#b06a0a" strokeWidth="2.2" />
          <circle cx="16" cy="22" r="1.4" fill="#fff" />
        </svg>
      );
    case "html":
      return (
        <svg {...common}>
          <rect x="3" y="5" width="26" height="22" rx="6" fill="#e8efff" stroke="#275ddc" strokeWidth="2.2" />
          <path d="M3 11h26" stroke="#275ddc" strokeWidth="2.2" />
          <circle cx="8" cy="8" r="1.3" fill="#e55467" />
          <circle cx="12" cy="8" r="1.3" fill="#efa63e" />
          <path d="m12 16-3 3 3 3m8-6 3 3-3 3m-3-7-2 8" fill="none" stroke="#0ca78b" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      );
    case "json":
      return (
        <svg {...common}>
          <rect x="5" y="3" width="22" height="26" rx="6" fill="#e8efff" stroke="#275ddc" strokeWidth="2.2" />
          <path d="M12 11c-2 0-2 2-2 3s-1 2-2 2c1 0 2 1 2 2s0 3 2 3M20 11c2 0 2 2 2 3s1 2 2 2c-1 0-2 1-2 2s0 3-2 3M16 14v4" fill="none" stroke="#0ca78b" strokeWidth="2.1" strokeLinecap="round" />
        </svg>
      );
    case "pdf":
      return (
        <svg {...common}>
          <path d="M8 3h11l6 6v17a3 3 0 0 1-3 3H8a3 3 0 0 1-3-3V6a3 3 0 0 1 3-3z" fill="#fff0f2" stroke="#e55467" strokeWidth="2.2" />
          <path d="M19 3v6h6" fill="none" stroke="#e55467" strokeWidth="2.1" strokeLinejoin="round" />
          <rect x="10" y="14" width="10" height="8" rx="2" fill="#e55467" />
          <path d="M12 18h6" stroke="#fff" strokeWidth="1.8" strokeLinecap="round" />
        </svg>
      );
    case "xlsx":
      return (
        <svg {...common}>
          <rect x="4" y="4" width="24" height="24" rx="6" fill="#dff4ee" stroke="#0ca78b" strokeWidth="2.2" />
          <path d="M4 12h24M4 20h24M12 4v24M20 4v24" stroke="#0ca78b" strokeWidth="1.8" opacity=".7" />
          <rect x="12" y="12" width="8" height="8" fill="#efa63e" rx="1.5" />
        </svg>
      );
    case "docx":
      return (
        <svg {...common}>
          <path d="M8 3h11l6 6v17a3 3 0 0 1-3 3H8a3 3 0 0 1-3-3V6a3 3 0 0 1 3-3z" fill="#e8efff" stroke="#275ddc" strokeWidth="2.2" />
          <path d="M19 3v6h6" fill="none" stroke="#275ddc" strokeWidth="2.1" strokeLinejoin="round" />
          <path d="M10 14h12M10 19h12M10 24h7" stroke="#275ddc" strokeWidth="2.2" strokeLinecap="round" />
        </svg>
      );
    case "zip":
      return (
        <svg {...common}>
          <path d="M4 9a3 3 0 0 1 3-3h6l3 3h9a3 3 0 0 1 3 3v11a3 3 0 0 1-3 3H7a3 3 0 0 1-3-3z" fill="#fff3dc" stroke="#efa63e" strokeWidth="2.2" />
          <path d="M14 6v5M16 11v4M14 15v4M16 19v4M14 23v4" stroke="#b06a0a" strokeWidth="2" strokeLinecap="round" />
          <rect x="13" y="25" width="6" height="4" rx="1.5" fill="#efa63e" />
        </svg>
      );
    case "remediation":
      return (
        <svg {...common}>
          <rect x="3" y="5" width="26" height="22" rx="6" fill="#f1ebff" stroke="#7454d6" strokeWidth="2.2" />
          <path d="m8 14 3 3-3 3M13 20h5" fill="none" stroke="#7454d6" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
          <path d="M21 22l4-4a3 3 0 0 0-4-4l-2 2" fill="none" stroke="#efa63e" strokeWidth="2.1" strokeLinecap="round" />
        </svg>
      );
    case "delete":
      return (
        <svg {...common}>
          <path d="M7 10h18l-2 16a3 3 0 0 1-3 3h-8a3 3 0 0 1-3-3z" fill="#fff0f2" stroke="#e55467" strokeWidth="2.2" />
          <path d="M5 10h22M12 10V6a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v4M13 15v9M19 15v9" fill="none" stroke="#b72e47" strokeWidth="2.1" strokeLinecap="round" />
        </svg>
      );
    case "rescan":
      return (
        <svg {...common}>
          <circle cx="16" cy="16" r="11" fill="#dff4ee" stroke="#0ca78b" strokeWidth="2.2" />
          <path d="M16 9a7 7 0 1 1-6.4 4.2" fill="none" stroke="#0ca78b" strokeWidth="2.4" strokeLinecap="round" />
          <path d="M9 6v5h5" fill="none" stroke="#0ca78b" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />
          <path d="M14 16l2 2 3-3" fill="none" stroke="#275ddc" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      );
    case "backup-delete":
      return (
        <svg {...common}>
          <path d="M16 2l11 4v9c0 8-5 12-11 15C10 27 5 23 5 15V6z" fill="#fff0f2" stroke="#e55467" strokeWidth="2.2" />
          <path d="m11 12 10 10M21 12 11 22" stroke="#b72e47" strokeWidth="2.4" strokeLinecap="round" />
        </svg>
      );
    default:
      return null;
  }
}
