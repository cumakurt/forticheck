import React, { useEffect, useRef } from "react";
import * as echarts from "echarts/core";
import { BarChart, GaugeChart, GraphChart, HeatmapChart, LineChart, RadarChart, PieChart } from "echarts/charts";
import {
  GridComponent,
  TooltipComponent,
  RadarComponent,
  LegendComponent,
  VisualMapComponent,
} from "echarts/components";
import { SVGRenderer } from "echarts/renderers";

echarts.use([
  BarChart,
  GaugeChart,
  GraphChart,
  HeatmapChart,
  LineChart,
  RadarChart,
  PieChart,
  GridComponent,
  TooltipComponent,
  RadarComponent,
  LegendComponent,
  VisualMapComponent,
  SVGRenderer,
]);

export type Lang = "tr" | "en";
export type Translate = (tr: string, en: string) => string;
export type Status = "open" | "progress" | "closed" | "absent";
export type User = {
  name: string;
  role: "admin" | "auditor" | "viewer";
  enabled?: boolean;
  totp?: boolean;
};
export type Stats = {
  policies: number;
  observed: string;
  domains: number;
  governance: number | null;
  pending: number;
  risk?: number | null;
  cis?: number | null;
  findings?: number | null;
  documentation?: number | null;
  approval?: number | null;
  reviews?: number | null;
};
export type Analysis = {
  id: number;
  device: string;
  observed: string;
  kind: "manage" | "analyze" | "diff";
  origin: string;
  summary: Record<string, number | string | boolean | null | Record<string, number>>;
  archived: number;
  formats: string[];
};
export type Archive = { total: number; page: number; size: number; rows: Analysis[] };
export type Device = {
  id: number;
  name: string;
  asset: string;
  license_until: string;
  support_until: string;
  latest: Stats;
  previous?: Stats;
  open: number;
  late: number;
};
export type Task = {
  id: number;
  closed: string | null;
  device: number;
  ref: string;
  kind: string;
  owner: string;
  status: Status;
  age: number;
  due: string;
  late: boolean;
  version: number;
};
export type Dashboard = {
  user: User;
  version?: string;
  picker: { id: number; name: string }[];
  theme: { title: string; color: string; logo: string };
  devices: Device[];
  tasks: Task[];
  aging: number[];
  controls: [string, string][];
  scores: Record<string, number | null>;
  security: {
    risk: number | null;
    cis: number | null;
    findings: number | null;
    hardening?: number | null;
    coverage?: number | null;
    network?: number | null;
    nat?: number | null;
    secrets?: number | null;
    vulnerabilities?: number | null;
  };
  trend: { month: string; governance: number | null; pending: number }[];
  accounts: User[];
  sessions?: { account: string; expires: number; current: boolean }[];
  audit: { actor: string; event: string; target: string; occurred: string }[];
  date: string;
  files: { id: number; schedule: number; created: string; format: string }[];
  schedules: {
    id: number;
    interval_days: number;
    next_run: string;
    format: string;
    lang?: string;
    audience?: string;
    device: number | null;
    device_name?: string | null;
    enabled: boolean;
  }[];
};

export const blue = "#275ddc",
  mint = "#0ca78b",
  amber = "#efa63e",
  red = "#e55467";
export const pct = (n?: number | null) => (n == null ? "—" : n + "%");
export const stamp = (s: string) => s.slice(0, 16).replace("T", " ");

export function Chart({
  options,
  className,
  onPick,
}: {
  options: object;
  className?: string;
  onPick?: (params: { name?: string; seriesName?: string; data?: unknown }) => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const chart = echarts.init(ref.current!, undefined, { renderer: "svg" });
    chart.setOption({
      color: [blue, mint, amber, red],
      animation: false,
      textStyle: { fontFamily: "system-ui" },
      ...options,
      tooltip: { renderMode: "richText", confine: true, ...(options as { tooltip?: object }).tooltip },
    });
    if (onPick) chart.on("click", onPick);
    const ro = new ResizeObserver(() => chart.resize());
    ro.observe(ref.current!);
    return () => {
      ro.disconnect();
      chart.dispose();
    };
  }, [options, onPick]);
  return <div className={"graph" + (className ? " " + className : "")} ref={ref} />;
}

export async function api(path: string, method = "GET", body?: object) {
  const form = body instanceof FormData;
  const hasBody = form || (!!body && method !== "DELETE" && method !== "GET" && method !== "HEAD");
  const res = await fetch("/api/" + path, {
    method,
    headers: {
      "X-FortiCheck": "1",
      ...(hasBody && !form ? { "Content-Type": "application/json" } : {}),
    },
    body: form ? body : hasBody ? JSON.stringify(body) : undefined,
  });
  const value = await res.json();
  if (!res.ok) throw Error(value.detail);
  return value;
}

export async function downloadAnalysis(id: number, format: string) {
  const res = await fetch("/api/analyses/" + id + "/files/" + format, {
    headers: { "X-FortiCheck": "1" },
  });
  if (!res.ok) throw Error((await res.json()).detail);
  const blob = await res.blob();
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = "FortiCheck-" + id + "." + format;
  link.click();
  URL.revokeObjectURL(link.href);
}

export async function downloadBundle(id: number) {
  const res = await fetch("/api/analyses/" + id + "/bundle", {
    headers: { "X-FortiCheck": "1" },
  });
  if (!res.ok) throw Error((await res.json()).detail);
  const blob = await res.blob();
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = "FortiCheck-" + id + ".zip";
  link.click();
  URL.revokeObjectURL(link.href);
}

export async function downloadUrl(path: string, filename: string) {
  const res = await fetch("/api/" + path, { headers: { "X-FortiCheck": "1" } });
  if (!res.ok) throw Error((await res.json()).detail);
  const blob = await res.blob();
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  link.click();
  URL.revokeObjectURL(link.href);
}

export function go(hash: string) {
  location.hash = hash.startsWith("#") ? hash : "#/" + hash.replace(/^\//, "");
}

export function text(value: unknown) {
  if (value == null || value === "") return "—";
  if (Array.isArray(value)) return value.join(", ") || "—";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

export function DetailDialog({
  open,
  title,
  onClose,
  children,
  wide,
}: {
  open: boolean;
  title: string;
  onClose: () => void;
  children: React.ReactNode;
  wide?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    if (open && !ref.current?.open) ref.current?.showModal();
    if (!open && ref.current?.open) ref.current?.close();
  }, [open]);
  return (
    <dialog
      ref={ref}
      className={"detail-dialog" + (wide ? " wide" : "")}
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
    >
      <div className="dialog-head">
        <h2>{title}</h2>
        <button type="button" className="plain" onClick={onClose} aria-label="Kapat / Close">
          ×
        </button>
      </div>
      <div className="detail-dialog-body">{children}</div>
    </dialog>
  );
}

export function ConfirmDialog({
  open,
  title,
  message,
  confirmLabel,
  cancelLabel,
  busy,
  onConfirm,
  onCancel,
}: {
  open: boolean;
  title: string;
  message: string;
  confirmLabel: string;
  cancelLabel: string;
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    if (open && !ref.current?.open) ref.current?.showModal();
    if (!open && ref.current?.open) ref.current?.close();
  }, [open]);
  return (
    <dialog
      ref={ref}
      onCancel={(event) => {
        event.preventDefault();
        if (!busy) onCancel();
      }}
    >
      <h2>{title}</h2>
      <p>{message}</p>
      <div className="downloads">
        <button type="button" className="plain" disabled={busy} onClick={onCancel}>
          {cancelLabel}
        </button>
        <button type="button" disabled={busy} onClick={onConfirm}>
          {confirmLabel}
        </button>
      </div>
    </dialog>
  );
}
