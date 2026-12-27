import type { Analysis, Task } from "./shared";
import type { Audit, HistoricalPolicy } from "./rules";
import type { Finding } from "./inspection/common";

type Comparison = {
  vdom: string;
  policy_id: string;
  changed_fields?: string[];
  before?: Record<string, unknown>;
  after?: Record<string, unknown>;
};
type Deadline = {
  vdom: string;
  id: string;
  schedule?: string;
  expires?: string;
  basis?: string;
  days?: number;
  status: string;
};
type SdwanGroup = {
  vdom: string;
  assigned: number;
  active: number;
  members: { id: string; interface: string; zone: string; checks: string[]; status: string }[];
  unresolved: { check: string; member: string }[];
};
type Management = {
  policies?: HistoricalPolicy[];
  rule_audit?: Audit;
  standalone?: boolean;
  deadlines?: Deadline[];
  sdwan?: SdwanGroup[];
  observed?: string;
  expiry_warning_days?: number;
  vdom_summaries?: unknown[];
};
type Assessment = Management & {
  management?: Management;
  findings?: Finding[];
  device_vendor?: string;
  firmware_version?: string;
  analysis_timestamp?: string;
  remediation_script?: string;
  analysis_scope?: { vdom?: string; task_scope?: string };
  finding_summary?: { minimum_severity?: string; total?: number };
  added?: Comparison[];
  removed?: Comparison[];
  changed?: Comparison[];
};
export type ScanDelta = {
  risk_delta: number | null;
  cis_delta: number | null;
  opened_findings: string[];
  closed_findings: string[];
  opened_paths: string[];
  closed_paths: string[];
};
export type AnalysisRecord = Analysis & {
  payload: Assessment | null;
  masked: boolean;
  tasks?: Task[];
  delta?: ScanDelta | null;
  previous_id?: number | null;
  backup?: { expires: string; created: string } | null;
};
