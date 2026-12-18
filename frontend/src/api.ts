// Typed client for the DomainSentinel REST API (same-origin "/api").

// A domain's own severity, which sets its scan schedule. Not the severity of a
// detected change (Diff.severity / last_diff_severity).
export type DomainSeverity = "high" | "medium" | "low";

// Which provider scans a domain. Each scan records the one it ran with.
export type ScannerName = "cloudflare" | "siteshot" | "gti";
// Cloudflare only: public scans are listed in Cloudflare Radar; private = Unlisted.
export type Visibility = "public" | "private";

export interface ScannerInfo {
  name: ScannerName;
  label: string;
  short_label: string;
  description: string;
  artifacts: string[];
  // Env vars that enable it, e.g. ["GTI_API_KEY"].
  credentials: string[];
  supports_visibility: boolean;
  note: string | null;
  // real: live API · fake: synthetic (demo) · unconfigured: no credentials, can't be picked.
  mode: "real" | "fake" | "unconfigured";
}

export interface DomainBase {
  id: number;
  url: string;
  label: string | null;
  active: boolean;
  severity: DomainSeverity;
  // Derived from severity: 24 (high), 168 (medium) or 720 (low).
  interval_hours: number;
  scanner: ScannerName;
  // Effective visibility; only acted on by scanners that support it (Cloudflare).
  visibility: Visibility;
  created_at: string;
  last_scan_at: string | null;
  next_scan_at: string | null;
}

export interface DomainSummary extends DomainBase {
  scan_count: number;
  last_scan_status: string | null;
  last_diff_severity: string | null;
  last_diff_changed: boolean | null;
}

export interface DnsRecords {
  available: boolean;
  hostname?: string;
  zone?: string;
  // A record type is null when its lookup failed for that scan.
  ns?: string[] | null;
  mx?: string[] | null;
  txt?: string[] | null;
  spf?: string[] | null;
  dmarc?: string[] | null;
  errors?: Record<string, string>;
  error?: string;
}

export interface Scan {
  id: number;
  domain_id: number;
  status: string;
  scanner: ScannerName;
  // The scanner's own reference (Cloudflare uuid, GTI analysis id, Site-Shot capture id).
  cf_scan_id: string | null;
  // As submitted; null for scanners without a visibility option.
  visibility: Visibility | null;
  // One-line scanner verdict, e.g. "3/90 engines flagged · GTI: malicious (score 80)".
  verdict_summary: string | null;
  error: string | null;
  created_at: string;
  submitted_at: string | null;
  completed_at: string | null;
  final_url: string | null;
  page_title: string | null;
  verdict_malicious: boolean | null;
  dns_records: DnsRecords | null;
  has_screenshot: boolean;
  has_dom: boolean;
  has_har: boolean;
}

// Set on a dimension that was not compared, e.g. "scanner_changed".
export type NotComparedReason = "scanner_changed";

export interface DomDiff {
  available: boolean;
  changed: boolean;
  reason?: NotComparedReason;
  similarity?: number;
  added_count?: number;
  removed_count?: number;
  added_lines?: string[];
  removed_lines?: string[];
  unified?: string[];
}

export interface HarDiff {
  available: boolean;
  changed: boolean;
  reason?: NotComparedReason;
  added_hosts?: string[];
  removed_hosts?: string[];
  added_requests?: string[];
  removed_requests?: string[];
  status_changes?: { url: string; from: number; to: number }[];
  old_request_count?: number;
  new_request_count?: number;
}

export interface ScreenshotDiff {
  available: boolean;
  changed: boolean;
  reason?: NotComparedReason;
  similarity?: number;
  changed_ratio?: number;
  size_changed?: boolean;
  old_size?: number[];
  new_size?: number[];
}

export interface ResultDiff {
  available: boolean;
  changed: boolean;
  reason?: NotComparedReason;
  now_malicious?: boolean | null;
  verdict_change?: { from: boolean | null; to: boolean | null } | null;
  categories_added?: string[];
  technologies_added?: string[];
  technologies_removed?: string[];
  title_change?: { from: string | null; to: string | null } | null;
  final_url_change?: { from: string | null; to: string | null } | null;
  ips_added?: string[];
  ips_removed?: string[];
}

export interface DnsTypeDiff {
  available: boolean;
  added: string[];
  removed: string[];
}

export interface DnsDiff {
  available: boolean;
  changed: boolean;
  changed_types?: string[];
  records?: Record<string, DnsTypeDiff>;
  old?: Record<string, string[] | null>;
  new?: Record<string, string[] | null>;
  zone?: string;
}

export interface DiffSummary {
  changed: boolean;
  severity: string;
  signals: string[];
  screenshot: ScreenshotDiff;
  dom: DomDiff;
  har: HarDiff;
  result: ResultDiff;
  dns: DnsDiff;
  // Set when the two scans came from different scanners: only DNS was compared.
  // Absent on diffs stored before scanner choice existed.
  scanner_change?: { from: ScannerName; to: ScannerName } | null;
}

export interface Diff {
  id: number;
  domain_id: number;
  from_scan_id: number;
  to_scan_id: number;
  created_at: string;
  changed: boolean;
  severity: string;
  summary: DiffSummary;
  has_screenshot_diff: boolean;
}

export interface DomainDetail extends DomainBase {
  scans: Scan[];
  latest_diff: Diff | null;
}

export interface AppInfo {
  version: string;
  fake_cloudflare: boolean;
  default_scan_interval_hours: number;
  scanners: ScannerInfo[];
  default_scanner: ScannerName;
  default_visibility: Visibility;
}

// FastAPI errors are {"detail": "..."}; show the message rather than the JSON.
function errorMessage(text: string): string {
  try {
    const detail = JSON.parse(text)?.detail;
    if (typeof detail === "string") return detail;
  } catch {
    // not JSON: use the text as is
  }
  return text;
}

async function handle<T>(res: Response): Promise<T> {
  if (!res.ok) {
    const text = await res.text();
    throw new Error(errorMessage(text) || `${res.status} ${res.statusText}`);
  }
  return res.json() as Promise<T>;
}

export interface DomainSettings {
  label?: string;
  severity?: DomainSeverity;
  active?: boolean;
  scanner?: ScannerName;
  visibility?: Visibility;
}

const jsonHeaders = { "Content-Type": "application/json" };

export const api = {
  info: () => fetch("/api/info").then(handle<AppInfo>),
  listDomains: () => fetch("/api/domains").then(handle<DomainSummary[]>),
  getDomain: (id: number) => fetch(`/api/domains/${id}`).then(handle<DomainDetail>),
  // severity defaults to "medium" and scanner to "cloudflare" server-side;
  // interval_hours is no longer accepted (422).
  addDomain: (body: { url: string; scan_now?: boolean } & Omit<DomainSettings, "active">) =>
    fetch("/api/domains", {
      method: "POST",
      headers: jsonHeaders,
      body: JSON.stringify(body),
    }).then(handle<DomainDetail>),
  // A scanner without credentials is refused with a 400.
  updateDomain: (id: number, body: DomainSettings) =>
    fetch(`/api/domains/${id}`, {
      method: "PATCH",
      headers: jsonHeaders,
      body: JSON.stringify(body),
    }).then(handle<DomainDetail>),
  // 204 with no body, so this checks the status instead of parsing JSON --
  // without it a failed delete still resolves and the UI navigates away.
  deleteDomain: async (id: number) => {
    const res = await fetch(`/api/domains/${id}`, { method: "DELETE" });
    if (!res.ok) {
      throw new Error((await res.text()) || `${res.status} ${res.statusText}`);
    }
  },
  scanDomain: (id: number) =>
    fetch(`/api/domains/${id}/scan`, { method: "POST" }).then(handle<DomainDetail>),
  listDiffs: (id: number) => fetch(`/api/domains/${id}/diffs`).then(handle<Diff[]>),
  computeDiff: (domainId: number, from: number, to: number) =>
    fetch(`/api/domains/${domainId}/diff?from_scan=${from}&to_scan=${to}`, {
      method: "POST",
    }).then(handle<Diff>),
  scanArtifactUrl: (scanId: number, kind: "screenshot" | "dom" | "har") =>
    `/api/scans/${scanId}/${kind}`,
  diffScreenshotUrl: (diffId: number) => `/api/diffs/${diffId}/screenshot`,
};
