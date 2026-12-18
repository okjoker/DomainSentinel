import type { DomainSeverity, ScannerInfo, ScannerName, Visibility } from "./api";
import {
  DOMAIN_SEVERITY_DOTS,
  DOMAIN_SEVERITY_OPTIONS,
  SCANNER_LABELS,
  SEVERITY_STYLES,
  SIGNAL_LABELS,
  STATUS_STYLES,
  scanCadence,
  scannerShortLabel,
} from "./format";

export function Badge({
  children,
  className = "",
  title,
}: {
  children: React.ReactNode;
  className?: string;
  title?: string;
}) {
  return (
    <span
      title={title}
      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium ${className}`}
    >
      {children}
    </span>
  );
}

// Severity of a detected change (none/low/medium/high).
export function SeverityBadge({ severity, title }: { severity: string | null; title?: string }) {
  const key = severity ?? "none";
  return (
    <Badge className={SEVERITY_STYLES[key] ?? SEVERITY_STYLES.none} title={title}>
      {key}
    </Badge>
  );
}

// The domain's own severity, which sets its scan schedule. Deliberately unlike
// SeverityBadge (outlined, square-cornered, colored dot, cadence) so the two
// aren't mistaken for each other.
export function DomainSeverityTag({
  severity,
  intervalHours,
}: {
  severity: DomainSeverity;
  intervalHours: number;
}) {
  const label = DOMAIN_SEVERITY_OPTIONS.find((o) => o.value === severity)?.label ?? severity;
  const cadence = scanCadence(intervalHours);
  return (
    <span
      title={`Domain severity: ${severity} — scanned ${cadence}`}
      className="inline-flex shrink-0 items-center gap-1.5 rounded border border-ink-600 px-1.5 py-0.5 text-xs text-slate-400"
    >
      <span
        className={`h-1.5 w-1.5 rounded-full ${DOMAIN_SEVERITY_DOTS[severity] ?? "bg-slate-500"}`}
      />
      <span className="font-medium text-slate-200">{label}</span>
      <span>· {cadence}</span>
    </span>
  );
}

export function DomainSeveritySelect({
  value,
  onChange,
  disabled,
  className = "",
}: {
  value: DomainSeverity;
  onChange: (severity: DomainSeverity) => void;
  disabled?: boolean;
  className?: string;
}) {
  return (
    <select
      className={`input disabled:cursor-not-allowed disabled:opacity-50 ${className}`}
      value={value}
      disabled={disabled}
      onChange={(e) => onChange(e.target.value as DomainSeverity)}
    >
      {DOMAIN_SEVERITY_OPTIONS.map((o) => (
        <option key={o.value} value={o.value}>
          {`${o.label} · ${o.cadence} scans`}
        </option>
      ))}
    </select>
  );
}

// Scanner picker. Scanners without credentials can't be picked (the API would
// refuse them); synthetic ones are marked. Until /api/info loads it falls back
// to the static labels.
export function ScannerSelect({
  value,
  onChange,
  scanners,
  disabled,
  className = "",
}: {
  value: ScannerName;
  onChange: (scanner: ScannerName) => void;
  scanners?: ScannerInfo[];
  disabled?: boolean;
  className?: string;
}) {
  const options =
    scanners ??
    (Object.keys(SCANNER_LABELS) as ScannerName[]).map((name) => ({
      name,
      label: SCANNER_LABELS[name].label,
      mode: "real" as const,
    }));
  return (
    <select
      aria-label="Scanner"
      className={`input disabled:cursor-not-allowed disabled:opacity-50 ${className}`}
      value={value}
      disabled={disabled}
      onChange={(e) => onChange(e.target.value as ScannerName)}
    >
      {options.map((s) => (
        <option key={s.name} value={s.name} disabled={s.mode === "unconfigured" && s.name !== value}>
          {s.label}
          {s.mode === "fake" ? " (demo)" : s.mode === "unconfigured" ? " (not configured)" : ""}
        </option>
      ))}
    </select>
  );
}

const VISIBILITY_OPTIONS: { value: Visibility; label: string; title: string }[] = [
  { value: "private", label: "Private", title: "Unlisted: only reachable by its scan ID" },
  {
    value: "public",
    label: "Public",
    title: "Listed in Cloudflare Radar's recent scans and search",
  },
];

// Public / private switch for scanners that support it (Cloudflare).
export function VisibilityToggle({
  value,
  onChange,
  disabled,
}: {
  value: Visibility;
  onChange: (visibility: Visibility) => void;
  disabled?: boolean;
}) {
  return (
    <div
      role="radiogroup"
      aria-label="Scan visibility"
      className="inline-flex shrink-0 rounded-lg border border-ink-600 bg-ink-950 p-0.5"
    >
      {VISIBILITY_OPTIONS.map((o) => {
        const selected = value === o.value;
        const tone = o.value === "public" ? "bg-amber-900/60 text-amber-200" : "bg-ink-700 text-white";
        return (
          <button
            key={o.value}
            type="button"
            role="radio"
            aria-checked={selected}
            aria-label={o.label}
            title={o.title}
            disabled={disabled}
            onClick={() => !selected && onChange(o.value)}
            className={`rounded-md px-3 py-1 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${
              selected ? tone : "text-slate-400 hover:text-slate-200"
            }`}
          >
            {o.label}
          </button>
        );
      })}
    </div>
  );
}

// What the chosen scanner captures, and anything the user must know before
// using it (GTI shares submissions; public Cloudflare scans are listed).
export function ScannerHint({
  info,
  visibility,
}: {
  info?: ScannerInfo;
  visibility?: Visibility;
}) {
  if (!info) return null;
  const showNote = info.note && (!info.supports_visibility || visibility === "public");
  return (
    <div className="space-y-1 text-xs">
      <p className="text-slate-500">{info.description}</p>
      {info.mode === "unconfigured" && (
        <p className="text-amber-300">
          Not configured: set {info.credentials.join(" and ")} to use it.
        </p>
      )}
      {showNote && <p className="text-amber-300">⚠ {info.note}</p>}
    </div>
  );
}

// Which scanner produced a scan, and whether it was published.
export function ScannerTag({
  scanner,
  visibility,
}: {
  scanner: string;
  visibility?: Visibility | null;
}) {
  const isPublic = visibility === "public";
  return (
    <span
      title={`Scanned with ${SCANNER_LABELS[scanner as ScannerName]?.label ?? scanner}${
        isPublic ? " (public scan)" : ""
      }`}
      className="inline-flex shrink-0 items-center gap-1 rounded border border-ink-600 px-1.5 py-0.5 text-xs text-slate-400"
    >
      {scannerShortLabel(scanner)}
      {isPublic && <span className="text-amber-300">· public</span>}
    </span>
  );
}

export function StatusBadge({ status }: { status: string | null }) {
  if (!status) return <Badge className={SEVERITY_STYLES.none}>no scans</Badge>;
  return <Badge className={STATUS_STYLES[status] ?? SEVERITY_STYLES.none}>{status}</Badge>;
}

export function SignalChip({ signal }: { signal: string }) {
  const critical =
    signal.includes("malicious") ||
    signal.includes("threat") ||
    signal === "nameservers_changed" ||
    signal === "mx_changed";
  const style = critical
    ? "border-red-700 bg-red-900/40 text-red-300"
    : "border-ink-600 bg-ink-800 text-slate-300";
  return <Badge className={style}>{SIGNAL_LABELS[signal] ?? signal}</Badge>;
}

export function Spinner({ label }: { label?: string }) {
  return (
    <div className="flex items-center gap-3 text-slate-400">
      <span className="h-4 w-4 animate-spin rounded-full border-2 border-slate-600 border-t-sky-400" />
      {label && <span className="text-sm">{label}</span>}
    </div>
  );
}

export function EmptyState({
  title,
  hint,
}: {
  title: string;
  hint?: string;
}) {
  return (
    <div className="card flex flex-col items-center gap-1 px-6 py-12 text-center">
      <p className="text-slate-300">{title}</p>
      {hint && <p className="text-sm text-slate-500">{hint}</p>}
    </div>
  );
}

export function ErrorState({ error }: { error: unknown }) {
  const message = error instanceof Error ? error.message : String(error);
  return (
    <div className="card border-red-800 bg-red-950/40 px-4 py-3 text-sm text-red-300">
      {message}
    </div>
  );
}
