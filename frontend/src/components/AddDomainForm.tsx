import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate } from "react-router-dom";

import { api, type DomainSeverity, type ScannerName, type Visibility } from "../api";
import {
  DomainSeveritySelect,
  ErrorState,
  ScannerHint,
  ScannerSelect,
  VisibilityToggle,
} from "../ui";

export default function AddDomainForm() {
  const [url, setUrl] = useState("");
  const [label, setLabel] = useState("");
  const [severity, setSeverity] = useState<DomainSeverity>("medium");
  const [scanner, setScanner] = useState<ScannerName>("cloudflare");
  // null until picked: follows the server default (CF_VISIBILITY).
  const [visibility, setVisibility] = useState<Visibility | null>(null);
  const [scanNow, setScanNow] = useState(true);
  const queryClient = useQueryClient();
  const navigate = useNavigate();

  const { data: info } = useQuery({ queryKey: ["info"], queryFn: api.info });
  const scannerInfo = info?.scanners.find((s) => s.name === scanner);
  const supportsVisibility = scannerInfo?.supports_visibility ?? scanner === "cloudflare";
  const effectiveVisibility = visibility ?? info?.default_visibility ?? "private";

  const mutation = useMutation({
    mutationFn: () =>
      api.addDomain({
        url,
        label: label || undefined,
        severity,
        scanner,
        visibility: supportsVisibility ? effectiveVisibility : undefined,
        scan_now: scanNow,
      }),
    onSuccess: (domain) => {
      queryClient.invalidateQueries({ queryKey: ["domains"] });
      setUrl("");
      setLabel("");
      navigate(`/domains/${domain.id}`);
    },
  });

  return (
    <form
      className="card p-4"
      onSubmit={(e) => {
        e.preventDefault();
        if (url.trim()) mutation.mutate();
      }}
    >
      <h2 className="mb-3 text-sm font-semibold text-slate-200">Monitor a new domain</h2>
      <div className="flex flex-col gap-3 sm:flex-row">
        <input
          className="input sm:flex-1"
          placeholder="example.com or https://example.com/path"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          autoFocus
        />
        <input
          className="input sm:w-48"
          placeholder="label (optional)"
          value={label}
          onChange={(e) => setLabel(e.target.value)}
        />
        <button type="submit" className="btn-primary sm:w-36" disabled={mutation.isPending}>
          {mutation.isPending ? "Adding…" : "Add domain"}
        </button>
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-x-6 gap-y-3 text-sm text-slate-400">
        <label className="flex items-center gap-2">
          Severity
          <DomainSeveritySelect className="w-auto" value={severity} onChange={setSeverity} />
        </label>
        <label className="flex items-center gap-2">
          Scanner
          <ScannerSelect
            className="w-auto"
            value={scanner}
            scanners={info?.scanners}
            onChange={setScanner}
          />
        </label>
        {supportsVisibility && (
          <div className="flex items-center gap-2">
            Visibility
            <VisibilityToggle value={effectiveVisibility} onChange={setVisibility} />
          </div>
        )}
        <label className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={scanNow}
            onChange={(e) => setScanNow(e.target.checked)}
            className="accent-sky-600"
          />
          Run an initial scan immediately
        </label>
      </div>
      <div className="mt-2">
        <ScannerHint info={scannerInfo} visibility={effectiveVisibility} />
      </div>
      {mutation.isError && (
        <div className="mt-3">
          <ErrorState error={mutation.error} />
        </div>
      )}
    </form>
  );
}
