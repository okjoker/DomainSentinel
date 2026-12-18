"""Pydantic request/response models and ORM-to-schema serializers."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .models import (
    DEFAULT_DOMAIN_SEVERITY,
    SEVERITY_INTERVAL_HOURS,
    Diff,
    Domain,
    DomainSeverity,
    Scan,
    severity_for_interval,
)
from .services import providers

# Must match providers.SCANNERS (tests/test_scanners.py checks it).
ScannerName = Literal["cloudflare", "siteshot", "gti"]
Visibility = Literal["public", "private"]


# --------------------------------------------------------------------- requests

_SEVERITY_HELP = "Scan cadence: high = daily, medium = weekly, low = monthly"
_SCANNER_HELP = (
    "Scan provider: cloudflare (Cloudflare URL Scanner), siteshot (Site-Shot) or "
    "gti (Google Threat Intelligence)"
)
_VISIBILITY_HELP = (
    "Cloudflare only: public scans are listed in Cloudflare Radar's recent scans "
    "and search; private scans are unlisted. Defaults to CF_VISIBILITY."
)


class DomainCreate(BaseModel):
    # Unknown fields are a 422, not silently dropped: a client still sending the
    # retired interval_hours must find out that it no longer sets the cadence.
    model_config = ConfigDict(extra="forbid")

    url: str = Field(..., description="URL or hostname to monitor")
    label: str | None = None
    severity: DomainSeverity = Field(default=DEFAULT_DOMAIN_SEVERITY, description=_SEVERITY_HELP)
    scanner: ScannerName = Field(default=providers.DEFAULT_SCANNER, description=_SCANNER_HELP)
    visibility: Visibility | None = Field(default=None, description=_VISIBILITY_HELP)
    scan_now: bool = True


class DomainUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str | None = None
    severity: DomainSeverity | None = Field(default=None, description=_SEVERITY_HELP)
    active: bool | None = None
    scanner: ScannerName | None = Field(default=None, description=_SCANNER_HELP)
    visibility: Visibility | None = Field(default=None, description=_VISIBILITY_HELP)


# -------------------------------------------------------------------- responses


class DomainOut(BaseModel):
    id: int
    url: str
    label: str | None
    active: bool
    severity: DomainSeverity
    interval_hours: float  # the severity's cadence (24 / 168 / 720)
    scanner: str
    # Effective visibility (the CF_VISIBILITY default when never chosen). Only
    # scanners with supports_visibility (Cloudflare) act on it.
    visibility: Visibility
    created_at: datetime
    last_scan_at: datetime | None
    next_scan_at: datetime | None


class ScanOut(BaseModel):
    id: int
    domain_id: int
    status: str
    scanner: str = providers.DEFAULT_SCANNER
    # The scanner's own reference: Cloudflare uuid, GTI analysis id or Site-Shot
    # capture id (the field name predates multi-scanner support).
    cf_scan_id: str | None = None
    # "public" | "private" as submitted; None for scanners without the option.
    visibility: Visibility | None = None
    # One-line scanner verdict, e.g. "3/90 engines flagged · GTI: malicious".
    verdict_summary: str | None = None
    error: str | None = None
    created_at: datetime
    submitted_at: datetime | None = None
    completed_at: datetime | None = None
    final_url: str | None = None
    page_title: str | None = None
    verdict_malicious: bool | None = None
    dns_records: dict | None = None
    has_screenshot: bool = False
    has_dom: bool = False
    has_har: bool = False


class DiffOut(BaseModel):
    id: int
    domain_id: int
    from_scan_id: int
    to_scan_id: int
    created_at: datetime
    changed: bool
    severity: str
    summary: dict
    has_screenshot_diff: bool = False


class DomainSummary(DomainOut):
    scan_count: int = 0
    last_scan_status: str | None = None
    last_diff_severity: str | None = None
    last_diff_changed: bool | None = None


class DomainDetail(DomainOut):
    scans: list[ScanOut] = []
    latest_diff: DiffOut | None = None


class TickResult(BaseModel):
    enqueued: int = 0
    submitted: int = 0
    finalized: int = 0
    pending: int = 0
    failed: int = 0


# ------------------------------------------------------------------ serializers


def domain_to_out(domain: Domain) -> DomainOut:
    severity = domain.severity
    if severity not in SEVERITY_INTERVAL_HOURS:
        # NULL when an app revision that predates the column inserted the row
        # (e.g. mid rolling deploy): derive it rather than fail validation.
        severity = severity_for_interval(domain.interval_hours)
    return DomainOut(
        id=domain.id,
        url=domain.url,
        label=domain.label,
        active=domain.active,
        severity=severity,
        interval_hours=domain.interval_hours,
        scanner=domain.scanner or providers.DEFAULT_SCANNER,
        visibility=providers.effective_visibility(domain),
        created_at=domain.created_at,
        last_scan_at=domain.last_scan_at,
        next_scan_at=domain.next_scan_at,
    )


def scan_to_out(scan: Scan) -> ScanOut:
    scanner_name = scan.scanner or providers.DEFAULT_SCANNER
    return ScanOut(
        id=scan.id,
        domain_id=scan.domain_id,
        status=scan.status.value,
        scanner=scanner_name,
        cf_scan_id=scan.cf_scan_id,
        visibility=scan.visibility if scan.visibility in ("public", "private") else None,
        verdict_summary=providers.summarize(scanner_name, scan.result),
        error=scan.error,
        created_at=scan.created_at,
        submitted_at=scan.submitted_at,
        completed_at=scan.completed_at,
        final_url=scan.final_url,
        page_title=scan.page_title,
        verdict_malicious=scan.verdict_malicious,
        dns_records=scan.dns_records,
        has_screenshot=scan.screenshot_key is not None,
        has_dom=scan.dom_key is not None,
        has_har=scan.har_key is not None,
    )


def diff_to_out(diff: Diff) -> DiffOut:
    return DiffOut(
        id=diff.id,
        domain_id=diff.domain_id,
        from_scan_id=diff.from_scan_id,
        to_scan_id=diff.to_scan_id,
        created_at=diff.created_at,
        changed=diff.changed,
        severity=diff.severity,
        summary=diff.summary or {},
        has_screenshot_diff=diff.screenshot_diff_key is not None,
    )
